package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// 配置生成核心（原 bash gen_inbound_* 七函数迁入）：入站/出站片段内存收集，
// 产物 links.txt、info.txt、config.json、sing-box.json、subscription.b64。

type genProto struct {
	Name     string
	Port     int
	LinkPort int
	ShortID  string
	Enabled  bool
}

type genParams struct {
	Protocols       []genProto
	UUID            string
	SNI             string
	ServerIP        string
	NodeName        string
	NodeNameEnc     string
	Priv            string
	Pub             string
	Cert            string
	Key             string
	Cert200         string
	Cert200Content  string
	PinB64          string
	PinHex          string
	Hy2Obfs         string
	Hy2ObfsPassword string
	Hy2Up           int
	Hy2Down         int
	Hy2Hopping      string
	Hy2Realm        bool
	Hy2RealmURL     string
	Hy2RealmToken   string
	Hy2RealmID      string
	Hy2RealmSTUN    string
	ArgoType        string
	ArgoDomainEff   string
	CDNPort         int
	CDNPreferred    string   // Argo ws 连接地址优选（SNI/Host 仍隧道域名）；空=地址即隧道域名
	AnyTLSPadding   []string // anytls padding_scheme（存量读回复用，空/非法=随机生成温和方案）
	WsPath          string   // ws path（/xxx-vless，独立随机串不含 UUID；空=生成时随机）
	// 阶段 4：模板注入 / info 全文 / 服务端 config 组装
	TemplateFile string
	StatsEnabled bool
	StatsSecret  string
	StatsPort    int
	Warp         *warpAccount // 非空注入 wireguard endpoint + 远程规则集分流
	Info         *genInfo
}

type genOut struct {
	p         *genParams
	dir       string
	inbounds  []any
	outbounds map[string][]any
	links     []string
	info      strings.Builder
}

func (g *genOut) addInbound(v any) { g.inbounds = append(g.inbounds, toOrdered(v)) }
func (g *genOut) addOutbound(proto string, v any) {
	if arr, ok := v.([]any); ok { // naive 双出站
		for _, e := range arr {
			g.outbounds[proto] = append(g.outbounds[proto], toOrdered(e))
		}
		return
	}
	g.outbounds[proto] = append(g.outbounds[proto], toOrdered(v))
}

// generate 生成全部产物到 dir（进程内调用，无子命令/params 文件往返）
func generate(p *genParams, dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// pin 为空禁止 insecure 兜底：hy2/tuic 启用时必须有证书 pin
	for _, pr := range p.Protocols {
		if pr.Enabled && (pr.Name == "hysteria2" || pr.Name == "tuic") && (p.PinB64 == "" || p.PinHex == "") {
			return fmt.Errorf("%s 需要证书 pin（PinB64/PinHex 为空），拒绝生成 insecure 客户端配置", pr.Name)
		}
	}
	if p.WsPath != "" && !validWsPath(p.WsPath) {
		return fmt.Errorf("WsPath 格式非法（须 /xxx-vless）：%s", p.WsPath)
	}
	g := &genOut{p: p, dir: dir, outbounds: map[string][]any{}}
	for _, pr := range p.Protocols {
		if !pr.Enabled {
			continue
		}
		if err := g.genOne(pr); err != nil {
			return err
		}
	}
	return g.writeGenExtras()
}

func (g *genOut) genOne(pr genProto) error {
	switch pr.Name {
	case "xtls-reality":
		return g.xtls(pr)
	case "hysteria2":
		return g.hy2(pr)
	case "tuic":
		return g.tuic(pr)
	case "vless-ws-tls":
		return g.ws()
	case "anytls-reality":
		return g.anytls(pr)
	case "naive":
		return g.naive(pr)
	case "snell":
		return g.snell(pr)
	}
	return fmt.Errorf("未知协议 %s", pr.Name)
}

func realityTLS(sni, key, sid string, server bool) map[string]any {
	r := map[string]any{"enabled": true}
	if server {
		r["handshake"] = map[string]any{"server": sni, "server_port": 443}
		r["private_key"] = key
		r["short_id"] = []string{sid}
	} else {
		r["public_key"] = key
		r["short_id"] = sid
	}
	tls := map[string]any{"enabled": true, "server_name": sni, "reality": r}
	if !server {
		tls["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
	}
	return tls
}

// pinnedTLS hy2/tuic 客户端 TLS（恒 pin，pin 空已在 generate 中止，无 insecure 分支）
func (g *genOut) pinnedTLS() map[string]any {
	return map[string]any{"enabled": true, "server_name": g.p.SNI, "alpn": []string{"h3"},
		"certificate_public_key_sha256": []string{g.p.PinB64}}
}

// pinSuffix 链接 pin 后缀（恒 pinSHA256，无 insecure 兜底）
func (g *genOut) pinSuffix() string {
	return "&pinSHA256=" + g.p.PinHex
}

// linkHost 链接地址格式化：IPv6 加方括号，域名/IPv4/占位符原样
func linkHost(host string) string {
	h := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if ip := net.ParseIP(h); ip != nil && strings.Contains(h, ":") {
		return "[" + ip.String() + "]"
	}
	return host
}

func (g *genOut) realmMap(realmID string) map[string]any {
	p := g.p
	return map[string]any{"server_url": p.Hy2RealmURL, "token": p.Hy2RealmToken,
		"realm_id": realmID, "stun_servers": splitNonEmpty(p.Hy2RealmSTUN)}
}

// obfsEnabled hy2 混淆是否开启（入站/出站/链接共用；生产 vObfs
// 校验下取值只 gecko/salamander/none，与旧出站/链接的 !=none 等价）
func (g *genOut) obfsEnabled() bool {
	return g.p.Hy2Obfs == "gecko" || g.p.Hy2Obfs == "salamander"
}

// serverTLS hy2/tuic 入站 TLS（自签证书 + h3 ALPN，共用）
func (g *genOut) serverTLS() map[string]any {
	p := g.p
	return map[string]any{"enabled": true, "server_name": p.SNI, "alpn": []string{"h3"},
		"certificate_path": p.Cert, "key_path": p.Key}
}

func (g *genOut) obfsMap() map[string]any {
	obfs := map[string]any{"type": g.p.Hy2Obfs, "password": g.p.Hy2ObfsPassword}
	if g.p.Hy2Obfs == "gecko" {
		obfs["min_packet_size"] = 512
		obfs["max_packet_size"] = 1200
	}
	return obfs
}

// argoServer ws 临时域名兜底占位符
func (g *genOut) argoServer() string {
	if g.p.ArgoDomainEff != "" {
		return g.p.ArgoDomainEff
	}
	return "TRY_CLOUDFLARE_WS"
}

func (g *genOut) xtls(pr genProto) error {
	p := g.p
	g.addInbound(map[string]any{
		"type": "vless", "tag": "xtls-reality", "listen": "::", "listen_port": pr.Port,
		"users": []any{map[string]any{"uuid": p.UUID, "flow": "xtls-rprx-vision"}},
		"tls":   realityTLS(p.SNI, p.Priv, pr.ShortID, true),
	})
	g.addOutbound("xtls-reality", map[string]any{
		"type": "vless", "tag": p.NodeName + "-xtls-reality", "server": p.ServerIP,
		"server_port": pr.LinkPort, "uuid": p.UUID, "flow": "xtls-rprx-vision",
		"tls": realityTLS(p.SNI, p.Pub, pr.ShortID, false),
	})
	g.links = append(g.links, fmt.Sprintf("vless://%s@%s:%d?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp&headerType=none#%s-xtls-reality",
		p.UUID, linkHost(p.ServerIP), pr.LinkPort, p.SNI, p.Pub, pr.ShortID, p.NodeNameEnc))
	fmt.Fprintf(&g.info, "协议：XTLS + Reality（只留 vision 流控）\n地址：%s 端口：%d UUID：%s SNI：%s PublicKey：%s ShortId：%s\n\n",
		p.ServerIP, pr.Port, p.UUID, p.SNI, p.Pub, pr.ShortID)
	return nil
}

func splitNonEmpty(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v != "" {
			out = append(out, v)
		}
	}
	if out == nil {
		out = []string{}
	}
	return out
}

func (g *genOut) hy2(pr genProto) error {
	p := g.p
	in := map[string]any{
		"type": "hysteria2", "tag": "hysteria2", "listen": "::", "listen_port": pr.Port,
		"users":                   []any{map[string]any{"password": p.UUID}},
		"ignore_client_bandwidth": false, "idle_timeout": "60s", "keep_alive_period": "15s",
		"tls": g.serverTLS(),
	}
	// 服务端不写带宽上限：只保留 ignore_client_bandwidth=false，
	// 完全按客户端上报 Brutal 发包（--hy2-up/down 指客户端上/下行）。
	if g.obfsEnabled() {
		in["obfs"] = g.obfsMap()
	}
	realmID := p.Hy2RealmID
	if p.Hy2Realm && realmID == "" {
		realmID = randHex(16) // 独立随机，绝不用 UUID（避免 realm 会合暴露节点凭证）
	}
	if p.Hy2Realm {
		in["realm"] = g.realmMap(realmID)
	}
	g.addInbound(in)
	out := map[string]any{"type": "hysteria2", "tag": p.NodeName + "-hysteria2", "password": p.UUID}
	if p.Hy2Realm {
		out["realm"] = g.realmMap(realmID)
	} else {
		out["server"] = p.ServerIP
		out["server_port"] = pr.LinkPort
	}
	if p.Hy2Up > 0 {
		out["up_mbps"] = p.Hy2Up // 客户端上行上报
	}
	if p.Hy2Down > 0 {
		out["down_mbps"] = p.Hy2Down // 客户端下行上报
	}
	if p.Hy2Hopping != "" {
		out["server_ports"] = []string{p.Hy2Hopping}
		out["hop_interval"] = "30s"
	}
	if g.obfsEnabled() {
		out["obfs"] = g.obfsMap()
	}
	out["tls"] = g.pinnedTLS()
	g.addOutbound("hysteria2", out)
	link := fmt.Sprintf("hysteria2://%s@%s:%d?sni=%s", p.UUID, linkHost(p.ServerIP), pr.LinkPort, p.SNI) + g.pinSuffix()
	if p.Hy2Hopping != "" {
		link += "&mport=" + strings.Replace(p.Hy2Hopping, ":", "-", 1)
	}
	if g.obfsEnabled() {
		link += "&obfs=" + p.Hy2Obfs + "&obfs-password=" + p.Hy2ObfsPassword
	}
	g.links = append(g.links, link+"#"+p.NodeNameEnc+"-hysteria2")
	fmt.Fprintf(&g.info, "协议：Hysteria2（UDP，obfs=%s，无伪装页）\n地址：%s 端口：%d 密码：%s SNI：%s 混淆密码：%s\n",
		p.Hy2Obfs, p.ServerIP, pr.Port, p.UUID, p.SNI, p.Hy2ObfsPassword)
	if p.Hy2Obfs == "gecko" {
		g.info.WriteString("注意：gecko 需客户端 sing-box >=1.14 或 Mihomo >=1.19.34，v2rayNG 会按 salamander 解析而失败\n")
	}
	if p.Hy2Hopping != "" {
		fmt.Fprintf(&g.info, "端口跳跃：%s\n", p.Hy2Hopping)
	}
	if p.Hy2Realm {
		fmt.Fprintf(&g.info, "Realm 打洞：server_url=%s token=%s\n", p.Hy2RealmURL, p.Hy2RealmToken)
		fmt.Fprintf(&g.info, "注意：普通 hysteria2:// 分享链接不带 realm（上面链接是直连地址，无公网入口时连不上）；realm 客户端请用 sing-box.json 的 hysteria2 出站，或在 Mihomo 里加 realm-opts: {enable: true, server-url: %s, token: %s, realm-id: %s, stun-servers: [%s]}；v2rayN 可填 Hy2RealmUrl: realm://%s@%s/%s（stun 参数按需加）\n",
			p.Hy2RealmURL, p.Hy2RealmToken, realmID, p.Hy2RealmSTUN, p.Hy2RealmToken,
			strings.TrimPrefix(p.Hy2RealmURL, "https://"), realmID)
	}
	g.info.WriteString("\n")
	return nil
}

func (g *genOut) tuic(pr genProto) error {
	p := g.p
	g.addInbound(map[string]any{
		"type": "tuic", "tag": "tuic", "listen": "::", "listen_port": pr.Port,
		"users":              []any{map[string]any{"uuid": p.UUID, "password": p.UUID}},
		"congestion_control": "bbr", "zero_rtt_handshake": false, "heartbeat": "10s",
		"idle_timeout": "60s", "keep_alive_period": "15s",
		"tls": g.serverTLS(),
	})
	g.addOutbound("tuic", map[string]any{
		"type": "tuic", "tag": p.NodeName + "-tuic", "server": p.ServerIP, "server_port": pr.LinkPort,
		"uuid": p.UUID, "password": p.UUID, "congestion_control": "bbr", "udp_relay_mode": "native",
		"zero_rtt_handshake": false, "heartbeat": "10s", "tls": g.pinnedTLS(),
	})
	link := fmt.Sprintf("tuic://%s:%s@%s:%d?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=%s",
		p.UUID, p.UUID, linkHost(p.ServerIP), pr.LinkPort, p.SNI) + g.pinSuffix()
	g.links = append(g.links, link+"#"+p.NodeNameEnc+"-tuic")
	fmt.Fprintf(&g.info, "协议：TUIC v5（UDP + QUIC，BBR，zero_rtt=false）\n地址：%s 端口：%d UUID：%s 密码：%s SNI：%s\n\n",
		p.ServerIP, pr.Port, p.UUID, p.UUID, p.SNI)
	return nil
}

func (g *genOut) ws() error {
	p := g.p
	// ws 只留 Argo：入站听回环 18081，cloudflared 回源；连接地址默认 CDN 优选
	// （SNI/Host=隧道域名），--cdn off 时地址即隧道域名
	wsPath := p.WsPath
	if wsPath == "" {
		wsPath = "/" + randHex(16) + "-vless" // 独立随机串，不含 UUID
	}
	transport := map[string]any{"type": "ws", "path": wsPath, "max_early_data": 2560,
		"early_data_header_name": "Sec-WebSocket-Protocol"}
	mux := map[string]any{"enabled": true, "padding": true}
	g.addInbound(map[string]any{
		"type": "vless", "tag": "vless-ws-tls", "listen": "127.0.0.1", "listen_port": argoOriginPort,
		"users": []any{map[string]any{"uuid": p.UUID}}, "transport": transport, "multiplex": mux,
	})
	tunnel := g.argoServer()
	domain := p.ArgoDomainEff
	if domain == "" {
		domain = "TRY_CLOUDFLARE_WS（临时隧道）"
	}
	fmt.Fprintf(&g.info, "协议：VLESS + WS + TLS（Argo 隧道：cloudflared 回源到本机 18081，类型：%s，隧道域名：%s）\n\n", p.ArgoType, domain)
	server, port := tunnel, 443
	if p.CDNPreferred != "" {
		server, port = p.CDNPreferred, p.CDNPort
	}
	g.addOutbound("vless-ws-tls", map[string]any{
		"type": "vless", "tag": p.NodeName + "-vless-ws-tls", "server": server, "server_port": port,
		"uuid": p.UUID,
		"tls":  map[string]any{"enabled": true, "server_name": tunnel}, // ws 普通 TLS 不带 utls（reality 才需要）
		"transport": map[string]any{"type": "ws", "path": wsPath, "headers": map[string]any{"Host": tunnel},
			"max_early_data": 2560, "early_data_header_name": "Sec-WebSocket-Protocol"},
		"multiplex": mux,
	})
	g.links = append(g.links, fmt.Sprintf("vless://%s@%s:%d?encryption=none&security=tls&sni=%s&type=ws&host=%s&path=%s#%s-vless-ws-tls",
		p.UUID, linkHost(server), port, tunnel, tunnel, jqURI(wsPath), p.NodeNameEnc))
	if p.CDNPreferred != "" {
		fmt.Fprintf(&g.info, "  Argo 隧道链接：连接地址 %s:%d（CDN 优选，SNI/Host=隧道域名 %s，类型：%s）\n", p.CDNPreferred, p.CDNPort, tunnel, p.ArgoType)
		fmt.Fprintf(&g.info, "  注：CDN 优选失效时，把 ws 连接地址改回隧道域名 %s 即可（sb -d 第 4 项可换优选地址或关闭优选）\n\n", tunnel)
	} else {
		fmt.Fprintf(&g.info, "  Argo 隧道链接：%s:443（类型：%s）\n\n", tunnel, p.ArgoType)
	}
	return nil
}

// ---- anytls padding_scheme ----
// sing-box 默认方案：
//   stop=8 / 0=30-30 / 1=100-400 /
//   2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000 /
//   3=9-9,500-1000 / 4..7=500-1000
// 随机化只在默认骨架上温和扰动各范围边界（约 ±10-20%，均值基本不变，
// 不激进放大流量），stop 与 checkpoint 结构保持默认倾向；每台新装
// 方案不同，避免全网同一公开分布。存量方案由 derive 读回复用，不轮换。

func randInt(lo, hi int) int { // 闭区间 [lo,hi]，crypto/rand
	if hi <= lo {
		return lo
	}
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return (lo + hi) / 2
	}
	return lo + int(binary.BigEndian.Uint32(b[:])%uint32(hi-lo+1))
}

// padRange 以默认 [defLo,defHi] 为中心温和扰动：边界各 ±pct%，且保证 lo<hi、
// 宽度不塌缩到默认宽度的 40% 以下（固定值方案 defLo==defHi 时给小宽度）。
func padRange(defLo, defHi, pct int) string {
	if defLo == defHi { // 固定值行：整体小幅平移 + 小宽度展开
		d := defLo * pct / 100
		if d < 1 {
			d = 1
		}
		lo := defLo + randInt(-d, d)
		return fmt.Sprintf("%d-%d", lo, lo+randInt(0, d))
	}
	jitter := func(v int) int {
		d := v * pct / 100
		if d < 1 {
			d = 1
		}
		return randInt(v-d, v+d)
	}
	lo, hi := jitter(defLo), jitter(defHi)
	minW := (defHi - defLo) * 2 / 5
	if minW < 2 {
		minW = 2
	}
	if hi-lo < minW {
		hi = lo + minW
	}
	return fmt.Sprintf("%d-%d", lo, hi)
}

func randomAnyTLSPaddingScheme() []string {
	big := func() string { return padRange(500, 1000, 10) } // 450-550 .. 900-1100
	return []string{
		"stop=8",
		"0=" + padRange(30, 30, 15),
		"1=" + padRange(100, 400, 20),
		"2=" + padRange(400, 500, 10) + ",c," + big() + ",c," + big() + ",c," + big() + ",c," + big(),
		"3=" + padRange(9, 9, 15) + "," + big(),
		"4=" + big(),
		"5=" + big(),
		"6=" + big(),
		"7=" + big(),
	}
}

// validAnyTLSPaddingScheme 存量方案复用前校验：格式须为 stop=N 与
// idx=min-max[,c|min-max...] 行，数值有界、idx 不重复。非法/空视为无方案。
func validAnyTLSPaddingScheme(scheme []string) bool {
	if len(scheme) == 0 || len(scheme) > 64 {
		return false
	}
	seen := map[int]bool{}
	rules := 0
	for _, line := range scheme {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || v == "" {
			return false
		}
		if k == "stop" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 64 {
				return false
			}
			continue
		}
		idx, err := strconv.Atoi(k)
		if err != nil || idx < 0 || idx > 63 || seen[idx] {
			return false
		}
		seen[idx] = true
		rules++
		for _, item := range strings.Split(v, ",") {
			if item == "c" {
				continue
			}
			loS, hiS, ok := strings.Cut(item, "-")
			if !ok {
				return false
			}
			lo, err1 := strconv.Atoi(loS)
			hi, err2 := strconv.Atoi(hiS)
			if err1 != nil || err2 != nil || lo < 0 || hi < lo || hi > 65535 {
				return false
			}
		}
	}
	return rules > 0
}

func (g *genOut) anytls(pr genProto) error {
	p := g.p
	// padding_scheme：存量读回复用（旧客户端不断链），新装/无方案随机生成。
	// 只写入站：sing-box anytls 出站无此字段（写了客户端 check 直接报错），
	// 方案由服务端在 AnyTLS 协议内下发给客户端同步（cmdUpdatePaddingScheme），
	// 客户端（含链接导入）自动采用同一方案，无需在出站/链接里携带。
	scheme := p.AnyTLSPadding
	if !validAnyTLSPaddingScheme(scheme) {
		scheme = randomAnyTLSPaddingScheme()
	}
	g.addInbound(map[string]any{
		"type": "anytls", "tag": "anytls-reality", "listen": "::", "listen_port": pr.Port,
		"users":          []any{map[string]any{"password": p.UUID}},
		"padding_scheme": scheme,
		"tls":            realityTLS(p.SNI, p.Priv, pr.ShortID, true),
	})
	g.addOutbound("anytls-reality", map[string]any{
		"type": "anytls", "tag": p.NodeName + "-anytls-reality", "server": p.ServerIP,
		"server_port": pr.LinkPort, "password": p.UUID,
		"tls": realityTLS(p.SNI, p.Pub, pr.ShortID, false),
	})
	g.links = append(g.links, fmt.Sprintf("anytls://%s@%s:%d?security=reality&sni=%s&pbk=%s&sid=%s&fp=chrome#%s-anytls-reality",
		p.UUID, linkHost(p.ServerIP), pr.LinkPort, p.SNI, p.Pub, pr.ShortID, p.NodeNameEnc))
	fmt.Fprintf(&g.info, "协议：AnyTLS + Reality\n地址：%s 端口：%d 密码：%s SNI：%s PublicKey：%s ShortId：%s\n\n",
		p.ServerIP, pr.Port, p.UUID, p.SNI, p.Pub, pr.ShortID)
	return nil
}

// jq @uri 等价：RFC 3986 unreserved 之外全部 %XX（大写）
func jqURI(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func (g *genOut) naive(pr genProto) error {
	p := g.p
	g.addInbound(map[string]any{
		"type": "naive", "tag": "naive", "listen": "::", "listen_port": pr.Port,
		"quic_congestion_control": "bbr",
		"users":                   []any{map[string]any{"username": p.UUID, "password": p.UUID}},
		"tls":                     map[string]any{"enabled": true, "certificate_path": p.Cert200, "key_path": p.Key},
	})
	certLines := splitNonEmpty(strings.ReplaceAll(p.Cert200Content, "\n", ","))
	mk := func(tag string, quic bool) map[string]any {
		m := map[string]any{
			"type": "naive", "tag": tag, "server": p.ServerIP, "server_port": pr.LinkPort,
			"username": p.UUID, "password": p.UUID,
			"tls": map[string]any{"enabled": true, "server_name": p.SNI, "certificate": certLines},
		}
		if quic {
			m["udp_over_tcp"] = false
			m["quic"] = true
			m["quic_congestion_control"] = "bbr"
		} else {
			m["udp_over_tcp"] = true
			m["quic"] = false
		}
		return m
	}
	g.addOutbound("naive", []any{
		mk(p.NodeName+"-naive-http2", false), mk(p.NodeName+"-naive-quic", true),
	})
	certURL := jqURI(p.Cert200Content)
	g.links = append(g.links,
		fmt.Sprintf("naive+https://%s:%s@%s:%d?uot=1&security=tls&sni=%s&tls_certificate=%s#%s-naive-http2",
			p.UUID, p.UUID, linkHost(p.ServerIP), pr.LinkPort, p.SNI, certURL, p.NodeNameEnc),
		fmt.Sprintf("naive+quic://%s:%s@%s:%d?congestion_control=bbr&security=tls&sni=%s&tls_certificate=%s#%s-naive-quic",
			p.UUID, p.UUID, linkHost(p.ServerIP), pr.LinkPort, p.SNI, certURL, p.NodeNameEnc))
	fmt.Fprintf(&g.info, "协议：NaiveProxy（TCP http2 + UDP quic 两条链接）\n地址：%s 端口：%d 用户名：%s 密码：%s SNI：%s\n证书：%s（200 天自签，链接里已带 tls_certificate 钉住；到期后重跑 generate-config 刷新，记得带原 --uuid）\n注意：不是所有客户端都支持 naive，v2rayN / Shadowrocket 可用，Clash 系一般不行；sing-box 客户端需要带 cronet 库的构建，官方标准包会报 cronet: library not found\n\n",
		p.ServerIP, pr.Port, p.UUID, p.UUID, p.SNI, p.Cert200)
	return nil
}

func (g *genOut) snell(pr genProto) error {
	p := g.p
	g.addInbound(map[string]any{
		"type": "snell", "tag": "snell", "listen": "::", "listen_port": pr.Port,
		"version": 6, "psk": p.UUID, "mode": "default",
	})
	g.addOutbound("snell", map[string]any{
		"type": "snell", "tag": p.NodeName + "-snell", "server": p.ServerIP,
		"server_port": pr.LinkPort, "version": 6, "psk": p.UUID, "mode": "default", "reuse": true,
	})
	b64 := base64.StdEncoding.EncodeToString([]byte(
		fmt.Sprintf("chacha20-ietf-poly1305:%s@%s:%d", p.UUID, linkHost(p.ServerIP), pr.LinkPort)))
	g.links = append(g.links, fmt.Sprintf("snell://%s?version=6&mode=default&reuse=1&udp=1#%s-snell", b64, p.NodeNameEnc))
	fmt.Fprintf(&g.info, "协议：Snell v6（TCP，UDP over TCP 中继）\n地址：%s 端口：%d PSK：%s（mode=default）\n\n",
		p.ServerIP, pr.Port, p.UUID)
	return nil
}

// 模板注入（client-template 占位符替换）、subscription-info 全文组装、
// 服务端 config.json 组装、subscription.b64。

// genInfo：subscription-info 全文组装所需状态
type genInfo struct {
	ConfigDir         string
	PortsLabel        string
	TemplateSource    string
	ArgoTunnelEnabled bool
	ArgoDomain        string
	SubscribeFiles    bool
	PortMap           string
	SubscribeEnabled  bool
	SubscribeToken    string
	DynamicSub        bool
	ArgoFlag          bool
	WarpEnabled       bool
	SubscribeArgo     bool
	AlpineNote        string
}

// validateTemplateData：合法 JSON 对象且含两个占位符才算可用模板（等价旧 jq 校验）
func validateTemplateData(data []byte) bool {
	return parseValidTemplate(data) != nil
}

// parseValidTemplate 校验并返回解析结果（非法返回 nil），供
// mergeClientConfig 只 parse 一次；validateTemplateData 是其 bool 形。
func parseValidTemplate(data []byte) jObj {
	v, err := parseOrdered(data)
	if err != nil {
		return nil
	}
	obj, ok := v.(jObj)
	if !ok {
		return nil
	}
	outs, ok := obj.get("outbounds")
	if !ok {
		return nil
	}
	arr, ok := outs.([]any)
	if !ok {
		return nil
	}
	hasOutbound, hasNode := false, false
	for _, e := range arr {
		if s, ok := e.(string); ok && s == "<OUTBOUND_REPLACE>" {
			hasOutbound = true
		}
		if o, ok := e.(jObj); ok {
			if sub, ok := o.get("outbounds"); ok {
				if subArr, ok := sub.([]any); ok {
					for _, se := range subArr {
						if s, ok := se.(string); ok && s == "<NODE_REPLACE>" {
							hasNode = true
						}
					}
				}
			}
		}
	}
	if !hasOutbound || !hasNode {
		return nil
	}
	return obj
}

// 内嵌兜底模板：Maxrxf/client_template 原文（拉取失败时用；含 http_clients、无 block 出站，1.14 check 通过）。
const embeddedTemplate = `{
  "log": {"level": "error", "output": "box.log", "timestamp": true},
  "dns": {
    "servers": [
      {"type": "h3", "tag": "Remote", "detour": "Manual", "domain_resolver": "Hosts", "server": "cloudflare-dns.com"},
      {"type": "h3", "tag": "Local", "domain_resolver": "Hosts", "server": "dns.alidns.com"},
      {"type": "hosts", "tag": "Hosts", "predefined": {"dns.alidns.com": ["223.5.5.5", "223.6.6.6", "2400:3200::1", "2400:3200:baba::1"], "cloudflare-dns.com": ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"]}},
      {"type": "fakeip", "tag": "FakeIP", "inet4_range": "198.18.0.0/15", "inet6_range": "fc00::/18"}
    ],
    "rules": [
      {"clash_mode": "Global", "server": "Remote"},
      {"clash_mode": "Direct", "server": "Local"},
      {"query_type": ["HTTPS", "SVCB"], "action": "reject"},
      {"rule_set": ["category-ads-all", "openai@ads"], "action": "reject"},
      {"rule_set": "bilibili@!cn", "server": "FakeIP", "rewrite_ttl": 1},
      {"rule_set": "geolocation-cn", "server": "Local"},
      {"rule_set": "geolocation-!cn", "server": "Remote"},
      {"type": "logical", "mode": "and", "rules": [{"query_type": ["A", "AAAA"]}, {"rule_set": "geolocation-!cn", "invert": true}], "action": "evaluate", "server": "Remote", "timeout": "2s"},
      {"match_response": true, "rule_set": "geoip-cn", "server": "Local"},
      {"query_type": ["A", "AAAA"], "server": "FakeIP", "rewrite_ttl": 1}
    ],
    "strategy": "prefer_ipv6", "cache_capacity": 8192,
    "optimistic": {"enabled": true, "timeout": "3d"},
    "reverse_mapping": true, "client_subnet": "202.96.0.0/11"
  },
  "ntp": {"enabled": true, "server": "time.cloudflare.com", "server_port": 123},
  "http_clients": [{"tag": "Manual", "detour": "Manual"}],
  "inbounds": [
    {"type": "tun", "tag": "tun-in", "address": ["172.18.0.1/30", "fdfe:dcba:9876::1/126"], "auto_route": true, "strict_route": true, "platform": {"http_proxy": {"enabled": true, "server": "127.0.0.1", "server_port": 2080}}},
    {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}
  ],
  "outbounds": [
    {"type": "direct", "tag": "Direct"},
    "<OUTBOUND_REPLACE>",
    {"type": "selector", "tag": "Manual", "outbounds": ["Direct", "Automatic", "<NODE_REPLACE>"], "default": "Automatic"},
    {"type": "urltest", "tag": "Automatic", "outbounds": ["<NODE_REPLACE>"], "url": "http://www.gstatic.com/generate_204", "interval": "5m0s", "tolerance": 50},
    {"type": "selector", "tag": "Bilibili@!cn", "outbounds": ["Manual", "<NODE_REPLACE>"]},
    {"type": "selector", "tag": "Microsoft", "outbounds": ["Manual", "Direct", "<NODE_REPLACE>"]},
    {"type": "selector", "tag": "Google", "outbounds": ["Manual", "<NODE_REPLACE>"]},
    {"type": "selector", "tag": "Telegram", "outbounds": ["Manual", "<NODE_REPLACE>"]},
    {"type": "selector", "tag": "ChatGPT", "outbounds": ["Manual", "<NODE_REPLACE>"]}
  ],
  "route": {
    "rules": [
      {"clash_mode": "Global", "outbound": "Manual"},
      {"clash_mode": "Direct", "outbound": "Direct"},
      {"ip_is_private": true, "outbound": "Direct"},
      {"type": "logical", "mode": "or", "rules": [{"domain_suffix": "mtalk.google.com"}, {"rule_set": ["geoip-telegram", "geoip-cn"]}], "invert": true, "action": "sniff"},
      {"type": "logical", "mode": "or", "rules": [{"port": 53}, {"protocol": "dns"}], "action": "hijack-dns"},
      {"protocol": "bittorrent", "outbound": "Direct"},
      {"type": "logical", "mode": "or", "rules": [{"port": 853}, {"network": "udp", "port": 443}, {"protocol": "stun"}], "action": "reject", "no_drop": true},
      {"rule_set": "bilibili@!cn", "outbound": "Bilibili@!cn"},
      {"rule_set": ["geolocation-cn", "microsoft@cn", "google@cn", "private", "cn"], "outbound": "Direct"},
      {"rule_set": "microsoft", "outbound": "Microsoft"},
      {"rule_set": "google", "outbound": "Google"},
      {"rule_set": "telegram", "outbound": "Telegram"},
      {"rule_set": "openai", "outbound": "ChatGPT"},
      {"inbound": "mixed-in", "action": "resolve"},
      {"type": "logical", "mode": "and", "rules": [{"rule_set": "geoip-cn"}, {"rule_set": "geolocation-!cn", "invert": true}], "outbound": "Direct"},
      {"rule_set": "geoip-telegram", "outbound": "Telegram"}
    ],
    "rule_set": [
      {"type": "remote", "tag": ["category-ads-all", "geolocation-!cn", "geolocation-cn", "bilibili@!cn", "microsoft@cn", "openai@ads", "google@cn", "microsoft", "telegram", "private", "google", "openai", "cn"], "format": "binary", "url": "https://raw.githubusercontent.com/nekolsd/sing-geosite/rule-set/{tag}.srs"},
      {"type": "remote", "tag": "geoip-telegram", "format": "binary", "url": "https://raw.githubusercontent.com/nekolsd/geoip/release/srs/telegram.srs"},
      {"type": "remote", "tag": "geoip-cn", "format": "binary", "url": "https://raw.githubusercontent.com/nekolsd/geoip/release/srs/cn.srs"}
    ],
    "final": "Manual", "auto_detect_interface": true,
    "default_http_client": "Manual", "default_domain_resolver": "Local"
  },
  "experimental": {"cache_file": {"enabled": true, "store_fakeip": true, "store_dns": true}}
}
`

// mergeClientConfig：把各协议出站片段按选中顺序注入模板占位符（等价旧 jq 注入）。
// 片段为数组（naive 双出站）时展开；分组 outbounds 里的 <NODE_REPLACE> 换节点 tag 列表。
func (g *genOut) mergeClientConfig() error {
	var nodes []any
	var tags []any
	for _, pr := range g.p.Protocols {
		if !pr.Enabled {
			continue
		}
		for _, f := range g.outbounds[pr.Name] { // ws 未开 Argo 时无出站，跳过
			nodes = append(nodes, f)
			if o, ok := f.(jObj); ok {
				if tag, ok := o.get("tag"); ok {
					tags = append(tags, tag)
				}
			}
		}
	}
	if len(nodes) == 0 {
		return fmt.Errorf("没有可注入的客户端出站")
	}
	tplData, err := os.ReadFile(g.p.TemplateFile)
	if err != nil {
		return err
	}
	obj := parseValidTemplate(tplData)
	if obj == nil {
		return fmt.Errorf("客户端模板非法（占位符丢失或结构非法）")
	}
	for i, pair := range obj {
		if pair.k != "outbounds" {
			continue
		}
		arr, ok := pair.v.([]any)
		if !ok {
			return fmt.Errorf("客户端模板 outbounds 不是数组")
		}
		var merged []any
		for _, e := range arr {
			if s, ok := e.(string); ok && s == "<OUTBOUND_REPLACE>" {
				merged = append(merged, nodes...)
				continue
			}
			if o, ok := e.(jObj); ok {
				for j, p2 := range o {
					if p2.k != "outbounds" {
						continue
					}
					sub, ok := p2.v.([]any)
					if !ok {
						continue
					}
					var newSub []any
					for _, se := range sub {
						if s, ok := se.(string); ok && s == "<NODE_REPLACE>" {
							newSub = append(newSub, tags...)
						} else {
							newSub = append(newSub, se)
						}
					}
					o[j].v = newSub
				}
				merged = append(merged, o)
				continue
			}
			merged = append(merged, e)
		}
		obj[i].v = merged
	}
	outs, _ := obj.get("outbounds")
	if arr, ok := outs.([]any); !ok || len(arr) == 0 {
		return fmt.Errorf("合并后 outbounds 为空")
	}
	return writeFileAtomicSys(filepath.Join(g.dir, "sing-box.json"), marshalOrdered(obj), 0o600)
}

// assembleServerConfig：inbound 片段合并为服务端 config.json（等价旧 jq -s 组装）
func (g *genOut) assembleServerConfig() error {
	inbounds := g.inbounds
	root := jObj{
		{"log", jObj{{"level", "warn"}, {"timestamp", true}}},
		// ntp：Reality 防重放靠时间，无系统 NTP 的小鸡也准；只校 sing-box
		// 内部时钟不写系统，走 direct 不经 warp
		{"ntp", jObj{
			{"enabled", true},
			{"server", "time.apple.com"},
			{"server_port", 123},
			{"interval", "30m0s"},
			{"detour", "direct"},
		}},
		{"inbounds", inbounds},
	}
	if g.p.Warp != nil {
		root = append(root, jPair{"http_clients", warpHTTPClientsObj()})
		root = append(root, jPair{"endpoints", []any{warpEndpointObj(g.p.Warp)}})
	}
	root = append(root, jPair{"outbounds", []any{jObj{{"type", "direct"}, {"tag", "direct"}}}})
	if g.p.Warp != nil {
		root = append(root, jPair{"route", warpRouteObj()})
	}
	// experimental：clash_api（统计开）与 cache_file（WARP 开，持久化
	// 远程规则集+ETag，重启不重下、jsdelivr 不通也能起）合并注入，
	// 两者都关则整段不写。buffer_size 是 sing-box 1.15 字段，服务端
	// 稳定版 1.14 写了会 check 失败；默认 1MB 写缓冲对 256MB 机器
	// 无压力，不写。
	var exp jObj
	if g.p.Warp != nil {
		cachePath := "conf/cache.db"
		if g.p.Info != nil && g.p.Info.ConfigDir != "" {
			cachePath = filepath.Join(g.p.Info.ConfigDir, "conf/cache.db")
		}
		exp = append(exp, jPair{"cache_file", jObj{
			{"enabled", true},
			{"path", cachePath},
		}})
	}
	if g.p.StatsEnabled {
		exp = append(exp, jPair{"clash_api", jObj{
			{"external_controller", fmt.Sprintf("127.0.0.1:%d", g.p.StatsPort)},
			{"secret", g.p.StatsSecret},
		}})
	}
	if len(exp) > 0 {
		root = append(root, jPair{"experimental", exp})
	}
	return writeFileAtomicSys(filepath.Join(g.dir, "config.json"), marshalOrdered(root), 0o600)
}

// assembleInfo：subscription-info 全文（协议段 + 伪装一览 + 订阅链接 + 链接列表），
// 与旧 bash write_generated_outputs 拼接逐字等价
func (g *genOut) assembleInfo(linksText string) string {
	p, in := g.p, g.p.Info
	var b strings.Builder
	b.WriteString(g.info.String())
	fmt.Fprintf(&b, "节点名：%s\n", p.NodeName)
	b.WriteString(`  xtls-reality / anytls-reality：无本地伪装页，靠 Reality 握手转发到 SNI 站伪装
  hysteria2：无伪装页，靠混淆沉默抗探测
  vless-ws-tls：无伪装页，只走 Argo 隧道（连接地址默认 CDN 优选）藏源站 IP
  naive：本身就是 HTTPS 形态，未认证请求不会暴露代理身份
  tuic / snell：无，没有 HTTP 层，无法在自己端口上提供网页
`)
	fmt.Fprintf(&b, "端口：%s\n", in.PortsLabel)
	tplSrc := in.TemplateSource
	if tplSrc == "" {
		tplSrc = "默认"
	}
	fmt.Fprintf(&b, "完整客户端配置：%s/sub/sing-box.json（外部模板 + 出站注入，模板来源：%s；含凭据，权限 600，勿外传）\n", in.ConfigDir, tplSrc)
	if in.ArgoTunnelEnabled && p.ArgoType == "token" {
		wsDomain := p.ArgoDomainEff
		if wsDomain == "" {
			wsDomain = "TRY_CLOUDFLARE_WS"
		}
		fmt.Fprintf(&b, "Argo 隧道：开（类型：token，订阅固定域名：%s，ws 临时域名：%s）\n", in.ArgoDomain, wsDomain)
	} else if in.ArgoTunnelEnabled {
		domain := p.ArgoDomainEff
		if domain == "" {
			domain = "临时隧道"
		}
		fmt.Fprintf(&b, "Argo 隧道：开（类型：%s，域名：%s）\n", p.ArgoType, domain)
	} else {
		b.WriteString("Argo 隧道：关\n")
	}
	if in.WarpEnabled {
		b.WriteString("WARP 出站：开（流媒体+AI 远程规则集分流走 WARP，其余直连；sb -d 第 15 项可关/重新注册）\n")
	} else {
		b.WriteString("WARP 出站：关（--warp true 或 sb -d 第 15 项开启）\n")
	}
	if p.StatsEnabled {
		fmt.Fprintf(&b, "流量统计：开（sb -t 查看，sb -t reset 重置；本地 API 127.0.0.1:%d，纯本地不上报）\n", p.StatsPort)
	} else {
		b.WriteString("流量统计：关（--stats true 或 sb -d 可开启）\n")
	}
	b.WriteString("\n")
	if in.SubscribeFiles {
		fmt.Fprintf(&b, "订阅文件：%s/sub/subscription.txt（明文，每行一个链接）\n", in.ConfigDir)
		fmt.Fprintf(&b, "订阅 base64：%s/sub/subscription.b64（可直接贴给 V2rayN / Clash / Shadowrocket 导入）\n", in.ConfigDir)
	}
	if in.PortMap != "" {
		fmt.Fprintf(&b, "端口映射（内网监听 -> 外网链接）：映射列表 %s（与协议顺序对齐，空位=同号；共用内网端口的协议共用外网端口，ws 走 Argo 不占位）\n\n", in.PortMap)
	}
	if in.SubscribeEnabled {
		subDomain := "TRY_CLOUDFLARE_SUB"
		if p.ArgoType == "json" || p.ArgoType == "token" {
			subDomain = in.ArgoDomain
		}
		b.WriteString("订阅链接（经 Argo 隧道，含全部凭据，勿外传）：\n")
		fmt.Fprintf(&b, "  订阅（单链接自动分格式：sing-box 客户端得 JSON，Throne 等得 base64）：https://%s/%s/sub\n", subDomain, in.SubscribeToken)
		b.WriteString("  手动指定格式（兜底）：在上面链接后加 ?format=txt|sing-box（txt=明文，sing-box=完整 JSON 配置）\n")
		if in.DynamicSub {
			b.WriteString("  动态订阅：开（用域名/IPv4/IPv6 访问订阅，直连节点地址换成该 Host，ws 不变）\n")
		} else {
			b.WriteString("  动态订阅：关（--dynamic-sub true 或 sb -d 第 13 项开启）\n")
		}
		if p.ArgoType == "token" {
			fmt.Fprintf(&b, "  注：Token 模式订阅走固定域名，Cloudflare 面板 ingress 需把固定域名 %s 路由指向 http://127.0.0.1:%d（sb-agent 分流口）；ws 走独立临时隧道，域名重启会变，守护自动刷新 ws 链接，客户端靠固定订阅链接更新即可\n", in.ArgoDomain, agentPort)
		} else if p.ArgoType == "temp" {
			b.WriteString("  注：订阅与 ws 共用同一临时隧道域名（sb-agent 分流），域名重启会变，守护自动刷新上面的链接\n")
		}
	} else if in.ArgoFlag && !in.SubscribeArgo {
		fmt.Fprintf(&b, "订阅链接：已关闭（--subscribe-argo false / sb -d 可开启）；本地订阅文件仍在 %s 下\n", in.ConfigDir)
	} else {
		fmt.Fprintf(&b, "订阅链接：无（Argo 未开启，订阅无外部访问；本地订阅文件在 %s 下，开启 Argo 后自动带上）\n", in.ConfigDir)
	}
	b.WriteString("\n")
	if in.AlpineNote != "" {
		b.WriteString("\n" + in.AlpineNote)
		if !strings.HasSuffix(in.AlpineNote, "\n") {
			b.WriteString("\n")
		}
	}
	b.WriteString("链接：\n")
	b.WriteString(linksText)
	return b.String()
}

// writeGenExtras：links/info/config/b64/client 产物（原子写，统一走 writeFileAtomicSys）
func (g *genOut) writeGenExtras() error {
	linksText := strings.Join(g.links, "\n") + "\n"
	if err := writeFileAtomicSys(filepath.Join(g.dir, "links.txt"), []byte(linksText), 0o600); err != nil {
		return err
	}
	if err := writeFileAtomicSys(filepath.Join(g.dir, "subscription.b64"),
		[]byte(base64.StdEncoding.EncodeToString([]byte(linksText))), 0o600); err != nil {
		return err
	}
	if err := g.assembleServerConfig(); err != nil {
		return err
	}
	info := g.info.String()
	if g.p.Info != nil {
		info = g.assembleInfo(linksText)
	}
	if err := writeFileAtomicSys(filepath.Join(g.dir, "info.txt"), []byte(info), 0o600); err != nil {
		return err
	}
	if g.p.TemplateFile != "" {
		// 模板注入失败不拖垮服务端生成：不产 sing-box.json，调用方按缺失处理
		_ = g.mergeClientConfig()
	}
	return nil
}
