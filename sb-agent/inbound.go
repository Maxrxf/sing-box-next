package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// 七协议入站/出站/分享链接生成（内存收集片段），含 anytls padding 随机方案。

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
	WSPath          string   // ws path（/xxx-vless，独立随机串不含 UUID；空=生成时随机）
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

// inboundBase/outboundBase 七协议片段公共骨架：入站 type/tag/listen/
// listen_port、出站 type/tag（节点名-后缀）。协议专属字段在骨架上
// 赋值补齐；map 键序由 toOrdered 排序，产物字节与整表字面量一致。
func (g *genOut) inboundBase(typ, tag, listen string, port int) map[string]any {
	return map[string]any{"type": typ, "tag": tag, "listen": listen, "listen_port": port}
}
func (g *genOut) outboundBase(typ, suffix string) map[string]any {
	return map[string]any{"type": typ, "tag": g.p.NodeName + "-" + suffix}
}

// withServer 给出站骨架补 server/server_port（realm 等无直连地址的
// 出站不调用），返回同一 map 便于链式赋值。
func withServer(m map[string]any, host string, port int) map[string]any {
	m["server"], m["server_port"] = host, port
	return m
}

// addLink 分享链接统一形态 scheme://cred@host:port?query#节点名-后缀；
// query 由调用方按原参数顺序拼好（顺序即产物，不重排），host 的
// IPv6 方括号由 linkHost 处理。snell 链接形态特殊（base64 载荷）不走此路。
func (g *genOut) addLink(scheme, cred, host string, port int, query, suffix string) {
	g.links = append(g.links, fmt.Sprintf("%s://%s@%s:%d?%s#%s-%s",
		scheme, cred, linkHost(host), port, query, g.p.NodeNameEnc, suffix))
}

// infof 往 info 全文追加格式化文本（协议段文案逐字保留在调用点）。
func (g *genOut) infof(format string, args ...any) {
	fmt.Fprintf(&g.info, format, args...)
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
	if p.WSPath != "" && !validWSPath(p.WSPath) {
		return fmt.Errorf("WSPath 格式非法（须 /xxx-vless）：%s", p.WSPath)
	}
	g := &genOut{p: p, dir: dir, outbounds: map[string][]any{}}
	for _, pr := range p.Protocols {
		if !pr.Enabled {
			continue
		}
		def, ok := protoByName(pr.Name)
		if !ok {
			return fmt.Errorf("未知协议 %s", pr.Name)
		}
		if err := def.gen(g, pr); err != nil {
			return err
		}
	}
	return g.writeGenExtras()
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
	in := g.inboundBase("vless", "xtls-reality", "::", pr.Port)
	in["users"] = []any{map[string]any{"uuid": p.UUID, "flow": "xtls-rprx-vision"}}
	in["tls"] = realityTLS(p.SNI, p.Priv, pr.ShortID, true)
	g.addInbound(in)
	out := withServer(g.outboundBase("vless", "xtls-reality"), p.ServerIP, pr.LinkPort)
	out["uuid"], out["flow"] = p.UUID, "xtls-rprx-vision"
	out["tls"] = realityTLS(p.SNI, p.Pub, pr.ShortID, false)
	g.addOutbound("xtls-reality", out)
	g.addLink("vless", p.UUID, p.ServerIP, pr.LinkPort,
		"encryption=none&flow=xtls-rprx-vision&security=reality&sni="+p.SNI+"&fp=chrome&pbk="+p.Pub+"&sid="+pr.ShortID+"&type=tcp&headerType=none",
		"xtls-reality")
	g.infof("协议：XTLS + Reality（只留 vision 流控）\n地址：%s 端口：%d UUID：%s SNI：%s PublicKey：%s ShortId：%s\n\n",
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
	in := g.inboundBase("hysteria2", "hysteria2", "::", pr.Port)
	in["users"] = []any{map[string]any{"password": p.UUID}}
	in["ignore_client_bandwidth"], in["idle_timeout"], in["keep_alive_period"] = false, "60s", "15s"
	in["tls"] = g.serverTLS()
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
	out := g.outboundBase("hysteria2", "hysteria2")
	out["password"] = p.UUID
	if p.Hy2Realm {
		out["realm"] = g.realmMap(realmID)
	} else {
		withServer(out, p.ServerIP, pr.LinkPort)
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
	query := "sni=" + p.SNI + g.pinSuffix()
	if p.Hy2Hopping != "" {
		query += "&mport=" + strings.Replace(p.Hy2Hopping, ":", "-", 1)
	}
	if g.obfsEnabled() {
		query += "&obfs=" + p.Hy2Obfs + "&obfs-password=" + p.Hy2ObfsPassword
	}
	g.addLink("hysteria2", p.UUID, p.ServerIP, pr.LinkPort, query, "hysteria2")
	g.infof("协议：Hysteria2（UDP，obfs=%s，无伪装页）\n地址：%s 端口：%d 密码：%s SNI：%s 混淆密码：%s\n",
		p.Hy2Obfs, p.ServerIP, pr.Port, p.UUID, p.SNI, p.Hy2ObfsPassword)
	if p.Hy2Obfs == "gecko" {
		g.info.WriteString("注意：gecko 需客户端 sing-box >=1.14 或 Mihomo >=1.19.34，v2rayNG 会按 salamander 解析而失败\n")
	}
	if p.Hy2Hopping != "" {
		g.infof("端口跳跃：%s\n", p.Hy2Hopping)
	}
	if p.Hy2Realm {
		g.infof("Realm 打洞：server_url=%s token=%s\n", p.Hy2RealmURL, p.Hy2RealmToken)
		g.infof("注意：普通 hysteria2:// 分享链接不带 realm（上面链接是直连地址，无公网入口时连不上）；realm 客户端请用 sing-box.json 的 hysteria2 出站，或在 Mihomo 里加 realm-opts: {enable: true, server-url: %s, token: %s, realm-id: %s, stun-servers: [%s]}；v2rayN 可填 Hy2RealmUrl: realm://%s@%s/%s（stun 参数按需加）\n",
			p.Hy2RealmURL, p.Hy2RealmToken, realmID, p.Hy2RealmSTUN, p.Hy2RealmToken,
			strings.TrimPrefix(p.Hy2RealmURL, "https://"), realmID)
	}
	g.info.WriteString("\n")
	return nil
}

func (g *genOut) tuic(pr genProto) error {
	p := g.p
	in := g.inboundBase("tuic", "tuic", "::", pr.Port)
	in["users"] = []any{map[string]any{"uuid": p.UUID, "password": p.UUID}}
	in["congestion_control"], in["zero_rtt_handshake"], in["heartbeat"] = "bbr", false, "10s"
	in["idle_timeout"], in["keep_alive_period"] = "60s", "15s"
	in["tls"] = g.serverTLS()
	g.addInbound(in)
	out := withServer(g.outboundBase("tuic", "tuic"), p.ServerIP, pr.LinkPort)
	out["uuid"], out["password"] = p.UUID, p.UUID
	out["congestion_control"], out["udp_relay_mode"] = "bbr", "native"
	out["zero_rtt_handshake"], out["heartbeat"], out["tls"] = false, "10s", g.pinnedTLS()
	g.addOutbound("tuic", out)
	g.addLink("tuic", p.UUID+":"+p.UUID, p.ServerIP, pr.LinkPort,
		"congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni="+p.SNI+g.pinSuffix(), "tuic")
	g.infof("协议：TUIC v5（UDP + QUIC，BBR，zero_rtt=false）\n地址：%s 端口：%d UUID：%s 密码：%s SNI：%s\n\n",
		p.ServerIP, pr.Port, p.UUID, p.UUID, p.SNI)
	return nil
}

func (g *genOut) ws() error {
	p := g.p
	// ws 只留 Argo：入站听回环 18081，cloudflared 回源；连接地址默认 CDN 优选
	// （SNI/Host=隧道域名），--cdn off 时地址即隧道域名
	wsPath := p.WSPath
	if wsPath == "" {
		wsPath = "/" + randHex(16) + "-vless" // 独立随机串，不含 UUID
	}
	transport := map[string]any{"type": "ws", "path": wsPath, "max_early_data": 2560,
		"early_data_header_name": "Sec-WebSocket-Protocol"}
	mux := map[string]any{"enabled": true, "padding": true}
	in := g.inboundBase("vless", "vless-ws-tls", "127.0.0.1", argoOriginPort)
	in["users"] = []any{map[string]any{"uuid": p.UUID}}
	in["transport"], in["multiplex"] = transport, mux
	g.addInbound(in)
	tunnel := g.argoServer()
	domain := p.ArgoDomainEff
	if domain == "" {
		domain = "TRY_CLOUDFLARE_WS（临时隧道）"
	}
	g.infof("协议：VLESS + WS + TLS（Argo 隧道：cloudflared 回源到本机 18081，类型：%s，隧道域名：%s）\n\n", p.ArgoType, domain)
	server, port := tunnel, 443
	if p.CDNPreferred != "" {
		server, port = p.CDNPreferred, p.CDNPort
	}
	out := withServer(g.outboundBase("vless", "vless-ws-tls"), server, port)
	out["uuid"] = p.UUID
	out["tls"] = map[string]any{"enabled": true, "server_name": tunnel} // ws 普通 TLS 不带 utls（reality 才需要）
	out["transport"] = map[string]any{"type": "ws", "path": wsPath, "headers": map[string]any{"Host": tunnel},
		"max_early_data": 2560, "early_data_header_name": "Sec-WebSocket-Protocol"}
	out["multiplex"] = mux
	g.addOutbound("vless-ws-tls", out)
	g.addLink("vless", p.UUID, server, port,
		"encryption=none&security=tls&sni="+tunnel+"&type=ws&host="+tunnel+"&path="+jqURI(wsPath),
		"vless-ws-tls")
	if p.CDNPreferred != "" {
		g.infof("  Argo 隧道链接：连接地址 %s:%d（CDN 优选，SNI/Host=隧道域名 %s，类型：%s）\n", p.CDNPreferred, p.CDNPort, tunnel, p.ArgoType)
		g.infof("  注：CDN 优选失效时，把 ws 连接地址改回隧道域名 %s 即可（sb -d 第 4 项可换优选地址或关闭优选）\n\n", tunnel)
	} else {
		g.infof("  Argo 隧道链接：%s:443（类型：%s）\n\n", tunnel, p.ArgoType)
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
	in := g.inboundBase("anytls", "anytls-reality", "::", pr.Port)
	in["users"] = []any{map[string]any{"password": p.UUID}}
	in["padding_scheme"] = scheme
	in["tls"] = realityTLS(p.SNI, p.Priv, pr.ShortID, true)
	g.addInbound(in)
	out := withServer(g.outboundBase("anytls", "anytls-reality"), p.ServerIP, pr.LinkPort)
	out["password"] = p.UUID
	out["tls"] = realityTLS(p.SNI, p.Pub, pr.ShortID, false)
	g.addOutbound("anytls-reality", out)
	g.addLink("anytls", p.UUID, p.ServerIP, pr.LinkPort,
		"security=reality&sni="+p.SNI+"&pbk="+p.Pub+"&sid="+pr.ShortID+"&fp=chrome",
		"anytls-reality")
	g.infof("协议：AnyTLS + Reality\n地址：%s 端口：%d 密码：%s SNI：%s PublicKey：%s ShortId：%s\n\n",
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
	in := g.inboundBase("naive", "naive", "::", pr.Port)
	in["quic_congestion_control"] = "bbr"
	in["users"] = []any{map[string]any{"username": p.UUID, "password": p.UUID}}
	in["tls"] = map[string]any{"enabled": true, "certificate_path": p.Cert200, "key_path": p.Key}
	g.addInbound(in)
	certLines := splitNonEmpty(strings.ReplaceAll(p.Cert200Content, "\n", ","))
	mk := func(suffix string, quic bool) map[string]any {
		m := withServer(g.outboundBase("naive", suffix), p.ServerIP, pr.LinkPort)
		m["username"], m["password"] = p.UUID, p.UUID
		m["tls"] = map[string]any{"enabled": true, "server_name": p.SNI, "certificate": certLines}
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
		mk("naive-http2", false), mk("naive-quic", true),
	})
	certURL := jqURI(p.Cert200Content)
	g.addLink("naive+https", p.UUID+":"+p.UUID, p.ServerIP, pr.LinkPort,
		"uot=1&security=tls&sni="+p.SNI+"&tls_certificate="+certURL, "naive-http2")
	g.addLink("naive+quic", p.UUID+":"+p.UUID, p.ServerIP, pr.LinkPort,
		"congestion_control=bbr&security=tls&sni="+p.SNI+"&tls_certificate="+certURL, "naive-quic")
	g.infof("协议：NaiveProxy（TCP http2 + UDP quic 两条链接）\n地址：%s 端口：%d 用户名：%s 密码：%s SNI：%s\n证书：%s（200 天自签，链接里已带 tls_certificate 钉住；到期后重跑 generate-config 刷新，记得带原 --uuid）\n注意：不是所有客户端都支持 naive，v2rayN / Shadowrocket 可用，Clash 系一般不行；sing-box 客户端需要带 cronet 库的构建，官方标准包会报 cronet: library not found\n\n",
		p.ServerIP, pr.Port, p.UUID, p.UUID, p.SNI, p.Cert200)
	return nil
}

func (g *genOut) snell(pr genProto) error {
	p := g.p
	in := g.inboundBase("snell", "snell", "::", pr.Port)
	in["version"], in["psk"], in["mode"] = 6, p.UUID, "default"
	g.addInbound(in)
	out := withServer(g.outboundBase("snell", "snell"), p.ServerIP, pr.LinkPort)
	out["version"], out["psk"], out["mode"], out["reuse"] = 6, p.UUID, "default", true
	g.addOutbound("snell", out)
	b64 := base64.StdEncoding.EncodeToString([]byte(
		fmt.Sprintf("chacha20-ietf-poly1305:%s@%s:%d", p.UUID, linkHost(p.ServerIP), pr.LinkPort)))
	g.links = append(g.links, fmt.Sprintf("snell://%s?version=6&mode=default&reuse=1&udp=1#%s-snell", b64, p.NodeNameEnc))
	g.infof("协议：Snell v6（TCP，UDP over TCP 中继）\n地址：%s 端口：%d PSK：%s（mode=default）\n\n",
		p.ServerIP, pr.Port, p.UUID)
	return nil
}

// 模板注入（client-template 占位符替换）、subscription-info 全文组装、
// 服务端 config.json 组装、subscription.b64。

// genInfo：subscription-info 全文组装所需状态

// WARP 出站：agent 内置注册 Cloudflare WARP（无 warp-cli、无新进程），
// 账号存 .warp.json（600）复用不重复注册；生成时注入 wireguard
// endpoint + 远程 geosite 规则集分流（流媒体+AI 走 warp，其余直连）。

// warpRegURL 注册接口（SB_WARP_REG_URL 可覆盖，测试 mock 用）
func warpRegURL() string {
	return envOr("SB_WARP_REG_URL", "https://api.cloudflareclient.com/v0a2158/reg")
}

// warpRuleSets 分流预设：流媒体 + AI（SagerNet sing-geosite 官方规则集，
// 2027-01-01 逐个核对 .srs 存在）
var warpRuleSets = []string{
	"netflix", "disney", "hbo", "spotify", "youtube",
	"openai", "anthropic", "google-gemini",
}

type warpAccount struct {
	PrivateKey    string `json:"private_key"`
	AddressV4     string `json:"address_v4"`
	AddressV6     string `json:"address_v6,omitempty"`
	PeerPublicKey string `json:"peer_public_key"`
	PeerEndpoint  string `json:"peer_endpoint"` // host:port
	Reserved      []int  `json:"reserved,omitempty"`
	// device_id/token 只写不读已删：Token 不再落盘，旧 .warp.json
	// 里的多余字段 Unmarshal 时忽略。
}

// validWGKey WireGuard 密钥须 base64 的 32 字节（任意非空串曾
// 一路落盘、到 sing-box 启动才 FATAL）。
func validWGKey(s string) bool {
	raw, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(raw) == 32
}

func (w *warpAccount) valid() bool {
	if w == nil || !validWGKey(w.PrivateKey) || !validWGKey(w.PeerPublicKey) {
		return false
	}
	if ip := net.ParseIP(w.AddressV4); ip == nil || ip.To4() == nil ||
		ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	if w.AddressV6 != "" {
		if ip := net.ParseIP(w.AddressV6); ip == nil || ip.To4() != nil ||
			ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
			return false
		}
	}
	host, port, err := net.SplitHostPort(w.PeerEndpoint)
	if err != nil || !validHostOrIP(host) || !vPort(port) {
		return false
	}
	if len(w.Reserved) != 0 && len(w.Reserved) != 3 {
		return false
	}
	for _, v := range w.Reserved {
		if v < 0 || v > 255 {
			return false
		}
	}
	return true
}

func (a *app) loadWarpAccount() *warpAccount {
	data, err := os.ReadFile(a.warpFile())
	if err != nil {
		return nil
	}
	var w warpAccount
	if json.Unmarshal(data, &w) != nil || !w.valid() {
		return nil
	}
	return &w
}

// ensureWarp WARP 开时返回可用账号：存量复用，缺失/损坏/强制时重新注册。
// 关闭时返回 nil 且不注册不读文件。
func (a *app) ensureWarp() (*warpAccount, error) {
	if !a.warp.or(false) {
		return nil, nil
	}
	if !a.warpForce {
		if w := a.loadWarpAccount(); w != nil {
			return w, nil
		}
	}
	w, err := registerWarp()
	if err != nil {
		return nil, err
	}
	data, _ := json.MarshalIndent(w, "", " ")
	if err := os.MkdirAll(a.configDir, 0o700); err != nil {
		return nil, err
	}
	if err := writeFileAtomicSys(a.warpFile(), append(data, '\n'), 0o600); err != nil {
		return nil, fmt.Errorf("保存 WARP 账号失败: %w", err)
	}
	a.warpForce = false
	a.infof("WARP 已注册（账号存 .warp.json，复用不重复注册）")
	return w, nil
}

// registerWarp 调 Cloudflare WARP 注册接口拿 wireguard 密钥/地址/peer
func registerWarp() (*warpAccount, error) {
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		return nil, err
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64 // wireguard 私钥 clamp
	key, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pub := key.PublicKey().Bytes()
	body, _ := json.Marshal(map[string]string{
		"key":           base64.StdEncoding.EncodeToString(pub),
		"install_id":    "",
		"fcm_token":     "",
		"tos":           time.Now().UTC().Format(time.RFC3339),
		"model":         "PC",
		"serial_number": "",
		"locale":        "en_US",
	})
	req, err := http.NewRequest(http.MethodPost, warpRegURL(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("CF-Client-Version", "a-6.33-3596")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	client := secureHTTPClient(30 * time.Second) // 禁 https->http 降级重定向，与下载链一致
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("WARP 注册请求失败: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("WARP 注册失败 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return parseWarpRegResponse(data, base64.StdEncoding.EncodeToString(priv))
}

// parseWarpRegResponse 解析注册响应（独立函数便于 mock 测试）
func parseWarpRegResponse(data []byte, privB64 string) (*warpAccount, error) {
	// 响应无 result 包装（顶层即账号对象）；兼容带包装的旧格式
	var wrap struct {
		Result json.RawMessage `json:"result"`
	}
	if json.Unmarshal(data, &wrap) == nil && len(wrap.Result) > 0 {
		data = wrap.Result
	}
	var r struct {
		Config struct {
			ClientID  string `json:"client_id"`
			Interface struct {
				Addresses struct {
					V4 string `json:"v4"`
					V6 string `json:"v6"`
				} `json:"addresses"`
			} `json:"interface"`
			Peers []struct {
				PublicKey string `json:"public_key"`
				Endpoint  struct {
					Host string `json:"host"`
					V4   string `json:"v4"`
					V6   string `json:"v6"`
				} `json:"endpoint"`
			} `json:"peers"`
		} `json:"config"`
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("WARP 注册响应解析失败: %w", err)
	}
	cfg := r.Config
	if len(cfg.Peers) == 0 {
		return nil, fmt.Errorf("WARP 注册响应缺 peers")
	}
	peer := cfg.Peers[0]
	endpoint := peer.Endpoint.Host
	if endpoint == "" {
		endpoint = peer.Endpoint.V4
	}
	if endpoint != "" {
		if _, _, err := net.SplitHostPort(endpoint); err != nil {
			endpoint = net.JoinHostPort(strings.Trim(endpoint, "[]"), "2408")
		}
	}
	w := &warpAccount{
		PrivateKey:    privB64,
		AddressV4:     cfg.Interface.Addresses.V4,
		AddressV6:     cfg.Interface.Addresses.V6,
		PeerPublicKey: peer.PublicKey,
		PeerEndpoint:  endpoint,
	}
	if cfg.ClientID != "" {
		raw, err := base64.StdEncoding.DecodeString(cfg.ClientID)
		if err != nil || len(raw) != 3 {
			return nil, fmt.Errorf("WARP 注册响应 client_id 非法（须 base64 的 3 字节 reserved）")
		}
		for _, b := range raw {
			w.Reserved = append(w.Reserved, int(b))
		}
	}
	if !w.valid() {
		return nil, fmt.Errorf("WARP 注册响应字段不完整（地址/peer/endpoint 缺失）")
	}
	return w, nil
}

// warpEndpointObj 组 wireguard endpoint 片段（sing-box 1.11+ endpoints 段）
func warpEndpointObj(w *warpAccount) jObj {
	addrs := []any{w.AddressV4 + "/32"}
	if w.AddressV6 != "" {
		addrs = append(addrs, w.AddressV6+"/128")
	}
	host, portStr, _ := net.SplitHostPort(w.PeerEndpoint)
	port, _ := strconv.Atoi(portStr)
	peer := jObj{
		{"address", host},
		{"port", port},
		{"public_key", w.PeerPublicKey},
		// allowed_ips 双栈全路由：1.15 起省略默认双栈，但 1.14
		// check 报 missing allowed ips，必须显式写。
		{"allowed_ips", []any{"0.0.0.0/0", "::/0"}},
	}
	if len(w.Reserved) > 0 {
		res := make([]any, len(w.Reserved))
		for i, v := range w.Reserved {
			res[i] = v
		}
		peer = append(peer, jPair{"reserved", res})
	}
	return jObj{
		{"type", "wireguard"},
		{"tag", "warp"},
		{"mtu", 1280},
		{"address", addrs},
		{"private_key", w.PrivateKey},
		{"peers", []any{peer}},
	}
}

// warpHTTPClientsObj 组顶层 http_clients：规则集下载直连，避免经
// warp 自身下载的环路（sing-box 1.14 起 download_detour 弃用，
// 1.16 移除，改 http_clients + route.default_http_client）。
// 不写 detour：http_client 无 detour 即直连拨号；写 detour:"direct"
// 指向空 direct 出站（无 dial 选项）会在 1.14.13 启动时 FATAL
// "detour to an empty direct outbound makes no sense"（check 不报）。
func warpHTTPClientsObj() []any {
	return []any{jObj{
		{"tag", "rule-set-direct"},
	}}
}

// warpRouteObj 组 route 段：远程 geosite 规则集命中走 warp，final 直连。
// sing-box 1.14 起 tag 接受数组，一次定义多个共享选项的规则集，
// url 中 {tag} 占位符逐个替换；update_interval 省略即默认 1d。
func warpRouteObj() jObj {
	tags := make([]any, 0, len(warpRuleSets))
	for _, name := range warpRuleSets {
		tags = append(tags, "geosite-"+name)
	}
	return jObj{
		{"rules", []any{
			jObj{{"action", "sniff"}},
			jObj{{"rule_set", tags}, {"outbound", "warp"}},
		}},
		{"rule_set", []any{jObj{
			{"type", "remote"},
			{"tag", tags},
			{"url", "https://testingcf.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/{tag}.srs"},
		}}},
		{"default_http_client", "rule-set-direct"},
		{"final", "direct"},
	}
}
