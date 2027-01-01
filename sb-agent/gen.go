package main

// 配置生成核心（原 bash gen_inbound_* 七函数迁入）：入站/出站片段内存收集，
// 产物 links.txt、info.txt、config.json、sing-box.json、subscription.b64。

import (
	"encoding/base64"
	"fmt"
	"os"
	"strings"
)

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
	ArgoEnabled     bool
	ArgoType        string
	ArgoDomainEff   string
	CDNHost         string
	CDNPort         int
	CDNPreferred    string // Argo ws 连接地址优选（SNI/Host 仍隧道域名）；空=地址即隧道域名
	VlessDomain     string
	// 阶段 4：模板注入 / info 全文 / 服务端 config 组装
	TemplateFile string
	StatsEnabled bool
	StatsSecret  string
	StatsPort    int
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
	g := &genOut{p: p, dir: dir, outbounds: map[string][]any{}}
	for i, pr := range p.Protocols {
		if !pr.Enabled {
			continue
		}
		if err := g.genOne(i, pr); err != nil {
			return err
		}
	}
	return g.writeGenExtras()
}

func (g *genOut) genOne(i int, pr genProto) error {
	switch pr.Name {
	case "xtls-reality":
		return g.xtls(i, pr)
	case "hysteria2":
		return g.hy2(i, pr)
	case "tuic":
		return g.tuic(i, pr)
	case "vless-ws-tls":
		return g.ws(i, pr)
	case "anytls-reality":
		return g.anytls(i, pr)
	case "naive":
		return g.naive(i, pr)
	case "snell":
		return g.snell(i, pr)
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

// pinnedTLS hy2/tuic 客户端 TLS（pin 或 insecure）
func (g *genOut) pinnedTLS() map[string]any {
	tls := map[string]any{"enabled": true, "server_name": g.p.SNI, "alpn": []string{"h3"}}
	if g.p.PinB64 != "" {
		tls["certificate_public_key_sha256"] = []string{g.p.PinB64}
	} else {
		tls["insecure"] = true
	}
	return tls
}

// pinSuffix 链接 pin 后缀（insecure 参数名各协议不同）
func (g *genOut) pinSuffix(insecureName string) string {
	if g.p.PinB64 != "" {
		return "&pinSHA256=" + g.p.PinHex
	}
	return "&" + insecureName + "=1"
}

func (g *genOut) realmMap(realmID string) map[string]any {
	p := g.p
	return map[string]any{"server_url": p.Hy2RealmURL, "token": p.Hy2RealmToken,
		"realm_id": realmID, "stun_servers": splitNonEmpty(p.Hy2RealmSTUN)}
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

func (g *genOut) xtls(i int, pr genProto) error {
	p := g.p
	g.addInbound(map[string]any{
		"type": "vless", "tag": "xtls-reality", "listen": "::", "listen_port": pr.Port,
		"tcp_fast_open": true,
		"users":         []any{map[string]any{"uuid": p.UUID, "flow": "xtls-rprx-vision"}},
		"tls":           realityTLS(p.SNI, p.Priv, pr.ShortID, true),
	})
	g.addOutbound("xtls-reality", map[string]any{
		"type": "vless", "tag": p.NodeName + "-xtls-reality", "server": p.ServerIP,
		"server_port": pr.LinkPort, "uuid": p.UUID, "flow": "xtls-rprx-vision",
		"tls": realityTLS(p.SNI, p.Pub, pr.ShortID, false),
	})
	g.links = append(g.links, fmt.Sprintf("vless://%s@%s:%d?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp&headerType=none#%s-xtls-reality",
		p.UUID, p.ServerIP, pr.LinkPort, p.SNI, p.Pub, pr.ShortID, p.NodeNameEnc))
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

func (g *genOut) hy2(i int, pr genProto) error {
	p := g.p
	in := map[string]any{
		"type": "hysteria2", "tag": "hysteria2", "listen": "::", "listen_port": pr.Port,
		"users":                   []any{map[string]any{"password": p.UUID}},
		"ignore_client_bandwidth": false, "idle_timeout": "60s", "keep_alive_period": "15s",
		"tls": map[string]any{"enabled": true, "server_name": p.SNI, "alpn": []string{"h3"},
			"certificate_path": p.Cert, "key_path": p.Key},
	}
	if p.Hy2Up > 0 {
		in["up_mbps"] = p.Hy2Up
	}
	if p.Hy2Down > 0 {
		in["down_mbps"] = p.Hy2Down
	}
	if p.Hy2Obfs == "gecko" || p.Hy2Obfs == "salamander" {
		in["obfs"] = g.obfsMap()
	}
	realmID := p.Hy2RealmID
	if realmID == "" {
		realmID = p.UUID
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
	if p.Hy2Down > 0 {
		out["up_mbps"] = p.Hy2Down
	}
	if p.Hy2Up > 0 {
		out["down_mbps"] = p.Hy2Up
	}
	if p.Hy2Hopping != "" {
		out["server_ports"] = []string{p.Hy2Hopping}
		out["hop_interval"] = "30s"
	}
	if p.Hy2Obfs != "none" {
		out["obfs"] = g.obfsMap()
	}
	out["tls"] = g.pinnedTLS()
	g.addOutbound("hysteria2", out)
	link := fmt.Sprintf("hysteria2://%s@%s:%d?sni=%s", p.UUID, p.ServerIP, pr.LinkPort, p.SNI) + g.pinSuffix("insecure")
	if p.Hy2Hopping != "" {
		link += "&mport=" + strings.Replace(p.Hy2Hopping, ":", "-", 1)
	}
	if p.Hy2Obfs != "none" {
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

func (g *genOut) tuic(i int, pr genProto) error {
	p := g.p
	g.addInbound(map[string]any{
		"type": "tuic", "tag": "tuic", "listen": "::", "listen_port": pr.Port,
		"users":              []any{map[string]any{"uuid": p.UUID, "password": p.UUID}},
		"congestion_control": "bbr", "zero_rtt_handshake": false, "heartbeat": "10s",
		"idle_timeout": "60s", "keep_alive_period": "15s",
		"tls": map[string]any{"enabled": true, "server_name": p.SNI, "alpn": []string{"h3"},
			"certificate_path": p.Cert, "key_path": p.Key},
	})
	g.addOutbound("tuic", map[string]any{
		"type": "tuic", "tag": p.NodeName + "-tuic", "server": p.ServerIP, "server_port": pr.LinkPort,
		"uuid": p.UUID, "password": p.UUID, "congestion_control": "bbr", "udp_relay_mode": "native",
		"zero_rtt_handshake": false, "heartbeat": "10s", "tls": g.pinnedTLS(),
	})
	link := fmt.Sprintf("tuic://%s:%s@%s:%d?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=%s",
		p.UUID, p.UUID, p.ServerIP, pr.LinkPort, p.SNI) + g.pinSuffix("allow_insecure")
	g.links = append(g.links, link+"#"+p.NodeNameEnc+"-tuic")
	fmt.Fprintf(&g.info, "协议：TUIC v5（UDP + QUIC，BBR，zero_rtt=false）\n地址：%s 端口：%d UUID：%s 密码：%s SNI：%s\n\n",
		p.ServerIP, pr.Port, p.UUID, p.UUID, p.SNI)
	return nil
}

func (g *genOut) ws(i int, pr genProto) error {
	p := g.p
	wsPath := "/" + p.UUID + "-vless"
	transport := map[string]any{"type": "ws", "path": wsPath, "max_early_data": 2560,
		"early_data_header_name": "Sec-WebSocket-Protocol"}
	mux := map[string]any{"enabled": true, "padding": true}
	if p.ArgoEnabled {
		g.addInbound(map[string]any{
			"type": "vless", "tag": "vless-ws-tls", "listen": "127.0.0.1", "listen_port": argoOriginPort,
			"users": []any{map[string]any{"uuid": p.UUID}}, "transport": transport, "multiplex": mux,
		})
		domain := p.ArgoDomainEff
		if domain == "" {
			domain = "TRY_CLOUDFLARE_WS（临时隧道）"
		}
		fmt.Fprintf(&g.info, "协议：VLESS + WS + TLS（Argo 隧道：cloudflared 回源到本机 18081，类型：%s，隧道域名：%s）\n\n", p.ArgoType, domain)
	} else {
		g.addInbound(map[string]any{
			"type": "vless", "tag": "vless-ws-tls", "listen": "::", "listen_port": pr.Port,
			"tcp_fast_open": true, "users": []any{map[string]any{"uuid": p.UUID}},
			"transport": transport,
			"tls": map[string]any{"enabled": true, "server_name": p.VlessDomain,
				"min_version": "1.3", "max_version": "1.3",
				"certificate_path": p.Cert, "key_path": p.Key},
			"multiplex": mux,
		})
		fmt.Fprintf(&g.info, "协议：VLESS + WS + TLS（CDN 回源入站，无直连链接）\n地址：%s 端口：%d UUID：%s 域名/SNI：%s WS 路径：%s（自签证书，客户端需 allow insecure）\n\n",
			p.ServerIP, pr.Port, p.UUID, p.VlessDomain, wsPath)
	}
	wsOutbound := func(server string, port int, sni, host, suffix string) {
		g.addOutbound("vless-ws-tls", map[string]any{
			"type": "vless", "tag": p.NodeName + "-vless-ws-tls-" + suffix, "server": server, "server_port": port,
			"uuid": p.UUID,
			"tls": map[string]any{"enabled": true, "server_name": sni,
				"utls": map[string]any{"enabled": true, "fingerprint": "chrome"}},
			"transport": map[string]any{"type": "ws", "path": wsPath, "headers": map[string]any{"Host": host},
				"max_early_data": 2560, "early_data_header_name": "Sec-WebSocket-Protocol"},
			"multiplex": mux,
		})
	}
	wsLink := func(server string, port int, sni, host, suffix string) string {
		addr := server
		if strings.Contains(addr, ":") && !strings.HasPrefix(addr, "[") {
			addr = "[" + addr + "]" // IPv6 优选地址链接里加方括号
		}
		return fmt.Sprintf("vless://%s@%s:%d?encryption=none&security=tls&sni=%s&fp=chrome&type=ws&host=%s&path=%%2F%s-vless#%s-vless-ws-tls-%s",
			p.UUID, addr, port, sni, host, p.UUID, p.NodeNameEnc, suffix)
	}
	if p.ArgoEnabled && p.CDNPreferred != "" {
		// 优选模式：连接地址换 CDN 优选域名，SNI/Host 保持隧道域名（临时域名变化时
		// watcher 只刷 SNI/Host 处的隧道域名，优选地址不变）
		tunnel := g.argoServer()
		wsOutbound(p.CDNPreferred, p.CDNPort, tunnel, tunnel, "argo")
		g.links = append(g.links, wsLink(p.CDNPreferred, p.CDNPort, tunnel, tunnel, "argo"))
		fmt.Fprintf(&g.info, "  Argo 隧道链接：连接地址 %s:%d（CDN 优选，SNI/Host=隧道域名 %s，类型：%s）\n", p.CDNPreferred, p.CDNPort, tunnel, p.ArgoType)
		fmt.Fprintf(&g.info, "  注：CDN 优选失效时，把 ws 连接地址改回隧道域名 %s 即可（sb -d 第 4 项可换优选地址或关闭优选）\n\n", tunnel)
		return nil
	}
	// 自有域名 CDN / 无优选：出站 Argo 优先二选一；链接 CDN+Argo 都发
	if p.ArgoEnabled {
		server := g.argoServer()
		wsOutbound(server, 443, server, server, "argo")
	} else if p.CDNHost != "" {
		wsOutbound(p.CDNHost, p.CDNPort, p.VlessDomain, p.VlessDomain, "cdn")
	}
	if p.CDNHost != "" {
		g.links = append(g.links, wsLink(p.CDNHost, p.CDNPort, p.VlessDomain, p.VlessDomain, "cdn"))
		fmt.Fprintf(&g.info, "  CDN 优选链接：%s:%d（SNI/Host=%s，需 Cloudflare 橙色云朵 + Origin Rule 回源到端口 %d）\n\n",
			p.CDNHost, p.CDNPort, p.VlessDomain, pr.Port)
	}
	if p.ArgoEnabled {
		server := g.argoServer()
		g.links = append(g.links, wsLink(server, 443, server, server, "argo"))
		fmt.Fprintf(&g.info, "  Argo 隧道链接：%s:443（类型：%s）\n\n", server, p.ArgoType)
	}
	return nil
}

func (g *genOut) anytls(i int, pr genProto) error {
	p := g.p
	g.addInbound(map[string]any{
		"type": "anytls", "tag": "anytls-reality", "listen": "::", "listen_port": pr.Port,
		"tcp_fast_open": true,
		"users":         []any{map[string]any{"password": p.UUID}},
		"tls":           realityTLS(p.SNI, p.Priv, pr.ShortID, true),
	})
	g.addOutbound("anytls-reality", map[string]any{
		"type": "anytls", "tag": p.NodeName + "-anytls-reality", "server": p.ServerIP,
		"server_port": pr.LinkPort, "password": p.UUID,
		"tls": realityTLS(p.SNI, p.Pub, pr.ShortID, false),
	})
	g.links = append(g.links, fmt.Sprintf("anytls://%s@%s:%d?security=reality&sni=%s&pbk=%s&sid=%s&fp=chrome#%s-anytls-reality",
		p.UUID, p.ServerIP, pr.LinkPort, p.SNI, p.Pub, pr.ShortID, p.NodeNameEnc))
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

func (g *genOut) naive(i int, pr genProto) error {
	p := g.p
	g.addInbound(map[string]any{
		"type": "naive", "tag": "naive", "listen": "::", "listen_port": pr.Port,
		"tcp_fast_open": true, "quic_congestion_control": "bbr",
		"users": []any{map[string]any{"username": p.UUID, "password": p.UUID}},
		"tls":   map[string]any{"enabled": true, "certificate_path": p.Cert200, "key_path": p.Key},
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
			p.UUID, p.UUID, p.ServerIP, pr.LinkPort, p.SNI, certURL, p.NodeNameEnc),
		fmt.Sprintf("naive+quic://%s:%s@%s:%d?congestion_control=bbr&security=tls&sni=%s&tls_certificate=%s#%s-naive-quic",
			p.UUID, p.UUID, p.ServerIP, pr.LinkPort, p.SNI, certURL, p.NodeNameEnc))
	fmt.Fprintf(&g.info, "协议：NaiveProxy（TCP http2 + UDP quic 两条链接）\n地址：%s 端口：%d 用户名：%s 密码：%s SNI：%s\n证书：%s（200 天自签，链接里已带 tls_certificate 钉住；到期后重跑 generate-config 刷新，记得带原 --uuid）\n注意：不是所有客户端都支持 naive，v2rayN / Shadowrocket 可用，Clash 系一般不行；sing-box 客户端需要带 cronet 库的构建，官方标准包会报 cronet: library not found\n\n",
		p.ServerIP, pr.Port, p.UUID, p.UUID, p.SNI, p.Cert200)
	return nil
}

func (g *genOut) snell(i int, pr genProto) error {
	p := g.p
	g.addInbound(map[string]any{
		"type": "snell", "tag": "snell", "listen": "::", "listen_port": pr.Port,
		"tcp_fast_open": true, "version": 6, "psk": p.UUID, "mode": "default",
	})
	g.addOutbound("snell", map[string]any{
		"type": "snell", "tag": p.NodeName + "-snell", "server": p.ServerIP,
		"server_port": pr.LinkPort, "version": 6, "psk": p.UUID, "mode": "default", "reuse": true,
	})
	b64 := base64.StdEncoding.EncodeToString([]byte(
		fmt.Sprintf("chacha20-ietf-poly1305:%s@%s:%d", p.UUID, p.ServerIP, pr.LinkPort)))
	g.links = append(g.links, fmt.Sprintf("snell://%s?version=6&mode=default&reuse=1&udp=1#%s-snell", b64, p.NodeNameEnc))
	fmt.Fprintf(&g.info, "协议：Snell v6（TCP，UDP over TCP 中继）\n地址：%s 端口：%d PSK：%s（mode=default）\n\n",
		p.ServerIP, pr.Port, p.UUID)
	return nil
}
