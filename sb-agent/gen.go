package main

// gen 子命令：配置生成核心（原 bash gen_inbound_* 七函数迁入）。
// 输入 --params state.json --out dir，产物与旧 bash 版等价：
// inbound-<i>.json、outbound-<proto>.json、links.txt、info.txt（协议段）。

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type genProto struct {
	Name     string `json:"name"`
	Port     int    `json:"port"`
	LinkPort int    `json:"link_port"`
	ShortID  string `json:"short_id"`
	Enabled  bool   `json:"enabled"`
}

type genParams struct {
	Protocols       []genProto `json:"protocols"`
	UUID            string     `json:"uuid"`
	SNI             string     `json:"sni"`
	ServerIP        string     `json:"server_ip"`
	NodeName        string     `json:"node_name"`
	NodeNameEnc     string     `json:"node_name_enc"`
	Priv            string     `json:"priv"`
	Pub             string     `json:"pub"`
	Cert            string     `json:"cert"`
	Key             string     `json:"key"`
	Cert200         string     `json:"cert200"`
	Cert200Content  string     `json:"cert200_content"`
	PinB64          string     `json:"pin_b64"`
	PinHex          string     `json:"pin_hex"`
	Hy2Obfs         string     `json:"hy2_obfs"`
	Hy2ObfsPassword string     `json:"hy2_obfs_password"`
	Hy2Up           int        `json:"hy2_up"`
	Hy2Down         int        `json:"hy2_down"`
	Hy2Hopping      string     `json:"hy2_hopping"`
	Hy2Realm        bool       `json:"hy2_realm"`
	Hy2RealmURL     string     `json:"hy2_realm_url"`
	Hy2RealmToken   string     `json:"hy2_realm_token"`
	Hy2RealmID      string     `json:"hy2_realm_id"`
	Hy2RealmSTUN    string     `json:"hy2_realm_stun"`
	ArgoEnabled     bool       `json:"argo_enabled"`
	ArgoType        string     `json:"argo_type"`
	ArgoDomainEff   string     `json:"argo_domain_eff"`
	CDNHost         string     `json:"cdn_host"`
	CDNPort         int        `json:"cdn_port"`
	VlessDomain     string     `json:"vless_domain"`
	// 阶段 4：模板注入 / info 全文 / 服务端 config 组装
	TemplateFile string   `json:"template_file"`
	StatsEnabled bool     `json:"stats_enabled"`
	StatsSecret  string   `json:"stats_secret"`
	StatsPort    int      `json:"stats_port"`
	Info         *genInfo `json:"info"`
}

type genOut struct {
	p     *genParams
	dir   string
	links []string
	info  strings.Builder
}

func runGen(args []string) error {
	fs := flag.NewFlagSet("gen", flag.ContinueOnError)
	paramsFile := fs.String("params", "", "params json file")
	outDir := fs.String("out", "", "output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *paramsFile == "" || *outDir == "" {
		return fmt.Errorf("gen 需要 --params 与 --out")
	}
	data, err := os.ReadFile(*paramsFile)
	if err != nil {
		return err
	}
	var p genParams
	if err := json.Unmarshal(data, &p); err != nil {
		return fmt.Errorf("params 解析失败: %w", err)
	}
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		return err
	}
	g := &genOut{p: &p, dir: *outDir}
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

func (g *genOut) writeJSON(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(g.dir, name), append(b, '\n'), 0o600)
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

func (g *genOut) xtls(i int, pr genProto) error {
	p := g.p
	if err := g.writeJSON(fmt.Sprintf("inbound-%d.json", i), map[string]any{
		"type": "vless", "tag": "xtls-reality", "listen": "::", "listen_port": pr.Port,
		"tcp_fast_open": true,
		"users":         []any{map[string]any{"uuid": p.UUID, "flow": "xtls-rprx-vision"}},
		"tls":           realityTLS(p.SNI, p.Priv, pr.ShortID, true),
	}); err != nil {
		return err
	}
	if err := g.writeJSON("outbound-xtls-reality.json", map[string]any{
		"type": "vless", "tag": p.NodeName + "-xtls-reality", "server": p.ServerIP,
		"server_port": pr.LinkPort, "uuid": p.UUID, "flow": "xtls-rprx-vision",
		"tls": realityTLS(p.SNI, p.Pub, pr.ShortID, false),
	}); err != nil {
		return err
	}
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
	if p.Hy2Obfs == "gecko" {
		in["obfs"] = map[string]any{"type": "gecko", "password": p.Hy2ObfsPassword, "min_packet_size": 512, "max_packet_size": 1200}
	} else if p.Hy2Obfs == "salamander" {
		in["obfs"] = map[string]any{"type": "salamander", "password": p.Hy2ObfsPassword}
	}
	realmID := p.Hy2RealmID
	if realmID == "" {
		realmID = p.UUID
	}
	if p.Hy2Realm {
		in["realm"] = map[string]any{"server_url": p.Hy2RealmURL, "token": p.Hy2RealmToken,
			"realm_id": realmID, "stun_servers": splitNonEmpty(p.Hy2RealmSTUN)}
	}
	if err := g.writeJSON(fmt.Sprintf("inbound-%d.json", i), in); err != nil {
		return err
	}
	out := map[string]any{"type": "hysteria2", "tag": p.NodeName + "-hysteria2", "password": p.UUID}
	if p.Hy2Realm {
		out["realm"] = map[string]any{"server_url": p.Hy2RealmURL, "token": p.Hy2RealmToken,
			"realm_id": realmID, "stun_servers": splitNonEmpty(p.Hy2RealmSTUN)}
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
		obfs := map[string]any{"type": p.Hy2Obfs, "password": p.Hy2ObfsPassword}
		if p.Hy2Obfs == "gecko" {
			obfs["min_packet_size"] = 512
			obfs["max_packet_size"] = 1200
		}
		out["obfs"] = obfs
	}
	tls := map[string]any{"enabled": true, "server_name": p.SNI, "alpn": []string{"h3"}}
	if p.PinB64 != "" {
		tls["certificate_public_key_sha256"] = []string{p.PinB64}
	} else {
		tls["insecure"] = true
	}
	out["tls"] = tls
	if err := g.writeJSON("outbound-hysteria2.json", out); err != nil {
		return err
	}
	link := fmt.Sprintf("hysteria2://%s@%s:%d?sni=%s", p.UUID, p.ServerIP, pr.LinkPort, p.SNI)
	if p.PinB64 != "" {
		link += "&pinSHA256=" + p.PinHex
	} else {
		link += "&insecure=1"
	}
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
	if err := g.writeJSON(fmt.Sprintf("inbound-%d.json", i), map[string]any{
		"type": "tuic", "tag": "tuic", "listen": "::", "listen_port": pr.Port,
		"users":              []any{map[string]any{"uuid": p.UUID, "password": p.UUID}},
		"congestion_control": "bbr", "zero_rtt_handshake": false, "heartbeat": "10s",
		"idle_timeout": "60s", "keep_alive_period": "15s",
		"tls": map[string]any{"enabled": true, "server_name": p.SNI, "alpn": []string{"h3"},
			"certificate_path": p.Cert, "key_path": p.Key},
	}); err != nil {
		return err
	}
	tls := map[string]any{"enabled": true, "server_name": p.SNI, "alpn": []string{"h3"}}
	if p.PinB64 != "" {
		tls["certificate_public_key_sha256"] = []string{p.PinB64}
	} else {
		tls["insecure"] = true
	}
	if err := g.writeJSON("outbound-tuic.json", map[string]any{
		"type": "tuic", "tag": p.NodeName + "-tuic", "server": p.ServerIP, "server_port": pr.LinkPort,
		"uuid": p.UUID, "password": p.UUID, "congestion_control": "bbr", "udp_relay_mode": "native",
		"zero_rtt_handshake": false, "heartbeat": "10s", "tls": tls,
	}); err != nil {
		return err
	}
	link := fmt.Sprintf("tuic://%s:%s@%s:%d?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=%s",
		p.UUID, p.UUID, p.ServerIP, pr.LinkPort, p.SNI)
	if p.PinB64 != "" {
		link += "&pinSHA256=" + p.PinHex
	} else {
		link += "&allow_insecure=1"
	}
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
		if err := g.writeJSON(fmt.Sprintf("inbound-%d.json", i), map[string]any{
			"type": "vless", "tag": "vless-ws-tls", "listen": "127.0.0.1", "listen_port": 18081,
			"users": []any{map[string]any{"uuid": p.UUID}}, "transport": transport, "multiplex": mux,
		}); err != nil {
			return err
		}
		domain := p.ArgoDomainEff
		if domain == "" {
			domain = "TRY_CLOUDFLARE_WS（临时隧道）"
		}
		fmt.Fprintf(&g.info, "协议：VLESS + WS + TLS（Argo 隧道：cloudflared 回源到本机 18081，类型：%s，隧道域名：%s）\n\n", p.ArgoType, domain)
	} else {
		if err := g.writeJSON(fmt.Sprintf("inbound-%d.json", i), map[string]any{
			"type": "vless", "tag": "vless-ws-tls", "listen": "::", "listen_port": pr.Port,
			"tcp_fast_open": true, "users": []any{map[string]any{"uuid": p.UUID}},
			"transport": transport,
			"tls": map[string]any{"enabled": true, "server_name": p.VlessDomain,
				"min_version": "1.3", "max_version": "1.3",
				"certificate_path": p.Cert, "key_path": p.Key},
			"multiplex": mux,
		}); err != nil {
			return err
		}
		fmt.Fprintf(&g.info, "协议：VLESS + WS + TLS（CDN 回源入站，无直连链接）\n地址：%s 端口：%d UUID：%s 域名/SNI：%s WS 路径：%s（自签证书，客户端需 allow insecure）\n\n",
			p.ServerIP, pr.Port, p.UUID, p.VlessDomain, wsPath)
	}
	clientTransport := func(host string) map[string]any {
		return map[string]any{"type": "ws", "path": wsPath, "headers": map[string]any{"Host": host},
			"max_early_data": 2560, "early_data_header_name": "Sec-WebSocket-Protocol"}
	}
	if p.ArgoEnabled {
		server := p.ArgoDomainEff
		if server == "" {
			server = "TRY_CLOUDFLARE_WS"
		}
		if err := g.writeJSON("outbound-vless-ws-tls.json", map[string]any{
			"type": "vless", "tag": p.NodeName + "-vless-ws-tls-argo", "server": server, "server_port": 443,
			"uuid": p.UUID,
			"tls": map[string]any{"enabled": true, "server_name": server,
				"utls": map[string]any{"enabled": true, "fingerprint": "chrome"}},
			"transport": clientTransport(server), "multiplex": mux,
		}); err != nil {
			return err
		}
	} else if p.CDNHost != "" {
		if err := g.writeJSON("outbound-vless-ws-tls.json", map[string]any{
			"type": "vless", "tag": p.NodeName + "-vless-ws-tls-cdn", "server": p.CDNHost, "server_port": p.CDNPort,
			"uuid": p.UUID,
			"tls": map[string]any{"enabled": true, "server_name": p.VlessDomain,
				"utls": map[string]any{"enabled": true, "fingerprint": "chrome"}},
			"transport": clientTransport(p.VlessDomain), "multiplex": mux,
		}); err != nil {
			return err
		}
	}
	if p.CDNHost != "" {
		g.links = append(g.links, fmt.Sprintf("vless://%s@%s:%d?encryption=none&security=tls&sni=%s&fp=chrome&type=ws&host=%s&path=%%2F%s-vless#%s-vless-ws-tls-cdn",
			p.UUID, p.CDNHost, p.CDNPort, p.VlessDomain, p.VlessDomain, p.UUID, p.NodeNameEnc))
		fmt.Fprintf(&g.info, "  CDN 优选链接：%s:%d（SNI/Host=%s，需 Cloudflare 橙色云朵 + Origin Rule 回源到端口 %d）\n\n",
			p.CDNHost, p.CDNPort, p.VlessDomain, pr.Port)
	}
	if p.ArgoEnabled {
		server := p.ArgoDomainEff
		if server == "" {
			server = "TRY_CLOUDFLARE_WS"
		}
		g.links = append(g.links, fmt.Sprintf("vless://%s@%s:443?encryption=none&security=tls&sni=%s&fp=chrome&type=ws&host=%s&path=%%2F%s-vless#%s-vless-ws-tls-argo",
			p.UUID, server, server, server, p.UUID, p.NodeNameEnc))
		fmt.Fprintf(&g.info, "  Argo 隧道链接：%s:443（类型：%s）\n\n", server, p.ArgoType)
	}
	return nil
}

func (g *genOut) anytls(i int, pr genProto) error {
	p := g.p
	if err := g.writeJSON(fmt.Sprintf("inbound-%d.json", i), map[string]any{
		"type": "anytls", "tag": "anytls-reality", "listen": "::", "listen_port": pr.Port,
		"tcp_fast_open": true,
		"users":         []any{map[string]any{"password": p.UUID}},
		"tls":           realityTLS(p.SNI, p.Priv, pr.ShortID, true),
	}); err != nil {
		return err
	}
	if err := g.writeJSON("outbound-anytls-reality.json", map[string]any{
		"type": "anytls", "tag": p.NodeName + "-anytls-reality", "server": p.ServerIP,
		"server_port": pr.LinkPort, "password": p.UUID,
		"tls": realityTLS(p.SNI, p.Pub, pr.ShortID, false),
	}); err != nil {
		return err
	}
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
	if err := g.writeJSON(fmt.Sprintf("inbound-%d.json", i), map[string]any{
		"type": "naive", "tag": "naive", "listen": "::", "listen_port": pr.Port,
		"tcp_fast_open": true, "quic_congestion_control": "bbr",
		"users": []any{map[string]any{"username": p.UUID, "password": p.UUID}},
		"tls":   map[string]any{"enabled": true, "certificate_path": p.Cert200, "key_path": p.Key},
	}); err != nil {
		return err
	}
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
	if err := g.writeJSON("outbound-naive.json", []any{
		mk(p.NodeName+"-naive-http2", false), mk(p.NodeName+"-naive-quic", true),
	}); err != nil {
		return err
	}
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
	if err := g.writeJSON(fmt.Sprintf("inbound-%d.json", i), map[string]any{
		"type": "snell", "tag": "snell", "listen": "::", "listen_port": pr.Port,
		"tcp_fast_open": true, "version": 6, "psk": p.UUID, "mode": "default",
	}); err != nil {
		return err
	}
	if err := g.writeJSON("outbound-snell.json", map[string]any{
		"type": "snell", "tag": p.NodeName + "-snell", "server": p.ServerIP,
		"server_port": pr.LinkPort, "version": 6, "psk": p.UUID, "mode": "default", "reuse": true,
	}); err != nil {
		return err
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(
		fmt.Sprintf("chacha20-ietf-poly1305:%s@%s:%d", p.UUID, p.ServerIP, pr.LinkPort)))
	g.links = append(g.links, fmt.Sprintf("snell://%s?version=6&mode=default&reuse=1&udp=1#%s-snell", b64, p.NodeNameEnc))
	fmt.Fprintf(&g.info, "协议：Snell v6（TCP，UDP over TCP 中继）\n地址：%s 端口：%d PSK：%s（mode=default）\n\n",
		p.ServerIP, pr.Port, p.UUID)
	return nil
}
