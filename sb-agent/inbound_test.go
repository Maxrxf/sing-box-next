package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testParams() genParams {
	return genParams{
		Protocols: []genProto{
			{Name: "xtls-reality", Port: 443, LinkPort: 59876, ShortID: "aaaa1111", Enabled: true},
			{Name: "hysteria2", Port: 443, LinkPort: 59876, ShortID: "bbbb2222", Enabled: true},
			{Name: "anytls-reality", Port: 8443, LinkPort: 59877, ShortID: "eeee5555", Enabled: true},
			{Name: "tuic", Port: 8443, LinkPort: 59877, ShortID: "cccc3333", Enabled: true},
			{Name: "naive", Port: 2053, LinkPort: 59878, ShortID: "ffff6666", Enabled: true},
			{Name: "snell", Port: 2083, LinkPort: 59879, ShortID: "1111aaaa", Enabled: true},
			{Name: "vless-ws-tls", Port: 2096, LinkPort: 2096, ShortID: "dddd4444", Enabled: true},
		},
		UUID: "11111111-2222-3333-4444-555555555555", SNI: "gateway.icloud.com", ServerIP: "1.2.3.4",
		NodeName: "🇺🇸testhost", NodeNameEnc: "%F0%9F%87%BA%F0%9F%87%B8testhost",
		Priv: "PRIVKEY", Pub: "PUBKEY", Cert: "/etc/sing-box/cert/cert.pem",
		Key: "/etc/sing-box/cert/key.pem", Cert200: "/etc/sing-box/cert/cert_200.pem",
		Cert200Content: "-----BEGIN CERTIFICATE-----\nMIIBtest\n-----END CERTIFICATE-----\n",
		PinB64:         "PINB64=", PinHex: "aabbcc", Hy2Obfs: "gecko", Hy2ObfsPassword: "obfspw",
		Hy2Up: 100, Hy2Down: 200, Hy2Hopping: "20000:30000",
		Hy2RealmURL: "https://realm.hy2.io", Hy2RealmToken: "public",
		Hy2RealmSTUN: "stun.l.google.com:19302",
		ArgoType:     "temp", CDNPort: 443,
	}
}

func runGenParams(t *testing.T, p genParams) string {
	t.Helper()
	dir := t.TempDir()
	if p.TemplateFile == "" {
		p.TemplateFile = filepath.Join(dir, "template.json")
		if err := os.WriteFile(p.TemplateFile, []byte(embeddedTemplate), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "out")
	if err := generate(&p, out); err != nil {
		t.Fatal(err)
	}
	return out
}

func readJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("%s invalid json: %v", path, err)
	}
	return v
}

func TestGenSevenProtocols(t *testing.T) {
	out := runGenParams(t, testParams())
	cfg := readJSON(t, filepath.Join(out, "config.json"))
	if inbounds, _ := cfg["inbounds"].([]any); len(inbounds) != 7 {
		t.Errorf("inbounds = %d, want 7", len(inbounds))
	}
	client := readJSON(t, filepath.Join(out, "sing-box.json"))
	clientText, _ := os.ReadFile(filepath.Join(out, "sing-box.json"))
	for _, proto := range []string{"xtls-reality", "hysteria2", "tuic", "vless-ws-tls", "anytls-reality", "naive", "snell"} {
		if !strings.Contains(string(clientText), "-"+proto) {
			t.Errorf("client config missing outbound %s", proto)
		}
	}
	_ = client
	links, _ := os.ReadFile(filepath.Join(out, "links.txt"))
	if n := len(strings.Split(strings.TrimSpace(string(links)), "\n")); n != 8 {
		t.Errorf("links = %d lines, want 8 (naive x2)", n)
	}
	for _, want := range []string{"vless://", "hysteria2://", "tuic://", "anytls://", "naive+https://", "naive+quic://", "snell://", "TRY_CLOUDFLARE_WS"} {
		if !strings.Contains(string(links), want) {
			t.Errorf("links missing %s", want)
		}
	}
	// hy2 客户端带宽直报（up=客户端上行）；服务端入站不写带宽上限
	hy2 := findOutbound(t, out, "hysteria2")
	if hy2["up_mbps"] != float64(100) || hy2["down_mbps"] != float64(200) {
		t.Errorf("hy2 client bw wrong: %v", hy2)
	}
	cfgText, _ := os.ReadFile(filepath.Join(out, "config.json"))
	var srv map[string]any
	if err := json.Unmarshal(cfgText, &srv); err != nil {
		t.Fatal(err)
	}
	for _, i := range srv["inbounds"].([]any) {
		in := i.(map[string]any)
		if in["tag"] == "hysteria2" {
			if _, ok := in["up_mbps"]; ok {
				t.Errorf("hy2 inbound must not set up_mbps: %v", in)
			}
			if _, ok := in["down_mbps"]; ok {
				t.Errorf("hy2 inbound must not set down_mbps: %v", in)
			}
			if in["ignore_client_bandwidth"] != false {
				t.Errorf("hy2 ignore_client_bandwidth must be false: %v", in)
			}
		}
	}
}

func TestGenVariants(t *testing.T) {
	p := testParams()
	p.Hy2Obfs = "none"
	p.Protocols[6].Enabled = false // ws 只走 Argo，关 Argo 即跳过
	out := runGenParams(t, p)
	links, _ := os.ReadFile(filepath.Join(out, "links.txt"))
	for _, bad := range []string{"insecure=1", "allow_insecure=1"} { // H5: 禁 insecure 兜底，恒 pin
		if strings.Contains(string(links), bad) {
			t.Errorf("links should not contain %s", bad)
		}
	}
	if strings.Contains(string(links), "obfs=") {
		t.Error("obfs none but link has obfs")
	}
	// realm
	p.Hy2Realm = true
	out = runGenParams(t, p)
	hy2 := findOutbound(t, out, "hysteria2")
	if _, ok := hy2["realm"]; !ok {
		t.Errorf("realm outbound missing realm: %v", hy2)
	}
	if _, ok := hy2["server"]; ok {
		t.Errorf("realm outbound should not have server: %v", hy2)
	}
	// disabled ws skipped
	p.Protocols[6].Enabled = false
	out = runGenParams(t, p)
	cfg := readJSON(t, filepath.Join(out, "config.json"))
	if inbounds, _ := cfg["inbounds"].([]any); len(inbounds) != 6 {
		t.Errorf("disabled ws: inbounds = %d, want 6", len(inbounds))
	}
}

func findOutbound(t *testing.T, out, typ string) map[string]any {
	t.Helper()
	client := readJSON(t, filepath.Join(out, "sing-box.json"))
	for _, ov := range client["outbounds"].([]any) {
		o, _ := ov.(map[string]any)
		if o["type"] == typ {
			return o
		}
	}
	t.Fatalf("outbound type %s not found", typ)
	return nil
}

// Argo ws 优选模式：连接地址=优选域名，SNI/Host=隧道域名；关优选地址回隧道域名
func TestGenArgoWSPreferred(t *testing.T) {
	p := testParams()
	p.ArgoDomainEff = "abc-def.trycloudflare.com"
	p.CDNPreferred = "openai.com"
	out := runGenParams(t, p)
	links, _ := os.ReadFile(filepath.Join(out, "links.txt"))
	if !strings.Contains(string(links), "@openai.com:443?") ||
		!strings.Contains(string(links), "sni=abc-def.trycloudflare.com") ||
		!strings.Contains(string(links), "host=abc-def.trycloudflare.com") {
		t.Errorf("preferred ws link wrong:\n%s", links)
	}
	if strings.Contains(string(links), "@abc-def.trycloudflare.com") {
		t.Errorf("preferred ws link address should not be tunnel domain:\n%s", links)
	}
	var ws map[string]any
	client := readJSON(t, filepath.Join(out, "sing-box.json"))
	for _, ov := range client["outbounds"].([]any) {
		if o, _ := ov.(map[string]any); strings.HasSuffix(o["tag"].(string), "-vless-ws-tls") {
			ws = o
		}
	}
	if ws == nil {
		t.Fatal("ws outbound not found")
	}
	if ws["server"] != "openai.com" {
		t.Errorf("preferred ws outbound server = %v, want openai.com", ws["server"])
	}
	if tls, _ := ws["tls"].(map[string]any); tls["server_name"] != "abc-def.trycloudflare.com" {
		t.Errorf("preferred ws outbound sni = %v", tls["server_name"])
	}
	info, _ := os.ReadFile(filepath.Join(out, "info.txt"))
	if !strings.Contains(string(info), "CDN 优选失效时，把 ws 连接地址改回隧道域名 abc-def.trycloudflare.com 即可") {
		t.Errorf("info missing preferred fallback note:\n%s", info)
	}
	// 临时域名占位符只在 SNI/Host，优选地址不变（watcher 刷新占位符即可）
	p.ArgoDomainEff = ""
	out = runGenParams(t, p)
	links, _ = os.ReadFile(filepath.Join(out, "links.txt"))
	if !strings.Contains(string(links), "@openai.com:443?") ||
		!strings.Contains(string(links), "sni=TRY_CLOUDFLARE_WS") {
		t.Errorf("preferred ws placeholder link wrong:\n%s", links)
	}
	// 关优选：单链接，地址即隧道域名
	p = testParams()
	p.ArgoDomainEff = "abc-def.trycloudflare.com"
	out = runGenParams(t, p)
	links, _ = os.ReadFile(filepath.Join(out, "links.txt"))
	if !strings.Contains(string(links), "@abc-def.trycloudflare.com:443?") ||
		strings.Contains(string(links), "-vless-ws-tls-") {
		t.Errorf("argo-only ws link wrong:\n%s", links)
	}
	cfg := readJSON(t, filepath.Join(out, "config.json"))
	for _, iv := range cfg["inbounds"].([]any) {
		if in, _ := iv.(map[string]any); in["tag"] == "vless-ws-tls" {
			if in["listen"] != "127.0.0.1" {
				t.Errorf("ws inbound listen = %v, want loopback only", in["listen"])
			}
		}
	}
}

// v7.20：入站关 tcp_fast_open、服务端 log warn、short_id 新装 16 hex
func TestGenNoTFOWarnLogShortID16(t *testing.T) {
	out := runGenParams(t, testParams())
	cfgText, _ := os.ReadFile(filepath.Join(out, "config.json"))
	if strings.Contains(string(cfgText), "tcp_fast_open") {
		t.Errorf("server config should not contain tcp_fast_open:\n%s", cfgText)
	}
	cfg := readJSON(t, filepath.Join(out, "config.json"))
	if logObj, _ := cfg["log"].(map[string]any); logObj["level"] != "warn" {
		t.Errorf("server log level = %v, want warn", logObj["level"])
	}
	if sid := randHex(8); len(sid) != 16 || !validShortID(sid) {
		t.Errorf("new short_id = %q, want 16 hex chars valid", sid)
	}
	if validShortID(randHex(9)) {
		t.Error("18 hex chars should be invalid short_id")
	}
	// 存量 8 hex 读回复用仍合法（不断链）
	if !validShortID("aaaa1111") {
		t.Error("legacy 8 hex short_id should stay valid")
	}
}

func TestGenExtras(t *testing.T) {
	p := testParams()
	dir := t.TempDir()
	tpl := filepath.Join(dir, "tpl.json")
	os.WriteFile(tpl, []byte(embeddedTemplate), 0o600)
	p.TemplateFile = tpl
	p.StatsEnabled, p.StatsSecret, p.StatsPort = true, "s3cret", 19090
	p.Info = &genInfo{
		ConfigDir: "/etc/sing-box", PortsLabel: "CF443系默认",
		TemplateSource: "内嵌 Maxrxf 模板", ArgoTunnelEnabled: true,
		SubscribeFiles:   true,
		PortMap:          "59876,59876,59877,,59877,59878,59879",
		SubscribeEnabled: true, SubscribeToken: "tok123",
		ArgoFlag: true, SubscribeArgo: true,
		AlpineNote: "Alpine + OpenRC：说明\n",
	}
	out := runGenParams(t, p)

	// sing-box.json：占位符全替换，naive 双出站展开，分组含全部 tag
	data, err := os.ReadFile(filepath.Join(out, "sing-box.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "REPLACE") {
		t.Error("placeholder left in sing-box.json")
	}
	var client struct {
		Outbounds []struct {
			Tag       string   `json:"tag"`
			Outbounds []string `json:"outbounds"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(data, &client); err != nil {
		t.Fatal(err)
	}
	// Maxrxf 模板：8 节点出站 + Direct/Manual/Automatic/5 分组
	if len(client.Outbounds) != 16 {
		t.Errorf("outbounds = %d, want 16", len(client.Outbounds))
	}
	for _, o := range client.Outbounds {
		if o.Tag == "Automatic" && len(o.Outbounds) != 8 {
			t.Errorf("Automatic group = %v, want 8 nodes", o.Outbounds)
		}
		if o.Tag == "Manual" && len(o.Outbounds) != 10 {
			t.Errorf("Manual group = %v, want Direct+Automatic+8", o.Outbounds)
		}
	}

	// config.json：7 inbound + clash_api
	data, _ = os.ReadFile(filepath.Join(out, "config.json"))
	var server struct {
		Inbounds     []json.RawMessage `json:"inbounds"`
		Experimental struct {
			ClashAPI struct {
				Secret string `json:"secret"`
			} `json:"clash_api"`
		} `json:"experimental"`
	}
	if err := json.Unmarshal(data, &server); err != nil {
		t.Fatal(err)
	}
	if len(server.Inbounds) != 7 || server.Experimental.ClashAPI.Secret != "s3cret" {
		t.Errorf("config.json wrong: inbounds=%d secret=%q", len(server.Inbounds), server.Experimental.ClashAPI.Secret)
	}

	// subscription.b64 与 links.txt 对应
	links, _ := os.ReadFile(filepath.Join(out, "links.txt"))
	b64, _ := os.ReadFile(filepath.Join(out, "subscription.b64"))
	dec, err := base64.StdEncoding.DecodeString(string(b64))
	if err != nil || string(dec) != string(links) {
		t.Error("subscription.b64 mismatch")
	}

	// info.txt 全文关键段
	info, _ := os.ReadFile(filepath.Join(out, "info.txt"))
	for _, want := range []string{
		"协议：XTLS + Reality", "节点名：🇺🇸testhost", "端口：CF443系默认",
		"Argo 隧道：开（类型：temp，域名：临时隧道）",
		"https://TRY_CLOUDFLARE_SUB/tok123/sub", "动态订阅：关",
		"端口映射（内网监听", "Alpine + OpenRC：说明", "链接：\nvless://",
	} {
		if !strings.Contains(string(info), want) {
			t.Errorf("info missing %q", want)
		}
	}
}

func TestGenClientErrorNoOutput(t *testing.T) {
	p := testParams()
	dir := t.TempDir()
	tpl := filepath.Join(dir, "tpl.json")
	os.WriteFile(tpl, []byte(`{"outbounds":[]}`), 0o600) // 无占位符：合并后仍有出站？无节点注入
	p.TemplateFile = tpl
	out := runGenParams(t, p)
	// 模板 outbounds 为空：合并后为空判失败，不产 sing-box.json，gen 本身成功
	if _, err := os.Stat(filepath.Join(out, "sing-box.json")); !os.IsNotExist(err) {
		t.Errorf("sing-box.json should not exist on template failure")
	}
	// 模板文件不存在 -> 同上
	p.TemplateFile = filepath.Join(dir, "nope.json")
	out = runGenParams(t, p)
	if _, err := os.Stat(filepath.Join(out, "sing-box.json")); !os.IsNotExist(err) {
		t.Errorf("sing-box.json should not exist on missing template")
	}
	if _, err := os.Stat(filepath.Join(out, "config.json")); err != nil {
		t.Errorf("config.json should still exist: %v", err)
	}
}

// H4/H5: realm_id 独立随机不用 UUID；pin 空生成中止且无 insecure
func TestAudit2RealmRandomAndPinRequired(t *testing.T) {
	p := testParams()
	p.Hy2Realm = true
	p.Hy2RealmID = ""
	out := runGenParams(t, p)
	cfg, _ := os.ReadFile(filepath.Join(out, "config.json"))
	if strings.Contains(string(cfg), `"realm_id": "`+p.UUID+`"`) {
		t.Error("realm_id fell back to UUID")
	}
	if !strings.Contains(string(cfg), `"realm_id"`) {
		t.Error("realm_id missing")
	}
	p2 := testParams()
	p2.PinB64, p2.PinHex = "", ""
	if err := generate(&p2, filepath.Join(t.TempDir(), "out")); err == nil {
		t.Error("pin empty should abort generate")
	}
	out = runGenParams(t, testParams())
	links, _ := os.ReadFile(filepath.Join(out, "links.txt"))
	if strings.Contains(string(links), "insecure") || !strings.Contains(string(links), "pinSHA256=") {
		t.Errorf("links pin wrong:\n%s", links)
	}
}

// ws: path 独立随机不含 UUID、去 fp/utls；reality 保留 fp
func TestAudit2WsPathAndNoUtls(t *testing.T) {
	p := testParams()
	out := runGenParams(t, p)
	links, _ := os.ReadFile(filepath.Join(out, "links.txt"))
	var wsLink string
	for _, line := range strings.Split(string(links), "\n") {
		if strings.HasSuffix(line, "-vless-ws-tls") {
			wsLink = line
		}
	}
	if wsLink == "" || strings.Contains(wsLink, "fp=chrome") ||
		strings.Contains(wsLink, p.UUID+"-vless") || !strings.Contains(wsLink, "-vless#") {
		t.Errorf("ws link wrong: %s", wsLink)
	}
	if !strings.Contains(string(links), "security=reality&sni=") ||
		!strings.Contains(string(links), "fp=chrome&pbk=") {
		t.Error("reality link should keep fp=chrome")
	}
	client, _ := os.ReadFile(filepath.Join(out, "sing-box.json"))
	cfg, _ := os.ReadFile(filepath.Join(out, "config.json"))
	if strings.Contains(string(cfg), p.UUID+"-vless") {
		t.Error("ws inbound path contains UUID")
	}
	// ws outbound 无 utls（reality outbound 有）：按 tag 段粗查
	if n := strings.Count(string(client), `"utls"`); n != 2 {
		t.Errorf("utls count=%d want 2 (xtls+anytls only)", n)
	}
	// 指定旧 path 复用
	p.WsPath = "/legacy123-vless"
	out = runGenParams(t, p)
	links, _ = os.ReadFile(filepath.Join(out, "links.txt"))
	if !strings.Contains(string(links), "path=%2Flegacy123-vless") {
		t.Errorf("legacy ws path not reused:\n%s", links)
	}
}
