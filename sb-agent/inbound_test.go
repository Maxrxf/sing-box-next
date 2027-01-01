package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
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
func TestAudit2WSPathAndNoUtls(t *testing.T) {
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
	p.WSPath = "/legacy123-vless"
	out = runGenParams(t, p)
	links, _ = os.ReadFile(filepath.Join(out, "links.txt"))
	if !strings.Contains(string(links), "path=%2Flegacy123-vless") {
		t.Errorf("legacy ws path not reused:\n%s", links)
	}
}

// 随机方案：结构与默认骨架一致（stop=8、0..7 行、2 行 4 个 checkpoint），
// 各范围在默认 ±25% 温和带内，均值不激进放大。
func TestRandomAnyTLSPaddingSchemeMild(t *testing.T) {
	defaults := map[int][][2]int{
		0: {{30, 30}},
		1: {{100, 400}},
		2: {{400, 500}, {500, 1000}, {500, 1000}, {500, 1000}, {500, 1000}},
		3: {{9, 9}, {500, 1000}},
		4: {{500, 1000}},
		5: {{500, 1000}},
		6: {{500, 1000}},
		7: {{500, 1000}},
	}
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		scheme := randomAnyTLSPaddingScheme()
		if !validAnyTLSPaddingScheme(scheme) {
			t.Fatalf("generated scheme invalid: %v", scheme)
		}
		seen[strings.Join(scheme, "|")] = true
		if scheme[0] != "stop=8" || len(scheme) != 9 {
			t.Fatalf("scheme shape: %v", scheme)
		}
		for _, line := range scheme[1:] {
			k, v, _ := strings.Cut(line, "=")
			idx, _ := strconv.Atoi(k)
			var ranges [][2]int
			checkpoints := 0
			for _, item := range strings.Split(v, ",") {
				if item == "c" {
					checkpoints++
					continue
				}
				loS, hiS, _ := strings.Cut(item, "-")
				lo, _ := strconv.Atoi(loS)
				hi, _ := strconv.Atoi(hiS)
				ranges = append(ranges, [2]int{lo, hi})
			}
			if idx == 2 && checkpoints != 4 {
				t.Fatalf("line2 checkpoints=%d want 4: %s", checkpoints, line)
			}
			def := defaults[idx]
			if len(ranges) != len(def) {
				t.Fatalf("line %s ranges=%d want %d", line, len(ranges), len(def))
			}
			for j, r := range ranges {
				d := def[j]
				// 温和带：边界在默认 ±30% 内（固定值行允许小宽度展开）
				if float64(r[0]) < float64(d[0])*0.7 || float64(r[0]) > float64(d[0])*1.3 ||
					float64(r[1]) < float64(d[1])*0.7 || float64(r[1]) > float64(d[1])*1.35 {
					t.Fatalf("line %s range %v outside mild band of default %v", line, r, d)
				}
				if r[1] < r[0] || (d[1] > d[0] && r[1] <= r[0]) {
					t.Fatalf("line %s empty range %v", line, r)
				}
			}
		}
	}
	if len(seen) < 190 {
		t.Fatalf("schemes not random enough: %d unique / 200", len(seen))
	}
}

func TestValidAnyTLSPaddingScheme(t *testing.T) {
	good := []string{"stop=8", "0=30-30", "1=100-400",
		"2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000",
		"3=9-9,500-1000", "4=500-1000", "5=500-1000", "6=500-1000", "7=500-1000"}
	if !validAnyTLSPaddingScheme(good) {
		t.Fatal("default scheme should be valid")
	}
	for _, bad := range [][]string{
		nil, {}, {"stop=8"}, {"0=abc"}, {"0=50-10"}, {"0=1-99999"},
		{"0=1-2", "0=3-4"}, {"x=1-2"}, {"stop=0", "0=1-2"}, {"0="},
		{"0=1-2;rm"}, {"64=1-2"},
	} {
		if validAnyTLSPaddingScheme(bad) {
			t.Errorf("scheme %v should be invalid", bad)
		}
	}
}

func anytlsSchemeOf(t *testing.T, out string) (in, outb []string) {
	t.Helper()
	cfg := readJSON(t, filepath.Join(out, "config.json"))
	for _, iv := range cfg["inbounds"].([]any) {
		m := iv.(map[string]any)
		if m["tag"] == "anytls-reality" {
			for _, v := range m["padding_scheme"].([]any) {
				in = append(in, v.(string))
			}
		}
	}
	ob := findOutbound(t, out, "anytls")
	if _, ok := ob["padding_scheme"]; ok {
		// sing-box anytls 出站无此字段，写了客户端 check 报错；
		// 方案由服务端协议内下发同步，出站不得携带
		t.Fatalf("outbound must not carry padding_scheme: %v", ob)
	}
	return in, in
}

// 新装无方案随机生成（只写入站，协议内下发客户端同步）；存量原样复用不轮换。
func TestGenAnyTLSPaddingSyncAndReuse(t *testing.T) {
	out := runGenParams(t, testParams())
	in, outb := anytlsSchemeOf(t, out)
	if !validAnyTLSPaddingScheme(in) {
		t.Fatalf("generated inbound scheme invalid: %v", in)
	}
	if strings.Join(in, "|") != strings.Join(outb, "|") {
		t.Fatalf("inbound/outbound scheme mismatch:\n%v\n%v", in, outb)
	}

	stored := []string{"stop=8", "0=28-34", "1=90-380",
		"2=420-480,c,520-960,c,480-1040,c,510-990,c,490-1010",
		"3=8-11,530-970", "4=470-1030", "5=510-980", "6=490-1020", "7=520-950"}
	p := testParams()
	p.AnyTLSPadding = stored
	out = runGenParams(t, p)
	in, outb = anytlsSchemeOf(t, out)
	if strings.Join(in, "|") != strings.Join(stored, "|") ||
		strings.Join(outb, "|") != strings.Join(stored, "|") {
		t.Fatalf("stored scheme not reused:\nin=%v\nout=%v", in, outb)
	}

	// 非法存量方案不复用，重新随机生成合法方案
	p.AnyTLSPadding = []string{"0=broken"}
	out = runGenParams(t, p)
	in, _ = anytlsSchemeOf(t, out)
	if !validAnyTLSPaddingScheme(in) || len(in) != 9 {
		t.Fatalf("invalid stored scheme should regenerate: %v", in)
	}
}

// derive 从存量 config 读回 padding_scheme；无方案/非法方案不读回。
func TestDeriveAnyTLSPadding(t *testing.T) {
	mk := func(t *testing.T, inbound string) *app {
		t.Helper()
		a := newApp()
		a.configDir = t.TempDir()
		if err := os.MkdirAll(filepath.Join(a.configDir, "conf"), 0o700); err != nil {
			t.Fatal(err)
		}
		cfg := `{"inbounds":[` + inbound + `]}`
		if err := os.WriteFile(a.configFile(), []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		a.deriveStateFromConfig()
		return a
	}
	a := mk(t, `{"type":"anytls","tag":"anytls-reality","listen_port":8443,`+
		`"users":[{"password":"x"}],`+
		`"padding_scheme":["stop=8","0=28-34","1=90-380","2=420-480,c,520-960,c,480-1040,c,510-990,c,490-1010","3=8-11,530-970","4=470-1030","5=510-980","6=490-1020","7=520-950"],`+
		`"tls":{"server_name":"gateway.icloud.com","reality":{"private_key":"x","short_id":["eeee5555"]}}}`)
	if len(a.derivedAnyTLSPad) != 9 || a.derivedAnyTLSPad[1] != "0=28-34" {
		t.Fatalf("derived padding = %v", a.derivedAnyTLSPad)
	}
	// 旧版无 padding_scheme：不读回，生成时随机
	a = mk(t, `{"type":"anytls","tag":"anytls-reality","listen_port":8443,"users":[{"password":"x"}]}`)
	if a.derivedAnyTLSPad != nil {
		t.Fatalf("no-scheme config derived %v", a.derivedAnyTLSPad)
	}
	// 非法方案不读回
	a = mk(t, `{"type":"anytls","tag":"anytls-reality","listen_port":8443,"users":[{"password":"x"}],"padding_scheme":["0=broken"]}`)
	if a.derivedAnyTLSPad != nil {
		t.Fatalf("invalid scheme derived %v", a.derivedAnyTLSPad)
	}
}

const mockWarpResp = `{"id":"dev1","token":"tok1","config":{
 "client_id":"AQID",
 "interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110:abcd::2"}},
 "peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
   "endpoint":{"host":"engage.cloudflareclient.com:2408","v4":"162.159.192.1:2408","v6":"[2606:4700:d0::a29f:c001]:2408"}}]}}`

func TestParseWarpRegResponse(t *testing.T) {
	w, err := parseWarpRegResponse([]byte(mockWarpResp), "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=")
	if err != nil {
		t.Fatal(err)
	}
	if w.AddressV4 != "172.16.0.2" || w.PeerEndpoint != "engage.cloudflareclient.com:2408" {
		t.Fatalf("字段错: %+v", w)
	}
	if len(w.Reserved) != 3 || w.Reserved[0] != 1 || w.Reserved[2] != 3 {
		t.Fatalf("reserved 错: %v", w.Reserved)
	}
	if _, err := parseWarpRegResponse([]byte(`{}`), "p"); err == nil {
		t.Fatal("空响应应报错")
	}
}

func TestEnsureWarpMockRegisterAndReuse(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		calls++
		var body map[string]string
		if json.NewDecoder(r.Body).Decode(&body) != nil || body["key"] == "" {
			t.Error("注册请求缺 key")
		}
		rw.Write([]byte(mockWarpResp))
	}))
	defer srv.Close()
	t.Setenv("SB_WARP_REG_URL", srv.URL)
	dir := t.TempDir()
	a := &app{paths: paths{configDir: dir}, settings: settings{warp: "true"}, runtimeState: runtimeState{out: &strings.Builder{}, errOut: &strings.Builder{}}}
	w, err := a.ensureWarp()
	if err != nil || w == nil {
		t.Fatalf("注册失败: %v", err)
	}
	fi, err := os.Stat(filepath.Join(dir, ".warp.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf(".warp.json 权限错: %v %v", fi, err)
	}
	if _, err := a.ensureWarp(); err != nil || calls != 1 {
		t.Fatalf("应复用不重复注册 calls=%d err=%v", calls, err)
	}
	a.warpForce = true
	if _, err := a.ensureWarp(); err != nil || calls != 2 {
		t.Fatalf("强制应重新注册 calls=%d err=%v", calls, err)
	}
	a.warp = "false"
	if w, err := a.ensureWarp(); w != nil || err != nil || calls != 2 {
		t.Fatal("关闭时不应注册")
	}
}

func TestWarpInjectServerConfig(t *testing.T) {
	w, _ := parseWarpRegResponse([]byte(mockWarpResp), "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=")
	dir := t.TempDir()
	g := &genOut{p: &genParams{Warp: w}, dir: dir}
	if err := g.assembleServerConfig(); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	s := string(data)
	for _, want := range []string{`"endpoints"`, `"type": "wireguard"`, `"tag": "warp"`,
		`"geosite-netflix"`, `"geosite-openai"`, `"final": "direct"`,
		`"http_clients"`, `"tag": "rule-set-direct"`,
		`"default_http_client": "rule-set-direct"`,
		`"ntp"`, `"server": "time.apple.com"`, `"interval": "30m0s"`,
		`"url": "https://testingcf.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/{tag}.srs"`,
		`"reserved"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("config 缺 %s:\n%s", want, s)
		}
	}
	if strings.Contains(s, "download_detour") {
		t.Fatalf("download_detour 已弃用不应再生成:\n%s", s)
	}
	// http_clients/ntp 不写 detour：无 detour 即直连；detour:"direct"
	// 指向空 direct 出站在 sing-box 1.14.13 启动 FATAL（check 不报）
	if strings.Contains(s, `"detour"`) {
		t.Fatalf("服务端 config 不应生成 detour（空 direct FATAL）:\n%s", s)
	}
	// allowed_ips 必须显式双栈：省略默认双栈是 1.15 才有，
	// 1.14 check 报 missing allowed ips for peer 0
	if !strings.Contains(s, `"allowed_ips"`) ||
		!strings.Contains(s, `"0.0.0.0/0"`) || !strings.Contains(s, `"::/0"`) {
		t.Fatalf("allowed_ips 应显式双栈生成:\n%s", s)
	}
	// tag 数组一条定义 8 个规则集，update_interval 省略（默认 1d）
	if strings.Contains(s, "update_interval") || strings.Count(s, `"type": "remote"`) != 1 {
		t.Fatalf("规则集应为 tag 数组单条定义且无 update_interval:\n%s", s)
	}
	// cache_file：WARP 开注入（持久化规则集），stats 关时无 clash_api，
	// buffer_size 是 1.15 字段不写（服务端稳定版 1.14）
	if !strings.Contains(s, `"cache_file"`) || !strings.Contains(s, `"path": "conf/cache.db"`) {
		t.Fatalf("WARP 开应注入 cache_file conf/cache.db:\n%s", s)
	}
	if strings.Contains(s, "clash_api") || strings.Contains(s, "buffer_size") {
		t.Fatalf("stats 关不应有 clash_api，buffer_size 不应生成:\n%s", s)
	}
	// WARP+stats 同开：experimental 合并 cache_file+clash_api，path 绝对
	g3 := &genOut{p: &genParams{Warp: w, StatsEnabled: true, StatsSecret: "x", StatsPort: 19090,
		Info: &genInfo{ConfigDir: "/etc/sing-box"}}, dir: dir}
	if err := g3.assembleServerConfig(); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(filepath.Join(dir, "config.json"))
	s = string(data)
	if strings.Count(s, `"experimental"`) != 1 || !strings.Contains(s, `"cache_file"`) ||
		!strings.Contains(s, `"clash_api"`) || !strings.Contains(s, `"path": "/etc/sing-box/conf/cache.db"`) {
		t.Fatalf("WARP+stats 应合并 experimental 且 path 绝对:\n%s", s)
	}
	// WARP 关 stats 开：只有 clash_api，无 cache_file
	g4 := &genOut{p: &genParams{StatsEnabled: true, StatsSecret: "x", StatsPort: 19090}, dir: dir}
	if err := g4.assembleServerConfig(); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(filepath.Join(dir, "config.json"))
	if strings.Contains(string(data), "cache_file") || !strings.Contains(string(data), `"clash_api"`) {
		t.Fatal("WARP 关 stats 开应只有 clash_api")
	}
	// 关：不注入 warp/http_clients/cache_file，ntp 常驻
	g2 := &genOut{p: &genParams{}, dir: dir}
	if err := g2.assembleServerConfig(); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(filepath.Join(dir, "config.json"))
	if strings.Contains(string(data), "warp") || strings.Contains(string(data), "http_clients") ||
		strings.Contains(string(data), "cache_file") || strings.Contains(string(data), "experimental") {
		t.Fatal("关闭时不应注入 warp/http_clients/cache_file/experimental")
	}
	if !strings.Contains(string(data), `"server": "time.apple.com"`) {
		t.Fatal("ntp 应常驻服务端 config")
	}
}

func TestWarpLastArgsRoundTrip(t *testing.T) {
	if !validLastArgValue("WARP", "true") || validLastArgValue("WARP", "yes") {
		t.Fatal("WARP 校验错")
	}
}
