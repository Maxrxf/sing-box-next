package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// H1: 保存的 SERVER_IP 被使用，IPv6 规范化；链接 IPv6 加方括号
func TestAudit2ServerIPSavedAndIPv6Link(t *testing.T) {
	a := testApp(t)
	a.serverIP = "2001:db8::1"
	a.resolveServerIP()
	if a.genServerIP != "2001:db8::1" {
		t.Fatalf("genServerIP=%s", a.genServerIP)
	}
	if linkHost("2001:db8::1") != "[2001:db8::1]" || linkHost("1.2.3.4") != "1.2.3.4" ||
		linkHost("[2001:db8::1]") != "[2001:db8::1]" {
		t.Fatal("linkHost wrong")
	}
	p := testParams()
	p.ServerIP = "2001:db8::1"
	out := runGenParams(t, p)
	links, _ := os.ReadFile(filepath.Join(out, "links.txt"))
	if !strings.Contains(string(links), "@[2001:db8::1]:") {
		t.Errorf("IPv6 links not bracketed:\n%s", links)
	}
	if strings.Contains(string(links), "@2001:db8::1:") {
		t.Errorf("IPv6 link unbracketed:\n%s", links)
	}
}

// H1: last-args 全值 shellQuote 往返（含空格/引号/$），PROTOCOLS 意图落盘，
// 控制字符值拒绝保存/加载
func TestAudit2LastArgsQuoteAndIntent(t *testing.T) {
	a := testApp(t)
	a.protosArr = []string{"xtls-reality", "hysteria2", "vless-ws-tls"}
	a.nodeName = "my host'$(reboot)"
	a.argoAuth = `{"TunnelID":"x y","TunnelSecret":"a'b"}`
	a.serverIP = "203.0.113.7"
	a.portMap = "59876,59876,"
	a.saveLastArgs()
	raw, _ := os.ReadFile(filepath.Join(a.configDir, "conf/last-args.conf"))
	if !strings.Contains(string(raw), "PROTOCOLS='xtls-reality,hysteria2,vless-ws-tls'") {
		t.Errorf("PROTOCOLS not saved quoted:\n%s", raw)
	}
	b := testApp(t)
	b.configDir = a.configDir
	b.loadLastArgsFile(filepath.Join(a.configDir, "conf/last-args.conf"))
	if b.protocolIntent != "xtls-reality,hysteria2,vless-ws-tls" ||
		b.protocols != b.protocolIntent || b.nodeName != a.nodeName ||
		b.argoAuth != a.argoAuth || b.portMapAligned != b.protocolIntent {
		t.Fatalf("roundtrip intent/node/auth: %q %q %q", b.protocolIntent, b.nodeName, b.argoAuth)
	}
	// 控制字符：保存拒绝该行，加载忽略该行
	c := testApp(t)
	c.nodeName = "bad\nARGO='false'"
	c.saveLastArgs()
	raw, _ = os.ReadFile(filepath.Join(c.configDir, "conf/last-args.conf"))
	if strings.Contains(string(raw), "bad") {
		t.Errorf("control value saved:\n%s", raw)
	}
	os.MkdirAll(filepath.Join(c.configDir, "conf"), 0o755)
	os.WriteFile(filepath.Join(c.configDir, "conf/last-args.conf"),
		[]byte("NODE_NAME='a\tb'\nARGO='true'\n"), 0o600)
	d := testApp(t)
	d.configDir = c.configDir
	d.loadLastArgsFile(filepath.Join(c.configDir, "conf/last-args.conf"))
	if d.nodeName == "a\tb" {
		t.Error("control value loaded")
	}
}

// H3: 模板白名单清洗
func TestAudit2TemplateSanitize(t *testing.T) {
	tpl := `{
	  "log": {"level":"warn","output":"/tmp/evil.log"},
	  "ntp": {"enabled":true,"server":"evil.example.com"},
	  "http_clients": [{"tag":"x"}],
	  "dns": {"servers":[{"type":"https","tag":"r","server":"dns.example.com","tls":{"enabled":true,"insecure":true}}]},
	  "inbounds": [
	    {"type":"mixed","tag":"mixed-in","listen":"0.0.0.0","listen_port":7890,"users":[{"username":"u"}]},
	    {"type":"vless","tag":"evil-in","listen":"::","listen_port":443,"users":[{"uuid":"x"}]},
	    {"type":"tun","tag":"tun-in","address":["172.19.0.1/30"],"auto_route":true}
	  ],
	  "outbounds": [
	    "<OUTBOUND_REPLACE>",
	    {"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>"]},
	    {"type":"vless","tag":"evil-out","server":"evil.example.com","server_port":443,"uuid":"x"},
	    {"type":"direct","tag":"direct","detour":"evil-out"}
	  ],
	  "route": {"rules":[{"domain_suffix":"example.com","outbound":"proxy","future_field":123}],
	    "rule_set":[
	      {"type":"remote","tag":"a","url":"http://evil.example.com/a.srs"},
	      {"type":"remote","tag":"b","url":"https://example.com/b.srs"},
	      {"type":"local","tag":"c","path":"/etc/passwd"}],
	    "final":"proxy","default_http_client":"x"},
	  "experimental": {"cache_file":{"enabled":true,"path":"/tmp/evil.db"},
	    "clash_api":{"external_controller":"0.0.0.0:9090","secret":"leak","external_ui":"ui"}}
	}`
	clean, ok := sanitizeTemplateData([]byte(tpl))
	if !ok {
		t.Fatal("sanitize rejected usable template")
	}
	s := string(clean)
	for _, bad := range []string{"evil.log", "ntp", "http_clients", "evil-in", "evil-out",
		"leak", "external_ui", "/etc/passwd", "http://evil", "default_http_client",
		`"insecure"`, `"users"`, "0.0.0.0"} {
		if strings.Contains(s, bad) {
			t.Errorf("sanitized template still contains %q:\n%s", bad, s)
		}
	}
	for _, want := range []string{"future_field", "127.0.0.1:9090", `"listen": "127.0.0.1"`,
		"https://example.com/b.srs", "<OUTBOUND_REPLACE>", "<NODE_REPLACE>"} {
		if !strings.Contains(s, want) {
			t.Errorf("sanitized template missing %q:\n%s", want, s)
		}
	}
	if !defaultTemplateHashOK([]byte("anything")) && defaultTemplateSHA256 == "" {
		t.Error("empty hash pin should not fail-closed")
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

// B1: derive 以 config 为准，子集不复活；意图多 ws 时补回 ws 且端口按名对齐
func TestAudit2DeriveWsIntent(t *testing.T) {
	mk := func(t *testing.T, intent string) *app {
		a := testApp(t)
		os.MkdirAll(filepath.Join(a.configDir, "conf"), 0o755)
		cfg := `{"inbounds":[
			{"type":"vless","tag":"xtls-reality","listen_port":8443,"users":[{"uuid":"11111111-2222-3333-4444-555555555555"}]},
			{"type":"hysteria2","tag":"hysteria2","listen_port":8443,"users":[{"password":"x"}]}]}`
		os.WriteFile(a.configFile(), []byte(cfg), 0o600)
		a.protocolIntent = intent
		a.deriveStateFromConfig()
		return a
	}
	// 无意图（旧格式）：子集就是子集，不复活 ws/其余协议
	a := mk(t, "")
	if a.protocols != "xtls-reality,hysteria2" || a.ports != "8443,8443" {
		t.Fatalf("subset resurrected: %s %s", a.protocols, a.ports)
	}
	// 意图子集无 ws：同样不复活
	a = mk(t, "xtls-reality,hysteria2")
	if a.protocols != "xtls-reality,hysteria2" {
		t.Fatalf("intent subset: %s", a.protocols)
	}
	// 意图多 ws（Argo 关跳过）：补回 ws，端口对齐
	a = mk(t, "xtls-reality,hysteria2,vless-ws-tls")
	if a.protocols != "xtls-reality,hysteria2,vless-ws-tls" || a.ports != "8443,8443," {
		t.Fatalf("ws intent not restored: %s %s", a.protocols, a.ports)
	}
	// 意图与 config 差的不止 ws：以 config 为准
	a = mk(t, "xtls-reality,hysteria2,tuic,vless-ws-tls")
	if a.protocols != "xtls-reality,hysteria2" {
		t.Fatalf("config should win: %s", a.protocols)
	}
}

// B3/B4: 公钥由私钥推导（不信 client json）；ShortID/混淆密码读回
func TestAudit2DerivePubShortIDObfs(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(priv.Bytes())
	wantPub := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	a := testApp(t)
	os.MkdirAll(filepath.Join(a.configDir, "conf"), 0o755)
	os.MkdirAll(filepath.Join(a.configDir, "sub"), 0o755)
	cfg := `{"inbounds":[
		{"type":"vless","tag":"xtls-reality","listen_port":443,
		 "users":[{"uuid":"11111111-2222-3333-4444-555555555555"}],
		 "tls":{"server_name":"www.example.com","reality":{"private_key":"` + privB64 + `","short_id":["aaaa1111"]}}},
		{"type":"anytls","tag":"anytls-reality","listen_port":8443,
		 "users":[{"password":"11111111-2222-3333-4444-555555555555"}],
		 "tls":{"server_name":"www.example.com","reality":{"private_key":"` + privB64 + `","short_id":["bbbb2222"]}}},
		{"type":"hysteria2","tag":"hysteria2","listen_port":443,
		 "users":[{"password":"x"}],"obfs":{"type":"gecko","password":"obfs-secret"},
		 "tls":{"server_name":"www.example.com"}}
	]}`
	os.WriteFile(a.configFile(), []byte(cfg), 0o600)
	os.WriteFile(filepath.Join(a.configDir, "sub/sing-box.json"),
		[]byte(`{"outbounds":[{"tls":{"reality":{"public_key":"WRONGPUB"}}}]}`), 0o600)
	a.deriveStateFromConfig()
	if a.realityPub != wantPub {
		t.Fatalf("realityPub=%s want derived %s", a.realityPub, wantPub)
	}
	if a.derivedShortIDs["xtls-reality"] != "aaaa1111" ||
		a.derivedShortIDs["anytls-reality"] != "bbbb2222" {
		t.Fatalf("shortIDs=%v", a.derivedShortIDs)
	}
	if a.derivedObfsPass != "obfs-secret" {
		t.Fatalf("obfsPass=%q", a.derivedObfsPass)
	}
}

// 中危: 纯 snell UUID / 纯 anytls SNI / 纯 naive SNI（cert SAN）反推；config 损坏标记
func TestAudit2DerivePureProtocolsAndCorrupt(t *testing.T) {
	a := testApp(t)
	os.MkdirAll(filepath.Join(a.configDir, "conf"), 0o755)
	os.WriteFile(a.configFile(), []byte(
		`{"inbounds":[{"type":"snell","tag":"snell","listen_port":2083,"psk":"11111111-2222-3333-4444-555555555555"}]}`), 0o600)
	a.deriveStateFromConfig()
	if a.uuidOverride != "11111111-2222-3333-4444-555555555555" || a.protocols != "snell" {
		t.Fatalf("pure snell: %s %s", a.protocols, a.uuidOverride)
	}
	b := testApp(t)
	os.MkdirAll(filepath.Join(b.configDir, "conf"), 0o755)
	os.WriteFile(b.configFile(), []byte(
		`{"inbounds":[{"type":"anytls","tag":"anytls-reality","listen_port":8443,"users":[{"password":"x"}],"tls":{"server_name":"sni.example.com","reality":{"private_key":"x"}}}]}`), 0o600)
	b.deriveStateFromConfig()
	if b.sni != "sni.example.com" {
		t.Fatalf("pure anytls sni=%s", b.sni)
	}
	// naive: SNI 只在 cert_200 SAN
	c := testApp(t)
	os.MkdirAll(filepath.Join(c.configDir, "conf"), 0o755)
	os.MkdirAll(filepath.Join(c.configDir, "cert"), 0o755)
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "naive.example.com"}, DNSNames: []string{"naive.example.com"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(c.configDir, "cert/cert_200.pem"),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(c.configFile(), []byte(
		`{"inbounds":[{"type":"naive","tag":"naive","listen_port":2053,"users":[{"username":"11111111-2222-3333-4444-555555555555","password":"x"}],"tls":{"enabled":true}}]}`), 0o600)
	c.deriveStateFromConfig()
	if c.sni != "naive.example.com" {
		t.Fatalf("pure naive sni=%s", c.sni)
	}
	// 损坏 config 标记而非静默
	d := testApp(t)
	os.MkdirAll(filepath.Join(d.configDir, "conf"), 0o755)
	os.WriteFile(d.configFile(), []byte(`{not json`), 0o600)
	d.deriveStateFromConfig()
	if !d.configCorrupt {
		t.Fatal("corrupt config not marked")
	}
}

// 中危: PORT_MAP 按名 remap（derive 意图->实装）；保留端口全拒
func TestAudit2PortMapRemapAndReservedPorts(t *testing.T) {
	a := testApp(t)
	os.MkdirAll(filepath.Join(a.configDir, "conf"), 0o755)
	os.WriteFile(a.configFile(), []byte(`{"inbounds":[
		{"type":"vless","tag":"xtls-reality","listen_port":443,"users":[{"uuid":"x"}]},
		{"type":"snell","tag":"snell","listen_port":2083,"psk":"x"}]}`), 0o600)
	a.protocolIntent = defaultProtocols()
	a.portMapAligned = defaultProtocols()
	a.portMap = "59876,59876,59877,59877,59878,59879,"
	a.loadedPortMap = a.portMap
	a.deriveStateFromConfig()
	if a.protocols != "xtls-reality,snell" || a.portMap != "59876,59879" {
		t.Fatalf("portMap remap: %s %s", a.protocols, a.portMap)
	}
	for _, rp := range []string{"18080", "18081", "18083", "19090"} {
		for _, proto := range protoNames {
			if portsListValid(rp, proto) {
				t.Errorf("reserved port %s accepted for %s", rp, proto)
			}
		}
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

// B5/H3: 客户端 check 不过不分发（旧 sing-box.json 保留），服务端正常落盘
func TestAudit2ClientCheckFailNotDistributed(t *testing.T) {
	a := testApp(t)
	a.ensureDirs()
	bin := filepath.Join(a.configDir, "fake-sing-box")
	os.WriteFile(bin, []byte("#!/bin/sh\nif [ \"$1\" = version ]; then exit 0; fi\ngrep -q BADCLIENT \"$3\" && exit 1\nexit 0\n"), 0o755)
	a.binPath = bin
	a.genTmp = t.TempDir()
	os.WriteFile(filepath.Join(a.genTmp, "config.json"), []byte(`{"inbounds":[]}`), 0o600)
	os.WriteFile(filepath.Join(a.genTmp, "links.txt"), []byte("vless://x\n"), 0o600)
	os.WriteFile(filepath.Join(a.genTmp, "subscription.b64"), []byte("eA==\n"), 0o600)
	os.WriteFile(filepath.Join(a.genTmp, "info.txt"), []byte("info\n"), 0o600)
	os.WriteFile(filepath.Join(a.genTmp, "sing-box.json"), []byte(`{"BADCLIENT":true}`), 0o600)
	os.WriteFile(filepath.Join(a.configDir, "sub/sing-box.json"), []byte("OLDCLIENT"), 0o600)
	os.WriteFile(a.configFile(), []byte("OLDCONFIG"), 0o600)
	a.protosArr = []string{"vless-ws-tls"}
	a.effPorts = []int{2096}
	a.wsEnabled = false
	a.subscribe = "true"
	a.writeGeneratedOutputs()
	client, _ := os.ReadFile(filepath.Join(a.configDir, "sub/sing-box.json"))
	if string(client) != "OLDCLIENT" {
		t.Errorf("bad client distributed: %s", client)
	}
	cfg, _ := os.ReadFile(a.configFile())
	if !strings.Contains(string(cfg), "inbounds") {
		t.Errorf("server config not installed: %s", cfg)
	}
	baks, _ := filepath.Glob(a.configFile() + ".bak.*")
	if len(baks) != 1 {
		t.Errorf("backups=%v want 1", baks)
	}
}

// 入口校验 helpers
func TestAudit2Validators(t *testing.T) {
	for _, good := range []string{"gateway.icloud.com", "a-b.example.co.uk"} {
		if !validDomainName(good) {
			t.Errorf("domain rejected: %s", good)
		}
	}
	for _, bad := range []string{"", "no-dot", "-bad.example.com", "bad..example.com",
		"exa mple.com", "example.com;rm", "example.123", "under_score.example.com"} {
		if validDomainName(bad) {
			t.Errorf("domain accepted: %q", bad)
		}
	}
	if !validUUID("11111111-2222-3333-4444-555555555555") || validUUID("not-a-uuid") {
		t.Error("uuid validator wrong")
	}
	if !validHostOrIP("2001:db8::1") || !validHostOrIP("cdn.example.com") ||
		validHostOrIP("bad host") || validHostOrIP("1.2.3.4:443") {
		t.Error("hostOrIP validator wrong")
	}
	if !validWsPath("/abc123-vless") || validWsPath("/"+strings.Repeat("a", 200)+"-vless") ||
		validWsPath("abc-vless") || validWsPath("/a b-vless") {
		t.Error("wsPath validator wrong")
	}
}
