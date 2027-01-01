package main

import (
	"bufio"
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

func TestPortsAndLetters(t *testing.T) {
	if !portsListValid("443,443,8443", "xtls-reality,hysteria2,tuic") {
		t.Fatal("valid ports rejected")
	}
	if portsListValid("443,443", "xtls-reality,anytls-reality") {
		t.Fatal("tcp duplicate accepted")
	}
	if portsListValid("18083", "xtls-reality") {
		t.Fatal("reserved port accepted")
	}
	if got, ok := lettersToProtocols("bcd"); !ok || got != "xtls-reality,hysteria2,anytls-reality" {
		t.Fatalf("letters bcd: %s %v", got, ok)
	}
	if _, ok := lettersToProtocols("bb"); ok {
		t.Fatal("duplicate letters accepted")
	}
	// 协议输入只接受字母：全名/别名/逗号分隔/a 混排一律拒绝
	for _, bad := range []string{"xtls-reality", "xtls-reality,hysteria2", "hy2", "xtls", "b,c,d", "ab", "ba", "i", "l", "m", "n", "B", ""} {
		if _, ok := lettersToProtocols(bad); ok {
			t.Fatalf("non-letter protocols accepted: %q", bad)
		}
	}
	if got, ok := lettersToProtocols("bcdf"); !ok || got != "xtls-reality,hysteria2,anytls-reality,naive" {
		t.Fatalf("letters bcdf: %s %v", got, ok)
	}
	if got, ok := lettersToProtocols("a"); !ok || got != defaultProtocols() {
		t.Fatalf("letters a: %s %v", got, ok)
	}
	if protocolsToLetters(defaultProtocols()) != "a" {
		t.Fatal("all letters != a")
	}
	// 输入顺序归一化为协议表顺序（ws 末尾 h）
	if got, ok := lettersToProtocols("hcb"); !ok || got != "xtls-reality,hysteria2,vless-ws-tls" {
		t.Fatalf("letters hcb: %s %v", got, ok)
	}
	if defaultPortsFor(defaultProtocols()) != "443,443,8443,8443,2053,2083,2096" {
		t.Fatalf("default ports: %s", defaultPortsFor(defaultProtocols()))
	}
}

// 协议字母派生后输出逐字不变：hint 全串、全选字母、范围边界。
func TestRefactorProtoLetterDerivation(t *testing.T) {
	wantHint := "a=全选 b=xtls-reality c=hysteria2 d=anytls-reality e=tuic f=naive g=snell h=vless-ws-tls"
	if protoLetterHint != wantHint {
		t.Errorf("protoLetterHint = %q, want %q", protoLetterHint, wantHint)
	}
	if got := protocolsToLetters(defaultProtocols()); got != "a" {
		t.Errorf("protocolsToLetters(全选) = %q, want a", got)
	}
	for _, in := range []string{"b", "h", "bh", "bcdefgh"} {
		if _, ok := lettersToProtocols(in); !ok {
			t.Errorf("lettersToProtocols(%q) 应合法", in)
		}
	}
	for _, in := range []string{"i", "bb", "ab", ""} {
		if _, ok := lettersToProtocols(in); ok {
			t.Errorf("lettersToProtocols(%q) 应非法", in)
		}
	}
}

func TestProtocolsAExpands(t *testing.T) {
	a := &app{out: &strings.Builder{}, errOut: &strings.Builder{}, logFile: os.DevNull}
	a.parseArgs([]string{"install", "--protocols", "a"})
	if a.protocols != defaultProtocols() {
		t.Errorf("protocols = %q, want all", a.protocols)
	}
	a.validateProtocols("a")
	if len(a.protosArr) != 7 {
		t.Errorf("protosArr = %v, want 7", a.protosArr)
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

// --cdn off 明确关闭优选，与未设置（默认优选）区分
func TestParseCDNOff(t *testing.T) {
	a := testApp(t)
	a.cdn = "off"
	a.parseCDN()
	if a.cdn != "off" || a.cdnHost != "" {
		t.Errorf("cdn off: cdn=%q host=%q", a.cdn, a.cdnHost)
	}
	a.cdn = "2"
	a.parseCDN()
	if a.cdnHost != cdnDomains[1] || a.cdn != cdnDomains[1] {
		t.Errorf("cdn index: cdn=%q host=%q", a.cdn, a.cdnHost)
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

func TestParseArgsInstall(t *testing.T) {
	a := testApp(t)
	cmd, _ := a.parseArgs([]string{"install", "--protocols", "bcd", "--ports", "443,,8443",
		"--port-map", "59876,59876,", "--argo", "false", "--dynamic-sub", "true",
		"--hy2-realm", "https://realm.example.com", "--node-name", "myhost"})
	if cmd != "install" {
		t.Fatalf("cmd=%s", cmd)
	}
	if a.protocols != "xtls-reality,hysteria2,anytls-reality" || a.ports != "443,,8443" || a.portMap != "59876,59876," {
		t.Fatalf("protos/ports/map: %s %s %s", a.protocols, a.ports, a.portMap)
	}
	if a.argo != "false" || a.dynamicSub != "true" || a.hy2Realm != "true" ||
		a.hy2RealmURL != "https://realm.example.com" || a.nodeName != "myhost" || !a.nodeManual {
		t.Fatalf("flags: %+v", a)
	}
}

func TestParseArgsShortcuts(t *testing.T) {
	for in, want := range map[string]string{
		"-l": "fast", "-n": "nodes", "-d": "change", "-r": "protocols",
		"-s": "toggle-singbox", "-a": "toggle-argo", "-t": "stats",
		"-v": "update", "-u": "uninstall",
	} {
		a := testApp(t)
		cmd, _ := a.parseArgs([]string{in})
		if cmd != want {
			t.Fatalf("%s -> %s, want %s", in, cmd, want)
		}
	}
	a := testApp(t)
	_, action := a.parseArgs([]string{"-t", "reset"})
	if action != "reset" {
		t.Fatalf("stats action=%s", action)
	}
}

// knownFlags 由 strFlags/boolFlags/specialFlags 派生后，集合须与重构前
// 手维护清单逐项一致，且三表互不重叠（重叠会掩盖漏登记）。
func TestRefactorKnownFlagsDerived(t *testing.T) {
	want := map[string]bool{
		"--sni": true, "--hy2-hopping": true, "--port-map": true, "--hy2-obfs": true,
		"--hy2-up": true, "--hy2-down": true, "--hy2-realm-url": true,
		"--hy2-realm-token": true, "--hy2-realm-id": true, "--hy2-realm-stun": true,
		"--cdn": true, "--cdn-port": true, "--argo-domain": true, "--argo-auth": true,
		"--uuid": true, "--subscribe": true, "--agent-bin": true,
		"--stats": true, "--subscribe-argo": true, "--dynamic-sub": true,
		"--auto-update": true, "--warp": true, "--ports": true, "--protocol": true, "--protocols": true,
		"--fresh": true, "--server-ip": true, "--hy2-realm": true, "--cdn-list": true,
		"--argo": true, "--argo=true": true, "--argo=false": true, "--no-argo": true,
		"--argo-temp": true, "--agent-url": true, "--client-template": true,
		"--node-name": true, "--force-config": true, "--full": true,
		"-h": true, "--help": true,
	}
	if len(knownFlags) != len(want) {
		t.Fatalf("knownFlags 共 %d 项， want %d 项：%v", len(knownFlags), len(want), knownFlags)
	}
	for k := range want {
		if !knownFlags[k] {
			t.Errorf("knownFlags 缺 %s", k)
		}
	}
	a := &app{}
	seen := map[string]string{}
	for name, table := range map[string]map[string]*string{"strFlags": a.strFlags(), "boolFlags": a.boolFlags()} {
		for k := range table {
			if prev, dup := seen[k]; dup {
				t.Errorf("%s 同时登记在 %s 与 %s", k, prev, name)
			}
			seen[k] = name
		}
	}
	for _, k := range specialFlags {
		if prev, dup := seen[k]; dup {
			t.Errorf("%s 同时登记在 %s 与 specialFlags", k, prev)
		}
		seen[k] = "specialFlags"
	}
	// flagValue 语义不变：紧跟已知 flag 视为缺值，未知 - 值照常接受
	if _, ok := flagValue([]string{"--uuid", "--sni", "x"}, 0); ok {
		t.Error("flagValue(--uuid --sni) 应为缺值")
	}
	if v, ok := flagValue([]string{"--node-name", "-"}, 0); !ok || v != "-" {
		t.Errorf("flagValue(--node-name -) = %q,%v want -,true", v, ok)
	}
}

// clearStaleArgoFiles 跟随统一判定：含 TunnelSecret 子串的 Token 走
// Token 分支（清 tunnel.json/yml、留 .argo-domain），真 Json 反之。
func TestRefactorClearStaleArgoFilesTokenWithTunnelSecret(t *testing.T) {
	setup := func(auth string) (*app, func(string) bool) {
		dir := t.TempDir()
		for _, n := range []string{".argo-domain", "tunnel.json", "tunnel.yml"} {
			if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		exists := func(n string) bool {
			_, err := os.Stat(filepath.Join(dir, n))
			return err == nil
		}
		return &app{configDir: dir, argo: "true", argoAuth: auth}, exists
	}
	a, exists := setup(strings.Repeat("A", 60) + "TunnelSecret" + strings.Repeat("B", 60))
	a.clearStaleArgoFiles()
	if !exists(".argo-domain") || exists("tunnel.json") || exists("tunnel.yml") {
		t.Error("Token（含 TunnelSecret 子串）应保留 .argo-domain、清 tunnel.json/yml")
	}
	a, exists = setup(`{"TunnelSecret":"s","TunnelID":"i"}`)
	a.clearStaleArgoFiles()
	if exists(".argo-domain") || !exists("tunnel.json") || !exists("tunnel.yml") {
		t.Error("Json 应清 .argo-domain、保留 tunnel.json/yml")
	}
}

func TestFlagValueMissing(t *testing.T) {
	cases := []struct {
		rest []string
		i    int
		want string
		ok   bool
	}{
		{[]string{"--uuid"}, 0, "", false},
		{[]string{"--uuid", "--sni", "x"}, 0, "", false},
		{[]string{"--uuid", "abc"}, 0, "abc", true},
		{[]string{"--node-name", "-"}, 0, "-", true},
		{[]string{"--hy2-hopping", "20000-30000"}, 0, "20000-30000", true},
	}
	for _, c := range cases {
		got, ok := flagValue(c.rest, c.i)
		if got != c.want || ok != c.ok {
			t.Errorf("flagValue(%v,%d) = %q,%v want %q,%v", c.rest, c.i, got, ok, c.want, c.ok)
		}
	}
	// --argo 无值仍是开（可选值语义不被缺值校验误伤）
	a := testApp(t)
	a.parseArgs([]string{"install", "--argo"})
	if a.argo != "true" {
		t.Errorf("--argo without value: argo=%q, want true", a.argo)
	}
	a = testApp(t)
	a.parseArgs([]string{"install", "--argo", "--protocols", "bcd"})
	if a.argo != "true" || !strings.Contains(a.protocols, "xtls-reality") {
		t.Errorf("--argo followed by flag: argo=%q protocols=%q", a.argo, a.protocols)
	}
}

func TestClearStaleArgoFiles(t *testing.T) {
	setup := func(t *testing.T) *app {
		a := testApp(t)
		for _, name := range []string{".argo-domain", "tunnel.json", "tunnel.yml"} {
			os.WriteFile(filepath.Join(a.configDir, name), []byte("x"), 0o600)
		}
		return a
	}
	exists := func(a *app, name string) bool {
		_, err := os.Stat(filepath.Join(a.configDir, name))
		return err == nil
	}
	// 关 Argo：全清
	a := setup(t)
	a.argo = "false"
	a.clearStaleArgoFiles()
	if exists(a, ".argo-domain") || exists(a, "tunnel.json") || exists(a, "tunnel.yml") {
		t.Error("argo off should clear all stale files")
	}
	// Json 固定：清旧临时域名，tunnel.json 留给 system 重写
	a = setup(t)
	a.argo, a.argoAuth = "true", `{"TunnelID":"i","TunnelSecret":"s"}`
	a.clearStaleArgoFiles()
	if exists(a, ".argo-domain") || !exists(a, "tunnel.json") {
		t.Error("json mode should clear .argo-domain only")
	}
	// Token/临时：清 Json 凭据，保留 .argo-domain 作刷新替换源
	a = setup(t)
	a.argo, a.argoAuth = "true", ""
	a.clearStaleArgoFiles()
	if exists(a, "tunnel.json") || exists(a, "tunnel.yml") || !exists(a, ".argo-domain") {
		t.Error("temp mode should clear tunnel.json/yml, keep .argo-domain")
	}
	// 未表态：不动
	a = setup(t)
	a.argo = ""
	a.clearStaleArgoFiles()
	if !exists(a, ".argo-domain") || !exists(a, "tunnel.json") {
		t.Error("undecided argo should not delete files")
	}
}

func TestResetAppAfterUninstall(t *testing.T) {
	a := testApp(t)
	dir := a.configDir
	a.subscribeToken, a.argoAuth, a.argoDomain = "tok", "auth", "sub.example.com"
	a.protocols, a.ports, a.nodeName = "hysteria2", "443", "old"
	a.resetAppAfterUninstall()
	if a.configDir != dir {
		t.Errorf("configDir changed: %q", a.configDir)
	}
	if a.subscribeToken != "" || a.argoAuth != "" || a.argoDomain != "" ||
		a.ports != "" || a.nodeName != "" {
		t.Errorf("stale fields retained: %+v", a)
	}
	if a.protocols != defaultProtocols() {
		t.Errorf("protocols = %q, want defaults", a.protocols)
	}
}

func TestConfirmStatsReset(t *testing.T) {
	for input, want := range map[string]bool{"y\n": true, "Y\n": true, "n\n": false, "\n": false, "": false} {
		a := testApp(t)
		a.in = bufio.NewReader(strings.NewReader(input))
		if got := a.confirmStatsReset(); got != want {
			t.Errorf("confirmStatsReset(%q) = %v, want %v", input, got, want)
		}
	}
}

func TestTrimTokenFields(t *testing.T) {
	a := testApp(t)
	a.subscribeToken, a.statsSecret = "tok123\n", " secret\r\n"
	a.trimTokenFields()
	if a.subscribeToken != "tok123" || a.statsSecret != "secret" {
		t.Errorf("trim: %q %q", a.subscribeToken, a.statsSecret)
	}
}

func TestDeriveStateFromConfig(t *testing.T) {
	a := testApp(t)
	os.MkdirAll(filepath.Join(a.configDir, "conf"), 0o755)
	os.MkdirAll(filepath.Join(a.configDir, "sub"), 0o755)
	cfg := `{"inbounds":[
		{"type":"vless","tag":"xtls-reality","listen_port":443,
		 "users":[{"uuid":"11111111-2222-3333-4444-555555555555"}],
		 "tls":{"server_name":"www.example.com","reality":{"private_key":"PRIVKEY"}}},
		{"type":"hysteria2","tag":"hysteria2","listen_port":443,
		 "users":[{"password":"11111111-2222-3333-4444-555555555555"}],
		 "obfs":{"type":"salamander"},"up_mbps":100,"down_mbps":200,
		 "tls":{"server_name":"www.example.com"}},
		{"type":"vless","tag":"vless-ws-tls","listen_port":18081,
		 "users":[{"uuid":"11111111-2222-3333-4444-555555555555"}]}
	],"experimental":{"clash_api":{"external_controller":"127.0.0.1:19090"}}}`
	os.WriteFile(a.configFile(), []byte(cfg), 0o600)
	os.WriteFile(filepath.Join(a.configDir, ".subscribe-token"), []byte("tok123"), 0o600)
	os.WriteFile(filepath.Join(a.configDir, ".stats-secret"), []byte("sec123"), 0o600)
	client := `{"outbounds":[{"type":"vless","tls":{"reality":{"public_key":"PUBKEY"}}}]}`
	os.WriteFile(filepath.Join(a.configDir, "sub/sing-box.json"), []byte(client), 0o600)

	a.deriveStateFromConfig()
	if a.protocols != "xtls-reality,hysteria2,vless-ws-tls" {
		t.Fatalf("protocols=%s", a.protocols)
	}
	if a.ports != "443,443," { // ws 回环口记空位，与 bash derive 一致（prepare 时归一化）
		t.Fatalf("ports=%q", a.ports)
	}
	if a.uuidOverride != "11111111-2222-3333-4444-555555555555" || a.sni != "www.example.com" ||
		a.realityPriv != "PRIVKEY" || a.realityPub != "" /* B3: 公钥恒由私钥推导，假私钥推不出为空，不信任 client json */ {
		t.Fatalf("uuid/sni/keys: %s %s %s %s", a.uuidOverride, a.sni, a.realityPriv, a.realityPub)
	}
	// 存量入站 up100/down200 是旧服务端语义，读回互换为客户端语义
	if a.hy2Obfs != "salamander" || a.hy2Up != "200" || a.hy2Down != "100" || a.hy2Realm != "false" {
		t.Fatalf("hy2: %s %s %s %s", a.hy2Obfs, a.hy2Up, a.hy2Down, a.hy2Realm)
	}
	if a.stats != "true" || a.subscribeToken != "tok123" || a.statsSecret != "sec123" {
		t.Fatalf("stats/token/secret: %s %s %s", a.stats, a.subscribeToken, a.statsSecret)
	}
}

func TestLastArgsRoundTrip(t *testing.T) {
	a := testApp(t)
	a.serverIP = "203.0.113.7"
	a.portMap = "59876,59876,,59877"
	a.argo, a.argoDomain = "true", "tunnel.example.com"
	a.argoAuth = `{"TunnelID":"x","TunnelSecret":"y'z"}`
	a.nodeName = "my host"
	a.dynamicSub = "true"
	a.saveLastArgs()

	b := testApp(t)
	b.configDir = a.configDir
	b.loadLastArgsFile(filepath.Join(a.configDir, "conf/last-args.conf"))
	if b.serverIP != "203.0.113.7" || b.portMap != "59876,59876,,59877" ||
		b.argoDomain != "tunnel.example.com" || b.argoAuth != a.argoAuth ||
		b.nodeName != "my host" || b.dynamicSub != "true" {
		t.Fatalf("roundtrip: %+v", b)
	}
}

// 存量旧序 config（v7.15 重排序前）反推：协议归一化新序，
// 端口与 PORT_MAP 按协议名迁移，naive/snell 旧端口保留不被新默认覆盖。
func TestDeriveLegacyOrderMigration(t *testing.T) {
	a := testApp(t)
	os.MkdirAll(filepath.Join(a.configDir, "conf"), 0o755)
	cfg := `{"inbounds":[
		{"type":"vless","tag":"xtls-reality","listen_port":443,"users":[{"uuid":"11111111-2222-3333-4444-555555555555"}]},
		{"type":"hysteria2","tag":"hysteria2","listen_port":443,"users":[{"password":"x"}]},
		{"type":"tuic","tag":"tuic","listen_port":8443,"users":[{"uuid":"11111111-2222-3333-4444-555555555555","password":"x"}]},
		{"type":"vless","tag":"vless-ws-tls","listen_port":18081,"users":[{"uuid":"11111111-2222-3333-4444-555555555555"}]},
		{"type":"anytls","tag":"anytls-reality","listen_port":8443,"users":[{"password":"x"}]},
		{"type":"naive","tag":"naive","listen_port":2083,"users":[{"username":"x","password":"x"}]},
		{"type":"snell","tag":"snell","listen_port":2053,"users":[{"password":"x"}]}
	]}`
	os.WriteFile(a.configFile(), []byte(cfg), 0o600)
	a.portMap = "59876,59876,59877,,59877,59878,59879" // 旧序对齐
	a.deriveStateFromConfig()
	if a.protocols != defaultProtocols() {
		t.Fatalf("protocols=%s", a.protocols)
	}
	if a.ports != "443,443,8443,8443,2083,2053," {
		t.Fatalf("ports=%q", a.ports)
	}
	if a.portMap != "59876,59876,59877,59877,59878,59879" {
		t.Fatalf("portMap=%q", a.portMap)
	}
	// derive 重复调用不二次重排
	a.deriveStateFromConfig()
	if a.portMap != "59876,59876,59877,59877,59878,59879" {
		t.Fatalf("portMap after re-derive=%q", a.portMap)
	}
}

// v7.18: 未知 inbound 跳过不判损坏；全未知才损坏；realm_id==UUID 强制轮换。
func TestDeriveUnknownInboundAndRealmRotate(t *testing.T) {
	a := testApp(t)
	os.MkdirAll(filepath.Join(a.configDir, "conf"), 0o755)
	uuid := "11111111-2222-3333-4444-555555555555"
	cfg := `{"inbounds":[
		{"type":"vless","tag":"xtls-reality","listen_port":443,"users":[{"uuid":"` + uuid + `"}]},
		{"type":"hysteria2","tag":"hysteria2","listen_port":443,"users":[{"password":"` + uuid + `"}],
		 "realm":{"server_url":"https://realm.hy2.io","token":"public","realm_id":"` + uuid + `"}},
		{"type":"socks","tag":"my-manual-socks","listen_port":1080}
	]}`
	os.WriteFile(a.configFile(), []byte(cfg), 0o600)
	a.deriveStateFromConfig()
	if a.configCorrupt {
		t.Fatalf("unknown inbound judged corrupt: %s", a.configCorruptErr)
	}
	if a.protocols != "xtls-reality,hysteria2" {
		t.Errorf("protocols=%s", a.protocols)
	}
	if a.hy2RealmID == "" || a.hy2RealmID == uuid {
		t.Errorf("realm_id not rotated: %q", a.hy2RealmID)
	}
	// 全未知 inbound = 空，判损坏
	b := testApp(t)
	os.MkdirAll(filepath.Join(b.configDir, "conf"), 0o755)
	os.WriteFile(b.configFile(), []byte(`{"inbounds":[{"type":"socks","tag":"manual","listen_port":1080}]}`), 0o600)
	b.deriveStateFromConfig()
	if !b.configCorrupt {
		t.Error("all-unknown inbounds should be corrupt")
	}
}

// v7.18: load/derive 前清零，删协议再加回旧私钥/token/Argo 凭据不复活。
func TestLoadDeriveClearsStaleState(t *testing.T) {
	a := testApp(t)
	os.MkdirAll(filepath.Join(a.configDir, "conf"), 0o755)
	cfg := `{"inbounds":[{"type":"vless","tag":"xtls-reality","listen_port":443,
		"users":[{"uuid":"11111111-2222-3333-4444-555555555555"}],
		"tls":{"server_name":"sni.example.com","reality":{"private_key":"PRIVKEY"}}}]}`
	os.WriteFile(a.configFile(), []byte(cfg), 0o600)
	os.WriteFile(filepath.Join(a.configDir, ".subscribe-token"), []byte("tok123"), 0o600)
	a.deriveStateFromConfig()
	if a.realityPriv != "PRIVKEY" || a.subscribeToken != "tok123" {
		t.Fatalf("derive1: priv=%q tok=%q", a.realityPriv, a.subscribeToken)
	}
	// 删掉 xtls 与 token 文件后重新 derive：旧值不得残留
	os.WriteFile(a.configFile(), []byte(
		`{"inbounds":[{"type":"snell","tag":"snell","listen_port":2083,"psk":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}]}`), 0o600)
	os.Remove(filepath.Join(a.configDir, ".subscribe-token"))
	a.deriveStateFromConfig()
	if a.realityPriv != "" || a.realityPub != "" || a.subscribeToken != "" || a.sni != "" {
		t.Errorf("stale state resurrected: priv=%q pub=%q tok=%q sni=%q",
			a.realityPriv, a.realityPub, a.subscribeToken, a.sni)
	}
	if a.protocols != "snell" {
		t.Errorf("protocols=%s", a.protocols)
	}
	// last-args 缺项不复活菜单残留 Argo 凭据/节点名
	a.argo, a.argoAuth, a.argoDomain, a.nodeName = "true", "old-token", "old.example.com", "oldhost"
	la := filepath.Join(a.configDir, "conf/last-args.conf")
	os.WriteFile(la, []byte("SUBSCRIBE='true'\n"), 0o600)
	a.loadLastArgsFile(la)
	if a.argoAuth != "" || a.argoDomain != "" || a.nodeName != "" {
		t.Errorf("last-args stale resurrected: auth=%q domain=%q node=%q", a.argoAuth, a.argoDomain, a.nodeName)
	}
}

// last-args 一致性：load 侧 lastArgFields 键集 == save 侧 lastArgRows 键集。
func TestRefactorLastArgKeysConsistent(t *testing.T) {
	a := &app{}
	fields := a.lastArgFields()
	rows := a.lastArgRows("", "")
	rowKeys := map[string]bool{}
	for _, r := range rows {
		if rowKeys[r.key] {
			t.Errorf("lastArgRows 键重复：%s", r.key)
		}
		rowKeys[r.key] = true
		if _, ok := fields[r.key]; !ok {
			t.Errorf("lastArgRows 有 %s，lastArgFields 没有（存了读不回）", r.key)
		}
	}
	for k := range fields {
		if !rowKeys[k] {
			t.Errorf("lastArgFields 有 %s，lastArgRows 没有（读了存不下）", k)
		}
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
