package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testApp(t *testing.T) *app {
	t.Helper()
	a := newApp()
	a.configDir = t.TempDir()
	a.logFile = filepath.Join(a.configDir, "install.log")
	a.out = &strings.Builder{}
	a.errOut = &strings.Builder{}
	return a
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

func TestDaemonInvocation(t *testing.T) {
	if !isDaemonInvocation([]string{"--config-dir", "/etc/sing-box", "--watch=true"}) {
		t.Fatal("daemon args not detected")
	}
	if isDaemonInvocation([]string{"install", "--argo", "false"}) || isDaemonInvocation(nil) ||
		isDaemonInvocation([]string{"-n"}) {
		t.Fatal("CLI args misdetected as daemon")
	}
}

func TestVersionCompare(t *testing.T) {
	if versionCompare("1.14.11", "1.15.0-alpha.1") >= 0 {
		t.Fatal("stable < prerelease-next wrong")
	}
	if versionCompare("1.15.0", "1.15.0-alpha.1") <= 0 {
		t.Fatal("release should > prerelease")
	}
	if maxVersion([]string{"1.14.9", "1.14.11", "1.14.10"}) != "1.14.11" {
		t.Fatal("maxVersion wrong")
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

// v7.18: CLI 锁在 /run（runDir）按 configDir 哈希区分多实例，不在 configDir；
// runDir 不可写回退 TempDir。
func TestCLILockPathHashedOutsideConfigDir(t *testing.T) {
	a := testApp(t)
	a.runDir = t.TempDir()
	lock, ok := a.acquireCLILock("menu", "")
	if !ok || lock == nil {
		t.Fatalf("lock: ok=%v lock=%v", ok, lock)
	}
	if _, err := os.Stat(a.cliLockPathIn(a.runDir)); err != nil {
		t.Errorf("lock file not in runDir: %v", err)
	}
	if entries, _ := os.ReadDir(a.configDir); len(entries) != 0 {
		t.Errorf("lock polluted configDir: %v", entries)
	}
	// 同 configDir 第二个进程被挡，不同 configDir（多实例）可并行
	b := testApp(t)
	b.configDir, b.runDir = a.configDir, a.runDir
	if _, ok := b.acquireCLILock("change", ""); ok {
		t.Error("same configDir should be blocked")
	}
	c := testApp(t)
	c.runDir = a.runDir
	lock2, ok := c.acquireCLILock("change", "")
	if !ok || lock2 == nil {
		t.Errorf("different configDir should lock independently: ok=%v", ok)
	}
	unlockFlock(lock)
	unlockFlock(lock2)
	// runDir 不存在/不可写 -> 回退 TempDir
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	d := testApp(t)
	d.runDir = filepath.Join(tmp, "no-such-dir", "run")
	lock3, ok := d.acquireCLILock("menu", "")
	if !ok || lock3 == nil {
		t.Fatalf("fallback lock: ok=%v lock=%v", ok, lock3)
	}
	if _, err := os.Stat(d.cliLockPathIn(tmp)); err != nil {
		t.Errorf("fallback lock not in TempDir: %v", err)
	}
	unlockFlock(lock3)
}

func TestPeekCLICommand(t *testing.T) {
	for args, want := range map[string][2]string{
		"": {"menu", ""}, "-l": {"fast", ""}, "-t": {"stats", ""},
		"-t reset": {"stats", "reset"}, "install": {"install", ""}, "-u": {"uninstall", ""},
	} {
		var argv []string
		if args != "" {
			argv = strings.Split(args, " ")
		}
		cmd, act := peekCLICommand(argv)
		if cmd != want[0] || act != want[1] {
			t.Errorf("peek(%q)=%s,%s want %s,%s", args, cmd, act, want[0], want[1])
		}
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

// isArgoJSONAuth 统一判定：须同时含带引号的 "TunnelSecret" 与 "TunnelID"；
// Token 里恰含 TunnelSecret 子串不再误判为 Json。
func TestRefactorIsArgoJSONAuth(t *testing.T) {
	cases := []struct {
		auth string
		want bool
	}{
		{`{"AccountTag":"x","TunnelSecret":"s","TunnelID":"i"}`, true},
		{"", false},
		{strings.Repeat("A", 60) + "TunnelSecret" + strings.Repeat("B", 60), false}, // Token 含子串
		{`{"TunnelSecret":"s"}`, false},                                             // 缺 TunnelID
		{`{"TunnelID":"i"}`, false},                                                 // 缺 TunnelSecret
		{`TunnelSecret TunnelID`, false},                                            // 无引号
	}
	for _, c := range cases {
		a := &app{argoAuth: c.auth}
		if got := a.isArgoJSONAuth(); got != c.want {
			t.Errorf("isArgoJSONAuth(%q) = %v, want %v", c.auth, got, c.want)
		}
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
