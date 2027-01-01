package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 畸形输入/动态订阅/ws 分流/属主判定/模板 lint/启动回滚回归测试。

func expectExitCode(t *testing.T, fn func()) (code int) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			if e, ok := r.(exitError); ok {
				code = e.code
				return
			}
			panic(r)
		}
	}()
	fn()
	return 0
}

func TestCDNPortInvalidAlwaysRejected(t *testing.T) {
	// CDN 未设置（默认优选）/off/显式域名时 CDN_PORT 非法都必须拒绝，
	// 不能落到 ws 链接端口 0。
	for _, cdn := range []string{"", "off", "openai.com"} {
		for _, port := range []string{"abc", "0", "99999", "-1", "44 3"} {
			a := testApp(t)
			a.cdn, a.cdnPort = cdn, port
			if code := expectExitCode(t, a.parseCDN); code != 1 {
				t.Errorf("cdn=%q port=%q exit=%d, want 1", cdn, port, code)
			}
		}
	}
	// 未设置 CDN 时 80 归一 443（默认优选组 ws 链接用它）
	a := testApp(t)
	a.cdn, a.cdnPort = "", "80"
	a.parseCDN()
	if a.cdnPort != "443" || a.cdn != "" || a.cdnHost != "" {
		t.Errorf("default cdn port80: port=%q cdn=%q host=%q", a.cdnPort, a.cdn, a.cdnHost)
	}
	if validLastArgValue("CDN_PORT", "abc") || validLastArgValue("CDN_PORT", "99999") ||
		!validLastArgValue("CDN_PORT", "8443") {
		t.Error("CDN_PORT last-args 校验未收紧")
	}
}

func TestPortsWithSpacesNormalized(t *testing.T) {
	if !portsListValid("443, 443 , 8443", "xtls-reality,hysteria2,tuic") {
		t.Error("逗号旁空白应容忍")
	}
	if portsListValid("4 43", "xtls-reality") {
		t.Error("数字内部空格应拒绝")
	}
	a := testApp(t)
	a.protosArr = []string{"xtls-reality", "hysteria2", "tuic"}
	a.ports = "443, 443, 8443"
	a.portsArr = strings.Split(a.ports, ",")
	a.prepareEffectivePorts()
	want := []int{443, 443, 8443}
	for i, w := range want {
		if a.effPorts[i] != w {
			t.Fatalf("effPorts=%v, want %v（空格曾让 listen_port 落 0）", a.effPorts, want)
		}
	}
	if strings.Contains(a.ports, " ") {
		t.Errorf("ports 未归一化: %q", a.ports)
	}
}

func TestHoppingCoversOtherUDPPortsRejected(t *testing.T) {
	for _, tc := range []struct {
		protos  []string
		hopping string
	}{
		{[]string{"hysteria2", "tuic"}, "8000:9000"},  // 覆盖 tuic 8443
		{[]string{"hysteria2", "naive"}, "2000:3000"}, // 覆盖 naive 2053（UDP）
	} {
		a := testApp(t)
		a.protosArr, a.hy2Hopping = tc.protos, tc.hopping
		if code := expectExitCode(t, a.prepareEffectivePorts); code != 1 {
			t.Errorf("%v hopping=%s exit=%d, want 1", tc.protos, tc.hopping, code)
		}
	}
	// 不覆盖他人、或只覆盖 hy2 自身口：放行
	for _, hopping := range []string{"20000:30000", "400:500"} {
		a := testApp(t)
		a.protosArr = []string{"hysteria2", "tuic"}
		a.hy2Hopping = hopping
		a.prepareEffectivePorts()
	}
}

func TestWarpAccountValidationTight(t *testing.T) {
	key := "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
	base := warpAccount{
		PrivateKey: key, PeerPublicKey: key,
		AddressV4: "172.16.0.2", AddressV6: "2606:4700:110:abcd::2",
		PeerEndpoint: "engage.cloudflareclient.com:2408", Reserved: []int{1, 2, 3},
	}
	if !base.valid() {
		t.Fatal("合法 WARP 账号被拒")
	}
	bads := []func(*warpAccount){
		func(w *warpAccount) { w.PrivateKey = "priv" },
		func(w *warpAccount) { w.PeerPublicKey = "AAAA" }, // base64 但非 32 字节
		func(w *warpAccount) { w.AddressV4 = "2606:4700::2" },
		func(w *warpAccount) { w.AddressV4 = "127.0.0.1" },
		func(w *warpAccount) { w.AddressV6 = "172.16.0.2" },
		func(w *warpAccount) { w.PeerEndpoint = "bad host:2408" },
		func(w *warpAccount) { w.PeerEndpoint = "engage.cloudflareclient.com:99999" },
		func(w *warpAccount) { w.Reserved = []int{1, 2} },
		func(w *warpAccount) { w.Reserved = []int{1, 2, 256} },
	}
	for i, mut := range bads {
		w := base
		mut(&w)
		if w.valid() {
			t.Errorf("bad warp account %d accepted: %+v", i, w)
		}
	}
	// 注册响应 client_id 非 3 字节不再静默丢弃 reserved
	bad := strings.Replace(mockWarpResp, `"AQID"`, `"AQI="`, 1)
	if _, err := parseWarpRegResponse([]byte(bad), key); err == nil {
		t.Error("client_id 非 3 字节应报错")
	}
}

// WARP 注册在暂存侧：check 前真实 .warp.json 不落盘，commit 才提交。
func TestWarpRegistrationStagedUntilCommit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Write([]byte(mockWarpResp))
	}))
	defer srv.Close()
	t.Setenv("SB_WARP_REG_URL", srv.URL)
	a := testApp(t)
	a.pkg = "apt"
	a.warp = triTrue
	a.genTmp = t.TempDir()
	stage := filepath.Join(a.genTmp, "stage")
	os.MkdirAll(stage, 0o700)
	a.stage = &genStaging{stageDir: stage}
	p := a.buildGenParams("")
	if p.Warp == nil {
		t.Fatal("buildGenParams 未注入 WARP")
	}
	if _, err := os.Stat(a.warpFile()); !os.IsNotExist(err) {
		t.Errorf("check 前 .warp.json 已落真实目录: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stage, ".warp.json")); err != nil {
		t.Fatalf("暂存侧无 .warp.json: %v", err)
	}
	if err := a.commitStagedLocked(a.stage); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(a.warpFile()); err != nil {
		t.Errorf("commit 后 .warp.json 未落盘: %v", err)
	}
}

func TestDynamicHostLoopbackExcluded(t *testing.T) {
	d := newDaemon()
	d.configDir = t.TempDir()
	d.dynamicSub = true
	d.serverIP = "203.0.113.1"
	for host, want := range map[string]string{
		"127.0.0.1":         "",
		"127.0.0.53:443":    "",
		"localhost":         "",
		"foo.localhost":     "",
		"[::1]":             "",
		"0.0.0.0":           "",
		"other.example.com": "other.example.com",
		"192.168.1.1":       "192.168.1.1",
	} {
		req := httptest.NewRequest(http.MethodGet, "http://placeholder/tok/sub", nil)
		req.Host = host
		if got := d.dynamicHost(req); got != want {
			t.Errorf("dynamicHost(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestWSNonUpgradeBypassesNoSlot(t *testing.T) {
	d := newDaemon()
	d.wsProxy = true
	d.subscribe = false
	d.wsPathMu.Lock()
	d.wsPathCached, d.wsPathAt = "/abc123-vless", time.Now()
	d.wsPathMu.Unlock()
	for len(d.wsSem) < cap(d.wsSem) {
		d.wsSem <- struct{}{}
	}
	// 普通请求同 path：不占 ws 槽、不 503，落限流后 404
	rec := httptest.NewRecorder()
	d.dispatchHandler(rec, httptest.NewRequest(http.MethodGet, "http://placeholder/abc123-vless", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("non-upgrade ws path code=%d, want 404", rec.Code)
	}
	// 真升级请求：槽满 503
	req := httptest.NewRequest(http.MethodGet, "http://placeholder/abc123-vless", nil)
	req.Header.Set("Connection", "keep-alive, Upgrade")
	req.Header.Set("Upgrade", "WebSocket")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	if !isWSUpgrade(req) {
		t.Fatal("合法升级请求未识别")
	}
	rec2 := httptest.NewRecorder()
	d.dispatchHandler(rec2, req)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Errorf("upgrade over cap code=%d, want 503", rec2.Code)
	}
}

func TestParseListenSocketsIgnoresNonLoopback(t *testing.T) {
	line := func(addr string, inode string) string {
		return "   0: " + addr + ":4A92 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 " + inode + " 1 0000 100 0 0 10 0\n"
	}
	data := []byte("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		line("0100007F", "111") + // 127.0.0.1
		line("0101A8C0", "222") + // 192.168.1.1 非回环具体地址：忽略，不误杀
		line("00000000", "333") + // 0.0.0.0 通配：须核属主
		line("00000000000000000000000001000000", "444") + // ::1
		line("B80D0120000000000000000001000000", "555")) // 2001:db8::1 非回环：忽略
	socks := parseListenSockets(data, statsPort)
	var inodes []string
	for _, s := range socks {
		inodes = append(inodes, s.inode)
	}
	if strings.Join(inodes, ",") != "111,333,444" {
		t.Errorf("parseListenSockets inodes=%v, want [111 333 444]", inodes)
	}
}

func TestTemplateSemanticLint(t *testing.T) {
	tpl := func(outbounds, extra string) string {
		return `{"outbounds":[` + outbounds + `],` + extra + `}`
	}
	good := tpl(`"<OUTBOUND_REPLACE>",{"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>"]},{"type":"direct","tag":"direct"}`,
		`"dns":{"servers":[{"type":"udp","tag":"dns1","detour":"proxy"}]}`)
	if !validateTemplateData([]byte(good)) {
		t.Error("合法模板被 lint 拒")
	}
	bads := map[string]string{
		"dup outbound tag": tpl(`"<OUTBOUND_REPLACE>",{"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>"]},{"type":"direct","tag":"proxy"}`, `"log":{}`),
		"dup dns tag": tpl(`"<OUTBOUND_REPLACE>",{"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>"]}`,
			`"dns":{"servers":[{"type":"udp","tag":"d"},{"type":"udp","tag":"d"}]}`),
		"dangling detour": tpl(`"<OUTBOUND_REPLACE>",{"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>"]}`,
			`"dns":{"servers":[{"type":"udp","tag":"d","detour":"nope"}]}`),
		"detour empty direct": tpl(`"<OUTBOUND_REPLACE>",{"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>"]},{"type":"direct","tag":"direct"}`,
			`"dns":{"servers":[{"type":"udp","tag":"d","detour":"direct"}]}`),
		"self detour": tpl(`"<OUTBOUND_REPLACE>",{"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>"],"detour":"proxy"}`, `"log":{}`),
		"dup rule_set tag": tpl(`"<OUTBOUND_REPLACE>",{"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>"]}`,
			`"route":{"rule_set":[{"type":"remote","tag":["a","b"]},{"type":"remote","tag":"a"}]}`),
	}
	for name, bad := range bads {
		if validateTemplateData([]byte(bad)) {
			t.Errorf("%s: 模板应被 lint 拒绝", name)
		}
	}
	// detour 指向待注入节点：模板阶段放行，合并后精确复检拒绝不存在的节点 tag
	nodeDetour := tpl(`"<OUTBOUND_REPLACE>",{"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>"]}`,
		`"dns":{"servers":[{"type":"udp","tag":"d","detour":"mynode-tuic"}]}`)
	if !validateTemplateData([]byte(nodeDetour)) {
		t.Error("detour 指向待注入节点应在模板阶段放行")
	}
	v, err := parseOrdered([]byte(nodeDetour))
	if err != nil {
		t.Fatal(err)
	}
	if lintConfigSemantics(v.(jObj), false) {
		t.Error("合并后 detour 指向不存在节点应被精确 lint 拒绝")
	}
}

func TestRollbackGeneratedConfig(t *testing.T) {
	a := testApp(t)
	a.ensureDirs()
	writeFile(t, a.configFile(), "NEWCONFIG")
	bak := a.configFile() + ".bak.20270101000000"
	writeFile(t, bak, "OLDCONFIG")
	// 非本次 generate 备份不回滚
	if a.rollbackGeneratedConfig() {
		t.Error("genBackup 为空不应回滚")
	}
	a.genBackup = bak
	if !a.rollbackGeneratedConfig() {
		t.Fatal("回滚失败")
	}
	if data, _ := os.ReadFile(a.configFile()); string(data) != "OLDCONFIG" {
		t.Errorf("config=%q, want OLDCONFIG", data)
	}
	if info, _ := os.Stat(a.configFile()); info.Mode().Perm() != 0o600 {
		t.Errorf("config perm=%o, want 600", info.Mode().Perm())
	}
	// 内容已相同不再回滚
	if a.rollbackGeneratedConfig() {
		t.Error("内容相同不应重复回滚")
	}
}

// 新配置启动失败（is-active 不过）-> 回滚 .bak 并重试，旧配置运行、退出 1。
func TestStartServiceRollbackOnStartupFail(t *testing.T) {
	a := testApp(t)
	a.pkg = "apt" // 非 Alpine，走 systemd 分支
	a.ensureDirs()
	writeFile(t, a.configFile(), "BADCONFIG")
	bak := a.configFile() + ".bak.20270101000000"
	writeFile(t, bak, "GOODCONFIG")
	a.genBackup = bak
	fakePATH(t, map[string]string{
		"systemctl": "if [ \"$1\" = restart ]; then exit 0; fi\n" +
			"if [ \"$1\" = is-active ]; then read line < " + a.configFile() + "; case \"$line\" in *BAD*) exit 1;; *) exit 0;; esac; fi\n" +
			"echo active",
		"journalctl": "echo 'FATAL bad config'",
	})
	if code := expectExitCode(t, a.startService); code != 1 {
		t.Fatalf("startService exit=%d, want 1（回滚成功仍报本次生成失败）", code)
	}
	if data, _ := os.ReadFile(a.configFile()); string(data) != "GOODCONFIG" {
		t.Errorf("config=%q, want GOODCONFIG（已回滚）", data)
	}
}

func TestSnapRestore(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	os.WriteFile(a, []byte("old"), 0o600)
	snaps := snapFiles([]string{a, b})
	os.WriteFile(a, []byte("new"), 0o600)
	os.WriteFile(b, []byte("new"), 0o600)
	restoreSnaps(snaps)
	if data, _ := os.ReadFile(a); string(data) != "old" {
		t.Errorf("a=%s want old", data)
	}
	if _, err := os.Stat(b); !os.IsNotExist(err) {
		t.Errorf("b should be removed")
	}
}

func TestMirrorAPI(t *testing.T) {
	t.Setenv("SB_GH_MIRROR", "https://mirror.example.com/")
	if urls := mirrorURLs("https://api.github.com/repos/x/y/releases/latest"); len(urls) != 2 {
		t.Errorf("api mirror missing: %v", urls)
	}
}
