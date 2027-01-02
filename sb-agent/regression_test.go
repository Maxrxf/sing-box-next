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
		"dangling selector ref":     tpl(`"<OUTBOUND_REPLACE>",{"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>","nope"]}`, `"log":{}`),
		"dangling selector default": tpl(`"<OUTBOUND_REPLACE>",{"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>"],"default":"nope"}`, `"log":{}`),
		"dangling route outbound": tpl(`"<OUTBOUND_REPLACE>",{"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>"]}`,
			`"route":{"rules":[{"outbound":"nope"}]}`),
		"dangling route final": tpl(`"<OUTBOUND_REPLACE>",{"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>"]}`,
			`"route":{"final":"nope"}`),
		"dangling rule_set ref": tpl(`"<OUTBOUND_REPLACE>",{"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>"]}`,
			`"route":{"rules":[{"rule_set":"nope","outbound":"proxy"}]}`),
		"dangling dns server ref": tpl(`"<OUTBOUND_REPLACE>",{"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>"]}`,
			`"dns":{"servers":[{"type":"udp","tag":"d"}],"rules":[{"server":"nope"}]}`),
		"dangling domain_resolver": tpl(`"<OUTBOUND_REPLACE>",{"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>"]}`,
			`"route":{"default_domain_resolver":"nope"}`),
		"dangling default_http_client": tpl(`"<OUTBOUND_REPLACE>",{"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>"]}`,
			`"route":{"default_http_client":"nope"}`),
		"dup json key": `{"outbounds":["<OUTBOUND_REPLACE>",{"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>"]}],"log":{},"log":{}}`,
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
	if lintConfigSemantics(v.(jObj), false) == "" {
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
	if a.rollbackGenerated() {
		t.Error("genBackup 为空不应回滚")
	}
	a.genBackup = bak
	if !a.rollbackGenerated() {
		t.Fatal("回滚失败")
	}
	if data, _ := os.ReadFile(a.configFile()); string(data) != "OLDCONFIG" {
		t.Errorf("config=%q, want OLDCONFIG", data)
	}
	if info, _ := os.Stat(a.configFile()); info.Mode().Perm() != 0o600 {
		t.Errorf("config perm=%o, want 600", info.Mode().Perm())
	}
	// 内容已相同不再回滚
	a.genBackup = bak
	if a.rollbackGenerated() {
		t.Error("内容相同不应重复回滚")
	}
}

// 启动 FATAL 全量回滚：config 与证书/token/last-args 一并恢复
// 生成前状态，新建文件删除，未改动文件不进快照。
func TestRollbackGeneratedFull(t *testing.T) {
	a := testApp(t)
	a.ensureDirs()
	old := map[string]string{
		a.configFile(): "OLDCONFIG", a.certFile(): "OLDCERT",
		a.subscribeTokenFile(): "oldtoken", a.lastArgsFile(): "ARGO='false'\n",
		a.warpFile(): "same",
	}
	for p, c := range old {
		writeFile(t, p, c)
	}
	paths := []string{a.configFile(), a.certFile(), a.subscribeTokenFile(),
		a.lastArgsFile(), a.warpFile(), a.subTxtFile()}
	snaps, err := snapFiles(paths)
	if err != nil {
		t.Fatal(err)
	}
	// 模拟本次 generate：轮换证书/token、改 last-args、新建订阅、删 token
	writeFile(t, a.configFile(), "NEWCONFIG")
	writeFile(t, a.certFile(), "NEWCERT")
	os.Remove(a.subscribeTokenFile())
	writeFile(t, a.lastArgsFile(), "ARGO='true'\n")
	writeFile(t, a.subTxtFile(), "newlinks")
	bak := a.configFile() + ".bak.20270101000000"
	writeFile(t, bak, "OLDCONFIG")
	a.genBackup, a.genSnaps = bak, changedSnaps(snaps)
	for _, s := range a.genSnaps {
		if s.path == a.warpFile() {
			t.Error("未改动文件不应保留快照")
		}
	}
	if !a.rollbackGenerated() {
		t.Fatal("全量回滚失败")
	}
	for p, want := range old {
		if data, _ := os.ReadFile(p); string(data) != want {
			t.Errorf("%s=%q, want %q（全量回滚）", p, data, want)
		}
	}
	if _, err := os.Stat(a.subTxtFile()); !os.IsNotExist(err) {
		t.Errorf("新建订阅文件应被回滚删除: %v", err)
	}
	if a.rollbackGenerated() {
		t.Error("回滚后不应重复回滚")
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
	snaps, err := snapFiles([]string{a, b})
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(a, []byte("new"), 0o600)
	os.WriteFile(b, []byte("new"), 0o600)
	if !restoreSnaps(snaps) {
		t.Error("restoreSnaps 应成功")
	}
	if data, _ := os.ReadFile(a); string(data) != "old" {
		t.Errorf("a=%s want old", data)
	}
	if _, err := os.Stat(b); !os.IsNotExist(err) {
		t.Errorf("b should be removed")
	}
	// 读错/非普通文件/悬空链接不得当不存在（回滚会删凭据）
	if _, err := snapFiles([]string{dir}); err == nil {
		t.Error("目录快照应报错中止")
	}
	dangling := filepath.Join(dir, "dangling")
	if err := os.Symlink(filepath.Join(dir, "missing"), dangling); err == nil {
		if _, err := snapFiles([]string{dangling}); err == nil {
			t.Error("悬空链接快照应报错中止")
		}
	}
}

// 旧备份 mtime 在未来不得排第一：排序认文件名时间戳，
// 修剪才不会误删本次新备份（启动回滚源）。
func TestSortedBackupsIgnoresFutureMtime(t *testing.T) {
	a := testApp(t)
	a.ensureDirs()
	oldBak := a.configFile() + ".bak.20260101000000"
	newBak := a.configFile() + ".bak.20270101000000"
	writeFile(t, oldBak, "old")
	writeFile(t, newBak, "new")
	future := time.Now().Add(365 * 24 * time.Hour)
	os.Chtimes(oldBak, future, future)
	os.Chtimes(newBak, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))
	if baks := a.sortedBackups(); len(baks) != 2 || baks[0] != newBak {
		t.Errorf("sortedBackups=%v, want 新备份在前 %s", baks, newBak)
	}
}

// last-args 非法三态 fail-closed：ARGO=yes 不得按默认开隧道/
// 订阅，也不得走 ARGO_AUTH 推断；合法 true/false 不变，重复键后写为准。
func TestLastArgsInvalidTriStateFailClosed(t *testing.T) {
	t.Setenv("ARGO", "true")
	a := testApp(t)
	a.ensureDirs()
	la := a.lastArgsFile()
	writeFile(t, la, "ARGO='yes'\nARGO_AUTH='sometoken'\nSUBSCRIBE='yes'\nSUBSCRIBE_ARGO='1'\nWARP='yes'\n")
	a.loadLastArgsFile(la)
	if a.argo != triFalse || a.subscribe != triFalse || a.subscribeArgo != triFalse || a.warp != triFalse {
		t.Errorf("非法三态未按关：argo=%q subscribe=%q subscribeArgo=%q warp=%q",
			a.argo, a.subscribe, a.subscribeArgo, a.warp)
	}
	if a.argo.or(true) || a.subscribe.or(true) {
		t.Error("非法三态 or(true) 不得开")
	}
	if out := a.out.(*strings.Builder).String(); !strings.Contains(out, "按关闭处理") {
		t.Errorf("非法三态应警告按关闭处理，out=%q", out)
	}
	if triState("yes").or(true) || !triUnset.or(true) || !triTrue.or(false) || triFalse.or(true) {
		t.Error("triState.or 语义异常：非法恒关、未表态取默认、合法不变")
	}
	// 合法值不变；重复键后写为准（true 后 yes 关，yes 后 true 开）
	writeFile(t, la, "ARGO='true'\nARGO='yes'\nSUBSCRIBE='false'\n")
	a.loadLastArgsFile(la)
	if a.argo != triFalse || a.subscribe != triFalse {
		t.Errorf("重复键后写非法应关：argo=%q subscribe=%q", a.argo, a.subscribe)
	}
	writeFile(t, la, "ARGO='yes'\nARGO='true'\nSUBSCRIBE='true'\n")
	a.loadLastArgsFile(la)
	if a.argo != triTrue || a.subscribe != triTrue {
		t.Errorf("重复键后写合法应开：argo=%q subscribe=%q", a.argo, a.subscribe)
	}
}

func TestMirrorAPI(t *testing.T) {
	t.Setenv("SB_GH_MIRROR", "https://mirror.example.com/")
	if urls := mirrorURLs("https://api.github.com/repos/x/y/releases/latest"); len(urls) != 2 {
		t.Errorf("api mirror missing: %v", urls)
	}
}

// ws 占位口不误拒真实口；port-map 外网重复（不同内网）拒绝。
func TestPortValidationBlindSpots(t *testing.T) {
	all := "xtls-reality,hysteria2,anytls-reality,tuic,naive,snell,vless-ws-tls"
	// snell 手动 2096 与 ws 占位同号：ws 不监听，应合法
	if !portsListValid(",,,,,2096", all) {
		t.Error("snell on ws placeholder 2096 should be valid")
	}
	// ws 占位手动填保留口/与 xtls 同号也不撞（不监听）
	if !portsListValid("443,,,,,,443", all) {
		t.Error("ws placeholder slot should not conflict")
	}
	// 真实协议撞口仍拒
	if portsListValid("8443,,8443", all) {
		t.Error("xtls/anytls same TCP port should be invalid")
	}
	// port-map：xtls 内网 443、anytls 内网 8443 共用外网 59876 -> fatal
	a := testApp(t)
	a.protosArr = []string{"xtls-reality", "anytls-reality"}
	a.effPorts = []int{443, 8443}
	a.mapArr = []string{"59876", "059876"}
	a.portMap = "59876,059876"
	defer func() {
		if e, ok := recover().(exitError); !ok || e.code != 1 {
			t.Errorf("duplicate external port-map should exitError{1}")
		}
	}()
	a.normalizePortMap()
	t.Error("duplicate external port-map not rejected")
}

// 下载重试分类：4xx 不重试、5xx 重试、截断重试、停滞断开。
func TestDownloadRetryClassification(t *testing.T) {
	oldSleep, oldStall := downloadRetrySleep, downloadStallTimeout
	downloadRetrySleep, downloadStallTimeout = 10*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { downloadRetrySleep, downloadStallTimeout = oldSleep, oldStall })
	a := testApp(t)
	dest := filepath.Join(t.TempDir(), "bin")

	hits := 0
	srv := newTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/404":
			w.WriteHeader(404)
		case "/flaky":
			if hits < 3 {
				w.WriteHeader(500)
				return
			}
			w.Write([]byte("payload"))
		case "/truncated":
			w.Header().Set("Content-Length", "100")
			w.Write([]byte("short"))
		case "/stall":
			w.Write([]byte("partial"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()
		}
	}))
	if a.httpDownload(srv.URL+"/404", dest) || hits != 1 {
		t.Errorf("404 should fail without retry: hits=%d", hits)
	}
	hits = 0
	if !a.httpDownload(srv.URL+"/flaky", dest) || hits != 3 {
		t.Errorf("500 should retry then succeed: hits=%d", hits)
	}
	if data, _ := os.ReadFile(dest); string(data) != "payload" {
		t.Errorf("flaky payload=%q", data)
	}
	hits = 0
	if a.httpDownload(srv.URL+"/truncated", dest) || hits != 3 {
		t.Errorf("truncated should retry and fail: hits=%d", hits)
	}
	hits = 0
	start := time.Now()
	if a.httpDownload(srv.URL+"/stall", dest) || hits != 3 {
		t.Errorf("stall should retry and fail: hits=%d", hits)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("stall detection too slow: %v", elapsed)
	}
	// 模板拉取 404 立即放弃不空等重试
	hits = 0
	if a.httpDownloadRetry(srv.URL+"/404") != nil || hits != 1 {
		t.Errorf("template 404 should not retry: hits=%d", hits)
	}
	// fetchViaMirrors 截断不吞错
	err := fetchViaMirrors(srv.URL+"/truncated", 5*time.Second, 1<<20,
		func(u string, b []byte) (bool, error) { return true, nil })
	if err == nil {
		t.Error("fetchViaMirrors truncated should error")
	}
}
