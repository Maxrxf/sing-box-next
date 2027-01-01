package main

// audit2（main/interact/jsonord）回归测试：H6 统计限长/校验、B2 卸载重置、
// flag 缺值、metrics 域名严格校验、文件锁、watcher/cert 重试、守护限流、
// ws path 缓存失效、动态订阅排除固定域名、token trim、切 Argo 清残留、
// 统计损坏备份/null 防御、jsonord 深度、sb -t reset 确认、日志轮转、
// 统计无变化跳过落盘。

import (
	"bufio"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func stubOwnerCheck(t *testing.T) {
	t.Helper()
	oldStats, oldMetrics := verifyStatsPortOwner, verifyMetricsPortOwner
	verifyStatsPortOwner = func(port int) error { return nil }
	verifyMetricsPortOwner = func(port int) error { return nil }
	t.Cleanup(func() { verifyStatsPortOwner, verifyMetricsPortOwner = oldStats, oldMetrics })
}

func serverPort(t *testing.T, srv *httptest.Server) int {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestValidTempDomainStrict(t *testing.T) {
	for _, d := range []string{
		"abc-def-ghi.trycloudflare.com",
		"a.trycloudflare.com",
		"abc123.trycloudflare.com",
	} {
		if !validTempDomain(d) {
			t.Errorf("validTempDomain(%q) = false, want true", d)
		}
	}
	for _, d := range []string{
		"", "trycloudflare.com", ".trycloudflare.com",
		"a.b.trycloudflare.com", "-abc.trycloudflare.com",
		"abc-.trycloudflare.com", "ABC.trycloudflare.com",
		"abc.trycloudflare.com.", "abc.trycloudflare.com.evil.com",
		"abc_trycloudflare.com", "abc..trycloudflare.com",
		strings.Repeat("a", 64) + ".trycloudflare.com",
	} {
		if validTempDomain(d) {
			t.Errorf("validTempDomain(%q) = true, want false", d)
		}
	}
}

func TestFetchTempDomainStrict(t *testing.T) {
	stubOwnerCheck(t) // 属主判定另有专测，这里只测域名形态
	body := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	port := serverPort(t, srv)

	body = `{"hostname":"good-one.trycloudflare.com"}`
	if got := fetchTempDomainFrom(port); got != "good-one.trycloudflare.com" {
		t.Errorf("json hostname = %q", got)
	}
	// JSON hostname 形态不合法：拒绝，不退回正文捡别的域名
	body = `{"hostname":"a.b.trycloudflare.com","x":"other-one.trycloudflare.com"}`
	if got := fetchTempDomainFrom(port); got != "" {
		t.Errorf("invalid json hostname should be rejected, got %q", got)
	}
	body = `prefix BAD.trycloudflare.com mid good-two.trycloudflare.com suffix`
	if got := fetchTempDomainFrom(port); got != "good-two.trycloudflare.com" {
		t.Errorf("body scan = %q", got)
	}
}

func TestFetchConnectionsLimitAndValidate(t *testing.T) {
	stubOwnerCheck(t)
	body := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	port := serverPort(t, srv)

	body = `{"uploadTotal":10,"downloadTotal":20,"connections":[{"id":"1","upload":3,"download":4,"metadata":{"type":"hysteria2"}}]}`
	data, err := fetchConnections(port, "secret")
	if err != nil || data.UploadTotal != 10 || len(data.Connections) != 1 {
		t.Fatalf("valid response: data=%+v err=%v", data, err)
	}
	body = `{"uploadTotal":-1,"downloadTotal":0,"connections":[]}`
	if _, err := fetchConnections(port, "secret"); err == nil {
		t.Error("negative total should be rejected")
	}
	body = `{"uploadTotal":0,"downloadTotal":0,"connections":[{"id":"1","upload":-5,"download":0,"metadata":{"type":"x"}}]}`
	if _, err := fetchConnections(port, "secret"); err == nil {
		t.Error("negative conn traffic should be rejected")
	}
	// 超限响应：限长后 JSON 不完整，解析失败而不是吃进内存
	body = `{"uploadTotal":0,"downloadTotal":0,"connections":[],"pad":"` +
		strings.Repeat("x", statsResponseLimit) + `"}`
	if _, err := fetchConnections(port, "secret"); err == nil {
		t.Error("oversized response should be rejected")
	}
}

// 端口属主核对 fail-closed：本测试进程冒充监听者（basename 不是
// sing-box/cloudflared），统计与 metrics 都必须拒绝；无监听同样拒绝。
func TestVerifyStatsPortOwnerImpostor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	port := serverPort(t, srv)
	if err := verifyStatsPortOwner(port); err == nil {
		t.Error("impostor stats owner should be rejected (fail-closed)")
	}
	if err := verifyMetricsPortOwner(port); err == nil {
		t.Error("impostor metrics owner should be rejected (fail-closed)")
	}
	if got := fetchTempDomainFrom(port); got != "" {
		t.Errorf("impostor metrics domain trusted: %q", got)
	}
}

func TestStatsStateCorruptBackupAndNulls(t *testing.T) {
	oldCfg := cfg
	defer func() { cfg = oldCfg }()
	cfg.configDir = t.TempDir()

	// 损坏：备份原文件、不静默清零
	os.WriteFile(statsStatePath(), []byte("{not json"), 0o600)
	st, dirty := loadStatsStateEx()
	if st == nil || !dirty {
		t.Fatalf("corrupt load: st=%v dirty=%v", st, dirty)
	}
	backup, err := os.ReadFile(statsStatePath() + ".corrupt")
	if err != nil || string(backup) != "{not json" {
		t.Errorf("corrupt backup = %q err=%v", backup, err)
	}
	if _, err := os.Stat(statsStatePath()); !os.IsNotExist(err) {
		t.Errorf("corrupt original should be moved away, stat err=%v", err)
	}

	// null 值防御：采样不 panic，负数钳制
	os.WriteFile(statsStatePath(),
		[]byte(`{"since":"2027-01-01 00:00:00","last_up":-5,"proto":{"hysteria2":null},"conns":{"c1":null}}`), 0o600)
	st, dirty = loadStatsStateEx()
	if !dirty || st.Proto["hysteria2"] == nil || st.Conns["c1"] == nil || st.LastUp != 0 {
		t.Fatalf("null sanitize: %+v dirty=%v", st, dirty)
	}
	var data clashConnections
	data.UploadTotal, data.DownloadTotal = 100, 200
	data.Connections = append(data.Connections, struct {
		ID       string `json:"id"`
		Upload   int64  `json:"upload"`
		Download int64  `json:"download"`
		Metadata struct {
			Type string `json:"type"`
		} `json:"metadata"`
	}{ID: "c1", Upload: 10, Download: 20})
	data.Connections[0].Metadata.Type = "hysteria2"
	sampleStats(st, &data) // prev 为清洗后的零值，不应 panic
	if st.Proto["hysteria2"].Up != 10 {
		t.Errorf("proto up = %d, want 10", st.Proto["hysteria2"].Up)
	}
}

func TestStatsSampleNoChangeSkipSave(t *testing.T) {
	stubOwnerCheck(t)
	oldCfg := cfg
	defer func() { cfg = oldCfg }()
	cfg.configDir = t.TempDir()
	os.WriteFile(filepath.Join(cfg.configDir, ".stats-secret"), []byte("s3cret\n"), 0o600)

	totals := `{"uploadTotal":100,"downloadTotal":200,"connections":[]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, totals)
	}))
	defer srv.Close()
	cfg.statsPort = serverPort(t, srv)

	if err := statsSampleOnce(); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	os.Chtimes(statsStatePath(), past, past)
	if err := statsSampleOnce(); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(statsStatePath())
	if !info.ModTime().Equal(past) {
		t.Errorf("no-change sample rewrote state file: mtime %v, want %v", info.ModTime(), past)
	}
	totals = `{"uploadTotal":101,"downloadTotal":200,"connections":[]}`
	if err := statsSampleOnce(); err != nil {
		t.Fatal(err)
	}
	info, _ = os.Stat(statsStatePath())
	if info.ModTime().Equal(past) {
		t.Error("changed sample should rewrite state file")
	}
}

func TestWSPathCacheClearedWithoutInbound(t *testing.T) {
	oldCfg := cfg
	defer func() { cfg = oldCfg }()
	cfg.configDir = t.TempDir()
	os.MkdirAll(filepath.Join(cfg.configDir, "conf"), 0o755)
	confPath := filepath.Join(cfg.configDir, "conf/config.json")

	wsPathMu.Lock()
	wsPathCached, wsPathAt = "", time.Time{}
	wsPathMu.Unlock()

	os.WriteFile(confPath, []byte(`{"inbounds":[{"listen_port":18081,"transport":{"type":"ws","path":"/abc"}}]}`), 0o600)
	if got := currentWSPath(); got != "/abc" {
		t.Fatalf("ws path = %q", got)
	}
	// 协议被删后配置无 ws 入站：缓存清除
	os.WriteFile(confPath, []byte(`{"inbounds":[{"listen_port":443}]}`), 0o600)
	wsPathMu.Lock()
	wsPathAt = time.Time{}
	wsPathMu.Unlock()
	if got := currentWSPath(); got != "" {
		t.Errorf("ws path after removal = %q, want empty", got)
	}
}

func TestDynamicHostExcludesFixedDomain(t *testing.T) {
	oldCfg := cfg
	defer func() { cfg = oldCfg }()
	cfg.configDir = t.TempDir()
	cfg.dynamicSub = true
	cfg.serverIP = "203.0.113.1"
	os.MkdirAll(filepath.Join(cfg.configDir, "conf"), 0o755)
	os.WriteFile(filepath.Join(cfg.configDir, "conf/last-args.conf"),
		[]byte("ARGO=true\nARGO_DOMAIN=sub.example.com\n"), 0o600)

	for host, want := range map[string]string{
		"sub.example.com":       "",
		"sub.example.com:443":   "",
		"other.example.com":     "other.example.com",
		"abc.trycloudflare.com": "",
		"203.0.113.1":           "",
	} {
		req := httptest.NewRequest(http.MethodGet, "http://placeholder/tok/sub", nil)
		req.Host = host
		if got := dynamicHost(req); got != want {
			t.Errorf("dynamicHost(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestDispatchRateLimit(t *testing.T) {
	lim := newRateLimiter(2, 0)
	if !lim.allow() || !lim.allow() || lim.allow() {
		t.Error("token bucket burst=2 should allow exactly 2")
	}
	oldLim, oldCfg := dispatchLimiter, cfg
	defer func() { dispatchLimiter, cfg = oldLim, oldCfg }()
	dispatchLimiter = newRateLimiter(0, 0)
	cfg.wsProxy = false
	rec := httptest.NewRecorder()
	dispatchHandler(rec, httptest.NewRequest(http.MethodGet, "http://placeholder/x", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Errorf("dispatch over limit code = %d, want 429", rec.Code)
	}
}

func TestRefreshTempDomainFailureRetry(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
	os.WriteFile(filepath.Join(dir, "sub/subscription.txt"),
		[]byte("vless://u@TRY_CLOUDFLARE_WS:443#ws\n"), 0o600)
	os.WriteFile(filepath.Join(dir, ".argo-domain"), []byte("old-one.trycloudflare.com"), 0o644)
	// b64 是目录：写 b64 必失败
	os.MkdirAll(filepath.Join(dir, "sub/subscription.b64"), 0o755)

	if err := refreshTempDomainFiles(dir, "new-one.trycloudflare.com"); err == nil {
		t.Fatal("refresh should report b64 write failure")
	}
	if got := readStateFileFrom(dir, ".argo-domain"); got != "old-one.trycloudflare.com" {
		t.Errorf(".argo-domain updated despite failure: %q (watcher would not retry)", got)
	}
	// 修好后重试成功
	os.Remove(filepath.Join(dir, "sub/subscription.b64"))
	if err := refreshTempDomainFiles(dir, "new-one.trycloudflare.com"); err != nil {
		t.Fatalf("retry refresh: %v", err)
	}
	if got := readStateFileFrom(dir, ".argo-domain"); got != "new-one.trycloudflare.com" {
		t.Errorf(".argo-domain after retry = %q", got)
	}
	if err := refreshTempDomainFiles(dir, "a.b.trycloudflare.com"); err == nil {
		t.Error("invalid domain should be rejected")
	}
}

func readStateFileFrom(dir, name string) string {
	b, _ := os.ReadFile(filepath.Join(dir, name))
	return strings.TrimSpace(string(b))
}

func TestCertSyncFailureKeepsPending(t *testing.T) {
	oldCfg, oldPending := cfg, certPending
	defer func() { cfg, certPending = oldCfg, oldPending }()
	cfg.configDir = t.TempDir()
	os.MkdirAll(filepath.Join(cfg.configDir, "sub"), 0o755)
	os.WriteFile(filepath.Join(cfg.configDir, "sub/subscription.txt"), []byte("OLDPEM\n"), 0o600)
	os.MkdirAll(filepath.Join(cfg.configDir, "sub/subscription.b64"), 0o755) // 写 b64 必失败
	certPending = &struct {
		oldPEM, newPEM []byte
		synced         bool
	}{oldPEM: []byte("OLDPEM"), newPEM: []byte("NEWPEM")}

	// pending 路径：renewCert200Checked 持锁先同步 pending，
	// 同步失败即返回错误、不走到重启，pending 保留待重试。
	if _, err := renewCert200Checked(); err == nil {
		t.Fatal("cert sync should report failure")
	}
	if certPending == nil || certPending.synced {
		t.Error("pending should be retained unsynced for retry")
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

func TestCLILockExclusion(t *testing.T) {
	a := testApp(t)
	lock, ok := a.acquireCLILock("menu", "")
	if !ok || lock == nil {
		t.Fatalf("first lock: ok=%v lock=%v", ok, lock)
	}
	b := testApp(t)
	b.configDir = a.configDir
	if _, ok := b.acquireCLILock("change", ""); ok {
		t.Error("second mutating CLI should be blocked")
	}
	// 只读命令不锁
	if l, ok := b.acquireCLILock("nodes", ""); !ok || l != nil {
		t.Errorf("read-only should not lock: ok=%v lock=%v", ok, l)
	}
	if l, ok := b.acquireCLILock("stats", ""); !ok || l != nil {
		t.Errorf("stats view should not lock: ok=%v lock=%v", ok, l)
	}
	unlockFlock(lock)
	lock2, ok := b.acquireCLILock("stats", "reset")
	if !ok || lock2 == nil {
		t.Errorf("stats reset should lock after release: ok=%v", ok)
	}
	unlockFlock(lock2)
}

func TestTrimTokenFields(t *testing.T) {
	a := testApp(t)
	a.subscribeToken, a.statsSecret = "tok123\n", " secret\r\n"
	a.trimTokenFields()
	if a.subscribeToken != "tok123" || a.statsSecret != "secret" {
		t.Errorf("trim: %q %q", a.subscribeToken, a.statsSecret)
	}
}

func TestLogRotateIncludesArgoWS(t *testing.T) {
	found := false
	for _, name := range logRotateFiles {
		if name == "log/argo-ws.log" {
			found = true
		}
	}
	if !found {
		t.Errorf("logRotateFiles = %v, missing argo-ws.log", logRotateFiles)
	}
}

func TestJSONDepthLimit(t *testing.T) {
	deep := strings.Repeat("[", 300) + strings.Repeat("]", 300)
	if _, err := parseOrdered([]byte(deep)); err == nil {
		t.Error("deep JSON should be rejected")
	}
	if _, err := parseOrdered([]byte(`{"a":{"b":[1,2,{"c":3}]}}`)); err != nil {
		t.Errorf("shallow JSON rejected: %v", err)
	}
	// toOrdered/writeOrdered 深嵌套不爆栈
	var v any = "leaf"
	for i := 0; i < 300; i++ {
		v = map[string]any{"a": v}
	}
	out := marshalOrdered(toOrdered(v))
	if !strings.Contains(string(out), "null") {
		t.Error("over-deep toOrdered should degrade to null, not crash")
	}
}
