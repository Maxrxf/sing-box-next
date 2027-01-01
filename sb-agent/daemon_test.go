package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDaemonInvocation(t *testing.T) {
	if !isDaemonInvocation([]string{"--config-dir", "/etc/sing-box", "--watch=true"}) {
		t.Fatal("daemon args not detected")
	}
	if isDaemonInvocation([]string{"install", "--argo", "false"}) || isDaemonInvocation(nil) ||
		isDaemonInvocation([]string{"-n"}) {
		t.Fatal("CLI args misdetected as daemon")
	}
}

// v7.35：运行时调优尊重显式环境变量，未设时用默认值。
func TestTuneDaemonRuntimeEnv(t *testing.T) {
	oldGC := debug.SetGCPercent(77)
	oldLimit := debug.SetMemoryLimit(64 << 20)
	oldProcs := runtime.GOMAXPROCS(0)
	defer func() {
		debug.SetGCPercent(oldGC)
		debug.SetMemoryLimit(oldLimit)
		runtime.GOMAXPROCS(oldProcs)
	}()
	t.Setenv("GOGC", "100")
	t.Setenv("GOMEMLIMIT", "32MiB")
	t.Setenv("GOMAXPROCS", "4")
	tuneDaemonRuntime()
	if got := debug.SetGCPercent(77); got != 77 {
		t.Errorf("GOGC env set but GCPercent overwritten to %d", got)
	}
	if got := debug.SetMemoryLimit(64 << 20); got != 64<<20 {
		t.Errorf("GOMEMLIMIT env set but limit overwritten to %d", got)
	}
	if got := runtime.GOMAXPROCS(0); got != oldProcs {
		t.Errorf("GOMAXPROCS env set but procs changed %d -> %d", oldProcs, got)
	}
	// 未设环境变量：默认值生效
	t.Setenv("GOGC", "")
	t.Setenv("GOMEMLIMIT", "")
	t.Setenv("GOMAXPROCS", "")
	tuneDaemonRuntime()
	if got := debug.SetGCPercent(77); got != 30 {
		t.Errorf("default GCPercent = %d, want 30", got)
	}
	if got := debug.SetMemoryLimit(64 << 20); got != 16<<20 {
		t.Errorf("default memory limit = %d, want 16MiB", got)
	}
	if got := runtime.GOMAXPROCS(0); got > 2 {
		t.Errorf("default GOMAXPROCS = %d, want <=2", got)
	}
}

const badDomain = "bad-one.trycloudflare.com"

const goodDomain = "good-one.trycloudflare.com"

// mock 状态机：check 结果可控、restart 计数、now 可控
func newMockState(healthy map[string]bool) (*tunnelHealthState, *int, *time.Time) {
	restarts := 0
	now := time.Unix(1700000000, 0)
	s := &tunnelHealthState{
		cooldown: 5 * time.Minute,
		check:    func(d string) bool { return healthy[d] },
		restart:  func() error { restarts++; return nil },
		now:      func() time.Time { return now },
	}
	return s, &restarts, &now
}

// 坏域名连续 2 次失败触发重启；只失败 1 次不触发
func TestHealBadDomain(t *testing.T) {
	s, restarts, _ := newMockState(map[string]bool{})
	s.step(badDomain, badDomain)
	if *restarts != 0 {
		t.Fatalf("1 次失败不应重启，restarts=%d", *restarts)
	}
	s.step(badDomain, badDomain)
	if *restarts != 1 {
		t.Fatalf("连续 2 次失败应重启 1 次，restarts=%d", *restarts)
	}
}

// 好域名不触发
func TestHealGoodDomain(t *testing.T) {
	s, restarts, _ := newMockState(map[string]bool{goodDomain: true})
	for i := 0; i < 5; i++ {
		s.step(goodDomain, goodDomain)
	}
	if *restarts != 0 {
		t.Fatalf("好域名不应重启，restarts=%d", *restarts)
	}
}

// 固定隧道域名不自愈
func TestHealFixedDomainSkipped(t *testing.T) {
	s, restarts, _ := newMockState(map[string]bool{})
	for i := 0; i < 5; i++ {
		s.step("sub.example.com", "sub.example.com")
	}
	if *restarts != 0 {
		t.Fatalf("固定域名不应重启，restarts=%d", *restarts)
	}
}

// metrics 无响应（隧道被手动停）不自愈；metrics 域名不一致也不判定
func TestHealMetricsGuard(t *testing.T) {
	s, restarts, _ := newMockState(map[string]bool{})
	for i := 0; i < 5; i++ {
		s.step(badDomain, "")
	}
	for i := 0; i < 5; i++ {
		s.step(badDomain, "other.trycloudflare.com")
	}
	if *restarts != 0 {
		t.Fatalf("metrics 守卫下不应重启，restarts=%d", *restarts)
	}
}

// 限流：冷却 5 分钟内不重复重启；冷却过后可再重启；连续 3 次后停手；
// 新域名解析正常后计数清零，可再次自愈
func TestHealRateLimitAndGiveUp(t *testing.T) {
	healthy := map[string]bool{}
	s, restarts, now := newMockState(healthy)
	fail2 := func(d string) { s.step(d, d); s.step(d, d) }

	fail2(badDomain) // 第 1 次自愈
	if *restarts != 1 {
		t.Fatalf("应自愈 1 次，restarts=%d", *restarts)
	}
	// 冷却内：新域名仍坏，连续失败也不重启
	*now = now.Add(2 * time.Minute)
	fail2("bad-two.trycloudflare.com")
	fail2("bad-two.trycloudflare.com")
	if *restarts != 1 {
		t.Fatalf("冷却内不应重启，restarts=%d", *restarts)
	}
	// 冷却过：第 2 次自愈（失败计数已累计，下一次失败检查即触发）
	*now = now.Add(4 * time.Minute)
	s.step("bad-two.trycloudflare.com", "bad-two.trycloudflare.com")
	if *restarts != 2 {
		t.Fatalf("冷却后应自愈第 2 次，restarts=%d", *restarts)
	}
	// 第 3 次自愈
	*now = now.Add(6 * time.Minute)
	fail2("bad-three.trycloudflare.com")
	if *restarts != 3 {
		t.Fatalf("应自愈第 3 次，restarts=%d", *restarts)
	}
	// 停手：再坏也不重启
	*now = now.Add(6 * time.Minute)
	fail2("bad-four.trycloudflare.com")
	fail2("bad-four.trycloudflare.com")
	if *restarts != 3 {
		t.Fatalf("连续 3 次后应停手，restarts=%d", *restarts)
	}
	// 新域名解析正常：计数清零
	healthy[goodDomain] = true
	s.step(goodDomain, goodDomain)
	if s.healAttempts != 0 {
		t.Fatalf("健康后 healAttempts 应清零，=%d", s.healAttempts)
	}
	// 清零后坏域名可再次自愈（且不受旧冷却限制）
	fail2(badDomain)
	if *restarts != 4 {
		t.Fatalf("清零后应可再次自愈，restarts=%d", *restarts)
	}
}

// DoH 复核：NXDOMAIN 不健康；有 Answer 健康；A 无记录查 AAAA
func TestDoHResolve(t *testing.T) {
	cases := []struct {
		name string
		body func(qtype string) string
		want bool
	}{
		{"nxdomain", func(string) string { return `{"Status":3}` }, false},
		{"a-answer", func(string) string {
			return `{"Status":0,"Answer":[{"name":"x","type":1,"data":"104.16.0.1"}]}`
		}, true},
		{"aaaa-only", func(q string) string {
			if q == "AAAA" {
				return `{"Status":0,"Answer":[{"name":"x","type":28,"data":"2606:4700::1"}]}`
			}
			return `{"Status":0}`
		}, true},
		{"no-record", func(string) string { return `{"Status":0}` }, false},
	}
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, c.body(r.URL.Query().Get("type")))
		}))
		old := dohEndpoint
		dohEndpoint = srv.URL
		got := dohResolveOK(badDomain)
		dohEndpoint = old
		srv.Close()
		if got != c.want {
			t.Errorf("%s: dohResolveOK=%v want %v", c.name, got, c.want)
		}
	}
}

// 重启命令逗号分隔 argv 执行
func TestRunRestartCmd(t *testing.T) {
	if err := runRestartCmd("true"); err != nil {
		t.Errorf("true 应成功: %v", err)
	}
	if err := runRestartCmd("false"); err == nil {
		t.Error("false 应失败")
	}
	if err := runRestartCmd(""); err == nil {
		t.Error("空命令应失败")
	}
}

func TestCertSyncFailureKeepsPending(t *testing.T) {
	d := newDaemon()
	d.configDir = t.TempDir()
	os.MkdirAll(filepath.Join(d.configDir, "sub"), 0o755)
	os.WriteFile(filepath.Join(d.configDir, "sub/subscription.txt"), []byte("OLDPEM\n"), 0o600)
	os.MkdirAll(filepath.Join(d.configDir, "sub/subscription.b64"), 0o755) // 写 b64 必失败
	d.certPending = &certPendingState{oldPEM: []byte("OLDPEM"), newPEM: []byte("NEWPEM")}

	// pending 路径：renewCert200Checked 持锁先同步 pending，
	// 同步失败即返回错误、不走到重启，pending 保留待重试。
	if _, err := d.renewCert200Checked(); err == nil {
		t.Fatal("cert sync should report failure")
	}
	if d.certPending == nil || d.certPending.synced {
		t.Error("pending should be retained unsynced for retry")
	}
}

func TestLogRotateIncludesArgoWS(t *testing.T) {
	found := false
	for _, logFile := range logRotateFiles {
		if logFile(paths{configDir: "/x"}) == "/x/log/argo-ws.log" {
			found = true
		}
	}
	if !found {
		t.Errorf("logRotateFiles = %v, missing argo-ws.log", logRotateFiles)
	}
}

func TestRenewCert200Checked(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "cert"), 0o755)
	os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
	// 1 天证书 -> 临期触发重签（Go 原生生成）
	keyObj, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "cert/key.pem"),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(keyObj)}), 0o600)
	certPEM, err := selfSignedPEM("gateway.icloud.com", keyObj, 1)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "cert/cert_200.pem"), certPEM, 0o644)
	oldPEM, _ := os.ReadFile(filepath.Join(dir, "cert/cert_200.pem"))
	os.WriteFile(filepath.Join(dir, "sub/subscription.txt"),
		[]byte("naive+https://u:p@1.2.3.4:2083?tls_certificate="+jqURI(string(oldPEM))+"#n\n"), 0o600)
	d := newDaemon()
	d.configDir = dir
	// 重启 sing-box 在测试环境多半失败并保留 pending，renewed
	// 仍应为 true（错误不吞、由调度器重试）；此处只断言重签触发。
	if renewed, _ := d.renewCert200Checked(); !renewed {
		t.Fatal("renew should trigger for 1-day cert")
	}
	c := parseCertFile(filepath.Join(dir, "cert/cert_200.pem"))
	if c == nil || time.Until(c.NotAfter) < 100*24*time.Hour {
		t.Errorf("renewed cert expiry = %v", c)
	}
	txt, _ := os.ReadFile(filepath.Join(dir, "sub/subscription.txt"))
	if strings.Contains(string(txt), jqURI(string(oldPEM))) {
		t.Error("subscription still contains old cert")
	}
	if renewed, _ := d.renewCert200Checked(); renewed {
		t.Error("fresh cert should not renew again")
	}
}

// 守护重启恢复：新证已落盘、同步未完成时进程重启，凭
// .cert-pending 标记（旧证）恢复同步，不因新证不临期而跳过；
// 标记与当前证相同（新证未落盘）则清标记、不误重启。
func TestCertPendingMarkerRecovery(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "cert"), 0o755)
	os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
	oldPEM := "-----BEGIN CERTIFICATE-----\nOLDLINE1\nOLDLINE2\n-----END CERTIFICATE-----\n"
	newPEM := "-----BEGIN CERTIFICATE-----\nNEWLINE1\n-----END CERTIFICATE-----\n"
	os.WriteFile(filepath.Join(dir, "cert/cert_200.pem"), []byte(newPEM), 0o644)
	os.WriteFile(filepath.Join(dir, ".cert-pending"), []byte(oldPEM), 0o600)
	os.WriteFile(filepath.Join(dir, "sub/subscription.txt"),
		[]byte("naive+https://u:p@1.2.3.4:2083?tls_certificate="+jqURI(oldPEM)+"#n\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "sub/sing-box.json"), []byte(
		"{\"certificate\": [\n        \"-----BEGIN CERTIFICATE-----\",\n        \"OLDLINE1\",\n        \"OLDLINE2\",\n        \"-----END CERTIFICATE-----\"\n      ]}\n"), 0o600)
	d := newDaemon()
	d.configDir = dir
	renewed, err := d.renewCert200Checked()
	if renewed {
		t.Error("marker recovery should not count as new renewal")
	}
	txt, _ := os.ReadFile(filepath.Join(dir, "sub/subscription.txt"))
	if !strings.Contains(string(txt), jqURI(newPEM)) || strings.Contains(string(txt), "OLDLINE") {
		t.Errorf("subscription not synced after daemon restart: %s", txt)
	}
	client, _ := os.ReadFile(filepath.Join(dir, "sub/sing-box.json"))
	if !json.Valid(client) || !strings.Contains(string(client), `"NEWLINE1"`) ||
		strings.Contains(string(client), "OLDLINE") ||
		strings.Count(string(client), "END CERTIFICATE") != 1 {
		t.Errorf("client JSON not synced after daemon restart: %s", client)
	}
	// 重启 sing-box 在测试环境多半失败：失败须保留标记待重试，
	// 成功才清标记，两者都不能丢待办。
	if _, statErr := os.Stat(filepath.Join(dir, ".cert-pending")); (err == nil) != os.IsNotExist(statErr) {
		t.Errorf("marker state wrong: renew err=%v stat err=%v", err, statErr)
	}
	// 过期标记（新证未落盘）：清掉且不报错、不重启
	os.WriteFile(filepath.Join(dir, ".cert-pending"), []byte(newPEM), 0o600)
	d2 := newDaemon()
	d2.configDir = dir
	if _, err := d2.renewCert200Checked(); err != nil {
		t.Errorf("stale marker should clear without error: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".cert-pending")); !os.IsNotExist(err) {
		t.Error("stale marker should be removed")
	}
}

// client JSON 逐行数组整段替换：新证行数 ±1 时不残留旧行、
// 不吞/不重复 END 行，pretty 与 compact 两种间隔都成立。
func TestCertSyncJSONLinesLineCountChange(t *testing.T) {
	oldPEM := "-----BEGIN CERTIFICATE-----\nAAA\nBBB\nCCC\n-----END CERTIFICATE-----\n"
	for _, newPEM := range []string{
		"-----BEGIN CERTIFICATE-----\nXXX\nYYY\n-----END CERTIFICATE-----\n",
		"-----BEGIN CERTIFICATE-----\nXXX\nYYY\nZZZ\nWWW\n-----END CERTIFICATE-----\n",
	} {
		dir := t.TempDir()
		os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
		pretty := "\"-----BEGIN CERTIFICATE-----\",\n        \"AAA\",\n        \"BBB\",\n        \"CCC\",\n        \"-----END CERTIFICATE-----\""
		compact := `"-----BEGIN CERTIFICATE-----","AAA","BBB","CCC","-----END CERTIFICATE-----"`
		os.WriteFile(filepath.Join(dir, "sub/sing-box.json"),
			[]byte("{\"a\": {\"certificate\": ["+pretty+"]}, \"b\": {\"certificate\": ["+compact+"]}}\n"), 0o600)
		d := newDaemon()
		d.configDir = dir
		d.certPending = &certPendingState{oldPEM: []byte(oldPEM), newPEM: []byte(newPEM)}
		if err := d.syncCertRenewLocked(); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(filepath.Join(dir, "sub/sing-box.json"))
		newLines := strings.Split(strings.TrimSpace(newPEM), "\n")
		wantPretty := `"` + strings.Join(newLines, "\",\n        \"") + `"`
		wantCompact := `"` + strings.Join(newLines, `","`) + `"`
		if !json.Valid(data) || !strings.Contains(string(data), wantPretty) ||
			!strings.Contains(string(data), wantCompact) ||
			strings.Contains(string(data), `"AAA"`) ||
			strings.Count(string(data), "END CERTIFICATE") != 2 {
			t.Errorf("line-count change corrupted client JSON:\n%s", data)
		}
	}
}

// 临时域名刷新：SNI/Host 换新域名，优选连接地址不变
func TestRefreshTempDomainPreferred(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
	link := "vless://uuid@openai.com:443?security=tls&sni=old-temp.trycloudflare.com&type=ws&host=old-temp.trycloudflare.com#n-ws\n"
	os.WriteFile(filepath.Join(dir, "sub/subscription.txt"), []byte(link), 0o600)
	os.WriteFile(filepath.Join(dir, ".argo-domain"), []byte("old-temp.trycloudflare.com"), 0o644)
	refreshTempDomainFiles(paths{configDir: dir}, "new-temp.trycloudflare.com")
	data, _ := os.ReadFile(filepath.Join(dir, "sub/subscription.txt"))
	if !strings.Contains(string(data), "@openai.com:443") ||
		!strings.Contains(string(data), "sni=new-temp.trycloudflare.com") ||
		strings.Contains(string(data), "old-temp") {
		t.Errorf("refresh wrong: %s", data)
	}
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

func TestRefreshTempDomainFailureRetry(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
	os.WriteFile(filepath.Join(dir, "sub/subscription.txt"),
		[]byte("vless://u@TRY_CLOUDFLARE_WS:443#ws\n"), 0o600)
	os.WriteFile(filepath.Join(dir, ".argo-domain"), []byte("old-one.trycloudflare.com"), 0o644)
	// b64 是目录：写 b64 必失败
	os.MkdirAll(filepath.Join(dir, "sub/subscription.b64"), 0o755)

	if err := refreshTempDomainFiles(paths{configDir: dir}, "new-one.trycloudflare.com"); err == nil {
		t.Fatal("refresh should report b64 write failure")
	}
	if got := readStateFileFrom(dir, ".argo-domain"); got != "old-one.trycloudflare.com" {
		t.Errorf(".argo-domain updated despite failure: %q (watcher would not retry)", got)
	}
	// 修好后重试成功
	os.Remove(filepath.Join(dir, "sub/subscription.b64"))
	if err := refreshTempDomainFiles(paths{configDir: dir}, "new-one.trycloudflare.com"); err != nil {
		t.Fatalf("retry refresh: %v", err)
	}
	if got := readStateFileFrom(dir, ".argo-domain"); got != "new-one.trycloudflare.com" {
		t.Errorf(".argo-domain after retry = %q", got)
	}
	if err := refreshTempDomainFiles(paths{configDir: dir}, "a.b.trycloudflare.com"); err == nil {
		t.Error("invalid domain should be rejected")
	}
}

func readStateFileFrom(dir, name string) string {
	b, _ := os.ReadFile(filepath.Join(dir, name))
	return strings.TrimSpace(string(b))
}

func TestRefreshTempDomainSweepsStale(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
	// .argo-domain 缺失、产物里残留旧临时域名：刷新必须清扫，
	// 不能只换占位符后报成功（watcher 不会再重试）
	os.WriteFile(filepath.Join(dir, "sub/subscription.txt"),
		[]byte("vless://u@old-one.trycloudflare.com:443#ws\nhttps://old-one.trycloudflare.com/tok/sub\n"), 0o600)
	if err := refreshTempDomainFiles(paths{configDir: dir}, "new-one.trycloudflare.com"); err != nil {
		t.Fatal(err)
	}
	txt, _ := os.ReadFile(filepath.Join(dir, "sub/subscription.txt"))
	if strings.Contains(string(txt), "old-one") ||
		!strings.Contains(string(txt), "new-one.trycloudflare.com") {
		t.Errorf("stale domain not swept: %s", txt)
	}
	b64, _ := os.ReadFile(filepath.Join(dir, "sub/subscription.b64"))
	decoded, err := base64.StdEncoding.DecodeString(string(b64))
	if err != nil || !strings.Contains(string(decoded), "new-one") {
		t.Errorf("b64 not refreshed: %q err=%v", decoded, err)
	}
	if got := readStateFileFrom(dir, ".argo-domain"); got != "new-one.trycloudflare.com" {
		t.Errorf(".argo-domain = %q", got)
	}
}

// 按 Host 动态订阅：域名/IPv6/IPv4 替换直连地址，trycloudflare 保持原样，ws 不变
func TestDynamicHostRender(t *testing.T) {
	d := newDaemon()
	d.serverIP = "140.150.227.151"
	d.dynamicSub = true
	d.subscribe = true
	dir := t.TempDir()
	d.configDir = dir
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	snell := "snell://" + base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:uuid@140.150.227.151:2053")) + "?version=6#n-snell"
	links := "vless://uuid@140.150.227.151:59876?security=reality#n-xtls\n" +
		"vless://uuid@abc-def.trycloudflare.com:443?security=tls&type=ws&host=abc-def.trycloudflare.com#n-ws\n" +
		"naive+https://uuid:uuid@140.150.227.151:59878?security=tls#n-naive\n" + snell + "\n"
	if err := os.WriteFile(filepath.Join(dir, ".subscribe-token"), []byte("tok123"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "subscription.txt"), []byte(links), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "subscription.b64"),
		[]byte(base64.StdEncoding.EncodeToString([]byte(links))), 0o644); err != nil {
		t.Fatal(err)
	}
	clientJSON := `{"outbounds":[{"type":"vless","tag":"xtls","server":"140.150.227.151","server_port":59876},` +
		`{"type":"vless","tag":"ws","server":"abc-def.trycloudflare.com","server_port":443,"tls":{"server_name":"abc-def.trycloudflare.com"}}]}`
	if err := os.WriteFile(filepath.Join(dir, "sub", "sing-box.json"), []byte(clientJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	get := func(host, path, ua string) string {
		req := httptest.NewRequest(http.MethodGet, "http://placeholder"+path, nil)
		req.Host = host
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		rec := httptest.NewRecorder()
		if !d.serveSubscribe(rec, req) {
			t.Fatalf("host=%s path=%s 未命中订阅", host, path)
		}
		return rec.Body.String()
	}
	decodeSnell := func(txt string) string {
		for _, line := range strings.Split(txt, "\n") {
			if strings.HasPrefix(line, "snell://") {
				payload := strings.SplitN(strings.TrimPrefix(line, "snell://"), "?", 2)[0]
				raw, err := base64.StdEncoding.DecodeString(payload)
				if err != nil {
					t.Fatalf("snell 解码失败: %v", err)
				}
				return string(raw)
			}
		}
		t.Fatal("无 snell 链接")
		return ""
	}

	// 域名 Host（带端口）：直连换域名，ws 不变，snell 内地址同步换
	txt := get("example.com:443", "/tok123/sub?format=txt", "")
	if !strings.Contains(txt, "vless://uuid@example.com:59876") ||
		!strings.Contains(txt, "naive+https://uuid:uuid@example.com:59878") ||
		!strings.Contains(txt, "vless://uuid@abc-def.trycloudflare.com:443") ||
		strings.Contains(txt, "@140.150.227.151:") {
		t.Fatalf("域名 Host 渲染错误:\n%s", txt)
	}
	if got := decodeSnell(txt); got != "chacha20-ietf-poly1305:uuid@example.com:2053" {
		t.Fatalf("snell 域名渲染错误: %s", got)
	}
	// IPv6 Host：链接加方括号，JSON server 不加
	txt = get("[2001:db8::1]:443", "/tok123/sub?format=txt", "")
	if !strings.Contains(txt, "vless://uuid@[2001:db8::1]:59876") {
		t.Fatalf("IPv6 Host 链接渲染错误:\n%s", txt)
	}
	if got := decodeSnell(txt); got != "chacha20-ietf-poly1305:uuid@[2001:db8::1]:2053" {
		t.Fatalf("snell IPv6 渲染错误: %s", got)
	}
	js := get("[2001:db8::1]", "/tok123/sub", "SFA (sing-box 1.15.0)")
	if !strings.Contains(js, `"server":"2001:db8::1"`) ||
		!strings.Contains(js, `"server":"abc-def.trycloudflare.com"`) ||
		strings.Contains(js, "140.150.227.151") {
		t.Fatalf("IPv6 Host JSON 渲染错误:\n%s", js)
	}
	// IPv4 Host（与服务器 IP 不同）：base64 现渲染
	b64 := get("203.0.113.9", "/tok123/sub", "Throne/1.0")
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || !strings.Contains(string(raw), "vless://uuid@203.0.113.9:59876") ||
		!strings.Contains(string(raw), "@abc-def.trycloudflare.com:443") {
		t.Fatalf("IPv4 Host base64 渲染错误: %v\n%s", err, raw)
	}
	// trycloudflare Host / 服务器 IP 本身：保持原样
	for _, host := range []string{"xyz.trycloudflare.com", "140.150.227.151"} {
		txt = get(host, "/tok123/sub?format=txt", "")
		if txt != links {
			t.Fatalf("Host=%s 应保持原样:\n%s", host, txt)
		}
	}
	// 默认关：dynamicSub=false 时域名 Host 也不渲染
	d.dynamicSub = false
	if txt = get("example.com", "/tok123/sub?format=txt", ""); txt != links {
		t.Fatalf("动态订阅关时应保持原样:\n%s", txt)
	}
}

func TestWSPathCacheClearedWithoutInbound(t *testing.T) {
	d := newDaemon()
	d.configDir = t.TempDir()
	os.MkdirAll(filepath.Join(d.configDir, "conf"), 0o755)
	confPath := filepath.Join(d.configDir, "conf/config.json")

	os.WriteFile(confPath, []byte(`{"inbounds":[{"listen_port":18081,"transport":{"type":"ws","path":"/abc"}}]}`), 0o600)
	if got := d.currentWSPath(); got != "/abc" {
		t.Fatalf("ws path = %q", got)
	}
	// 协议被删后配置无 ws 入站：缓存清除
	os.WriteFile(confPath, []byte(`{"inbounds":[{"listen_port":443}]}`), 0o600)
	d.wsPathMu.Lock()
	d.wsPathAt = time.Time{}
	d.wsPathMu.Unlock()
	if got := d.currentWSPath(); got != "" {
		t.Errorf("ws path after removal = %q, want empty", got)
	}
}

func TestDynamicHostExcludesFixedDomain(t *testing.T) {
	d := newDaemon()
	d.configDir = t.TempDir()
	d.dynamicSub = true
	d.serverIP = "203.0.113.1"
	os.MkdirAll(filepath.Join(d.configDir, "conf"), 0o755)
	os.WriteFile(filepath.Join(d.configDir, "conf/last-args.conf"),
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
		if got := d.dynamicHost(req); got != want {
			t.Errorf("dynamicHost(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestDispatchRateLimit(t *testing.T) {
	lim := newRateLimiter(2, 0)
	first, second, third := lim.allow(), lim.allow(), lim.allow()
	if !first || !second || third {
		t.Error("token bucket burst=2 should allow exactly 2")
	}
	d := newDaemon()
	d.limiter = newRateLimiter(0, 0)
	d.wsProxy = false
	rec := httptest.NewRecorder()
	d.dispatchHandler(rec, httptest.NewRequest(http.MethodGet, "http://placeholder/x", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Errorf("dispatch over limit code = %d, want 429", rec.Code)
	}
}

// 非 ws 请求不触碰 wsPath 锁：锁被占时洪泛请求仍先被限流 shed
// （429），不排队等 mutex；wsPath 刷新读文件期间并发请求返回
// 旧缓存，不堵在文件 IO 后。
func TestDispatchNonWSBypassesWSPathLock(t *testing.T) {
	d := newDaemon()
	d.wsProxy = true
	d.limiter = newRateLimiter(0, 0)
	d.wsPathMu.Lock()
	done := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		d.dispatchHandler(rec, httptest.NewRequest(http.MethodGet, "http://placeholder/x", nil))
		done <- rec.Code
	}()
	select {
	case code := <-done:
		if code != http.StatusTooManyRequests {
			t.Errorf("non-ws over limit code = %d, want 429", code)
		}
	case <-time.After(2 * time.Second):
		t.Error("non-ws request blocked on wsPath lock before rate limit")
	}
	d.wsPathMu.Unlock()

	// config 是 FIFO：刷新者读文件阻塞时，第二请求应立即得旧缓存
	d.configDir = t.TempDir()
	os.MkdirAll(filepath.Join(d.configDir, "conf"), 0o755)
	if err := syscall.Mkfifo(d.configFile(), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	d.wsPathCached, d.wsPathAt = "/old-vless", time.Time{}
	refreshed := make(chan string, 1)
	go func() { refreshed <- d.currentWSPath() }()
	// 等刷新者占位（wsPathAt 更新）后，第二请求不排队
	deadline := time.Now().Add(2 * time.Second)
	for {
		d.wsPathMu.Lock()
		claimed := !d.wsPathAt.IsZero()
		d.wsPathMu.Unlock()
		if claimed || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	got := make(chan string, 1)
	go func() { got <- d.currentWSPath() }()
	select {
	case p := <-got:
		if p != "/old-vless" {
			t.Errorf("concurrent ws path during refresh = %q, want stale cache", p)
		}
	case <-time.After(2 * time.Second):
		t.Error("concurrent ws path blocked behind refresh file IO")
	}
	// 放行刷新者：写入新 config 后缓存更新
	w, err := os.OpenFile(d.configFile(), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	w.WriteString(`{"inbounds":[{"listen_port":18081,"transport":{"type":"ws","path":"/new-vless"}}]}`)
	w.Close()
	select {
	case p := <-refreshed:
		if p != "/new-vless" {
			t.Errorf("refreshed ws path = %q, want /new-vless", p)
		}
	case <-time.After(2 * time.Second):
		t.Error("ws path refresh did not finish")
	}
}

// cert 重启在 state 锁外：重启命令执行期间（最坏 60 秒）
// generate 落盘段能拿到 state 锁，不被堵；重启成功后 pending 清除。
func TestCertRestartOutsideStateLock(t *testing.T) {
	dir := t.TempDir()
	binDir := t.TempDir()
	marker := filepath.Join(dir, "restart-started")
	script := "#!/bin/sh\ntouch \"" + marker + "\"\nsleep 3\n"
	for _, name := range []string{"systemctl", "rc-service"} {
		os.WriteFile(filepath.Join(binDir, name), []byte(script), 0o755)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	d := newDaemon()
	d.configDir = dir
	os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
	d.certPending = &certPendingState{oldPEM: []byte("OLDPEM"), newPEM: []byte("NEWPEM"), synced: true}
	os.WriteFile(d.certPendingFile(), []byte("OLDPEM"), 0o600)
	done := make(chan error, 1)
	go func() {
		_, err := d.renewCert200Checked()
		done <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("cert restart command did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// 重启进行中 state 锁应可拿（generate 不被堵 60 秒）
	lock, err := tryFlockFile(d.stateLockFile(), 0)
	if err != nil {
		t.Fatalf("state lock held during cert restart: %v", err)
	}
	unlockFlock(lock)
	if err := <-done; err != nil {
		t.Fatalf("renewCert200Checked: %v", err)
	}
	if d.certPending != nil {
		t.Error("pending should clear after successful restart")
	}
	if _, err := os.Stat(d.certPendingFile()); !os.IsNotExist(err) {
		t.Error("pending marker should be removed after successful restart")
	}
}

type deadlineRecorder struct {
	http.ResponseWriter
	deadline time.Time
}

func (d *deadlineRecorder) SetWriteDeadline(t time.Time) error {
	d.deadline = t
	return nil
}

func TestDispatchWriteDeadlineAndWSCap(t *testing.T) {
	oldTimeout := dispatchWriteTimeout
	defer func() { dispatchWriteTimeout = oldTimeout }()
	d := newDaemon()
	dispatchWriteTimeout = 5 * time.Second

	// 非 ws 路径设写 deadline（慢读不长期占 dispatchSem）
	d.wsProxy = false
	d.subscribe = false
	rec := &deadlineRecorder{ResponseWriter: httptest.NewRecorder()}
	before := time.Now()
	d.dispatchHandler(rec, httptest.NewRequest(http.MethodGet, "http://placeholder/x", nil))
	if rec.deadline.Before(before.Add(4*time.Second)) ||
		rec.deadline.After(time.Now().Add(6*time.Second)) {
		t.Errorf("write deadline = %v, want ~now+5s", rec.deadline)
	}

	// ws 并发上限：槽占满时新 ws 连接 503，不进代理
	d.wsProxy = true
	d.wsPathMu.Lock()
	d.wsPathCached, d.wsPathAt = "/abc123-vless", time.Now()
	d.wsPathMu.Unlock()
	for len(d.wsSem) < cap(d.wsSem) {
		d.wsSem <- struct{}{}
	}
	rec2 := httptest.NewRecorder()
	wsReq := httptest.NewRequest(http.MethodGet, "http://placeholder/abc123-vless", nil)
	wsReq.Header.Set("Connection", "Upgrade")
	wsReq.Header.Set("Upgrade", "websocket")
	wsReq.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	d.dispatchHandler(rec2, wsReq)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Errorf("ws over cap code = %d, want 503", rec2.Code)
	}
}

func TestProtoRowsTabKey(t *testing.T) {
	rows := protoRows(map[string]*protoState{
		"hysteria2\t77066\t100696": {},
		"tuic":                     {Up: 16800, Down: 0},
		"hysteria2":                {Up: 100, Down: 200},
	})
	if len(rows) != 2 {
		t.Fatalf("rows = %v, want 2 merged", rows)
	}
	if rows[0].tag != "hysteria2" || rows[0].up != 77166 || rows[0].down != 100896 {
		t.Errorf("hy2 row wrong: %+v", rows[0])
	}
	if got := connTag("hysteria2/hysteria2\t1\t2"); got != "hysteria2" {
		t.Errorf("connTag = %q", got)
	}
	// ASCII 快路径与 unicode 回退等价（NBSP 是 unicode 空白）
	for in, want := range map[string]string{
		"  vless/xtls  ": "xtls",
		"\u00a0tuic":     "tuic",
		"naive\u00a0x":   "naive",
		"snell x\u00a0y": "snell",
		"":               "unknown",
		" \t ":           "unknown",
		"a/节点-1":         "节点-1",
		"a/\u00a0":       "unknown",
	} {
		if got := connTag(in); got != want {
			t.Errorf("connTag(%q) = %q, want %q", in, got, want)
		}
	}
}

// main/interact/jsonord 回归测试：H6 统计限长/校验、B2 卸载重置、
// flag 缺值、metrics 域名严格校验、文件锁、watcher/cert 重试、守护限流、
// ws path 缓存失效、动态订阅排除固定域名、token trim、切 Argo 清残留、
// 统计损坏备份/null 防御、jsonord 深度、sb -t reset 确认、日志轮转、
// 统计无变化跳过落盘。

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
	d := newDaemon()
	d.configDir = t.TempDir()

	// 损坏：备份原文件、不静默清零
	os.WriteFile(d.statsStateFile(), []byte("{not json"), 0o600)
	st, dirty, _ := d.loadStatsStateEx()
	if st == nil || !dirty {
		t.Fatalf("corrupt load: st=%v dirty=%v", st, dirty)
	}
	backup, err := os.ReadFile(d.statsStateFile() + ".corrupt")
	if err != nil || string(backup) != "{not json" {
		t.Errorf("corrupt backup = %q err=%v", backup, err)
	}
	if _, err := os.Stat(d.statsStateFile()); !os.IsNotExist(err) {
		t.Errorf("corrupt original should be moved away, stat err=%v", err)
	}

	// null 值防御：采样不 panic，负数钳制
	os.WriteFile(d.statsStateFile(),
		[]byte(`{"since":"2027-01-01 00:00:00","last_up":-5,"proto":{"hysteria2":null},"conns":{"c1":null}}`), 0o600)
	st, dirty, _ = d.loadStatsStateEx()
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
	d := newDaemon()
	d.configDir = t.TempDir()
	os.WriteFile(filepath.Join(d.configDir, ".stats-secret"), []byte("s3cret\n"), 0o600)

	totals := `{"uploadTotal":100,"downloadTotal":200,"connections":[]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, totals)
	}))
	defer srv.Close()
	d.statsPort = serverPort(t, srv)

	if err := d.statsSampleOnce(); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	os.Chtimes(d.statsStateFile(), past, past)
	if err := d.statsSampleOnce(); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(d.statsStateFile())
	if !info.ModTime().Equal(past) {
		t.Errorf("no-change sample rewrote state file: mtime %v, want %v", info.ModTime(), past)
	}
	totals = `{"uploadTotal":101,"downloadTotal":200,"connections":[]}`
	if err := d.statsSampleOnce(); err != nil {
		t.Fatal(err)
	}
	info, _ = os.Stat(d.statsStateFile())
	if info.ModTime().Equal(past) {
		t.Error("changed sample should rewrite state file")
	}
}

// 统计清零读不到当前总量须报错且不覆盖原状态（零基线落盘会
// 让下轮采样把本次启动总量计回、假成功）；状态读失败同样报错
// 不覆盖。清零成功路径基线为负当前总量。
func TestStatsResetAndLoadFailure(t *testing.T) {
	stubOwnerCheck(t)
	d := newDaemon()
	d.configDir = t.TempDir()
	os.WriteFile(filepath.Join(d.configDir, ".stats-secret"), []byte("s3cret\n"), 0o600)
	orig := []byte(`{"since":"x","offset_up":10,"last_up":5}`)
	os.WriteFile(d.statsStateFile(), orig, 0o600)

	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	d.statsPort = serverPort(t, dead)
	dead.Close() // 端口无人监听，fetch 必失败
	if err := d.statsReset(); err == nil {
		t.Fatal("reset without current totals should fail")
	}
	if data, _ := os.ReadFile(d.statsStateFile()); string(data) != string(orig) {
		t.Errorf("failed reset overwrote state: %s", data)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"uploadTotal":100,"downloadTotal":200,"connections":[]}`)
	}))
	defer srv.Close()
	d.statsPort = serverPort(t, srv)
	if err := d.statsReset(); err != nil {
		t.Fatal(err)
	}
	st, _, err := d.loadStatsStateEx()
	if err != nil || st.OffsetUp != -100 || st.OffsetDown != -200 || st.LastUp != 100 {
		t.Fatalf("reset baseline wrong: %+v err=%v", st, err)
	}

	// 状态文件读失败（此处以目录模拟）：load 与采样都报错、
	// 不拿零状态覆盖
	os.Remove(d.statsStateFile())
	os.MkdirAll(d.statsStateFile(), 0o755)
	if _, _, err := d.loadStatsStateEx(); err == nil {
		t.Error("unreadable state should return error")
	}
	if err := d.statsSampleOnce(); err == nil {
		t.Error("sample with unreadable state should fail, not overwrite")
	}
	if info, err := os.Stat(d.statsStateFile()); err != nil || !info.IsDir() {
		t.Errorf("unreadable state was overwritten: %v %v", info, err)
	}
}

// v7.33：sampleStats changed 判定替代 Marshal 前后对比，
// 空闲/新增/消失/tag 变/总量变五态须与字节对比等价。
func TestSampleStatsChanged(t *testing.T) {
	mkData := func(s string) *clashConnections {
		var data clashConnections
		if err := json.Unmarshal([]byte(s), &data); err != nil {
			t.Fatal(err)
		}
		return &data
	}
	st := newStatsState()
	conn := `{"uploadTotal":100,"downloadTotal":200,"connections":[{"id":"c1","upload":10,"download":20,"metadata":{"type":"vless/tag-a"}}]}`
	if !sampleStats(st, mkData(conn)) {
		t.Error("first sample should be changed")
	}
	if sampleStats(st, mkData(conn)) {
		t.Error("idle sample should be unchanged")
	}
	tagChange := `{"uploadTotal":100,"downloadTotal":200,"connections":[{"id":"c1","upload":10,"download":20,"metadata":{"type":"vless/tag-b"}}]}`
	if !sampleStats(st, mkData(tagChange)) {
		t.Error("tag change should be changed")
	}
	if sampleStats(st, mkData(tagChange)) {
		t.Error("idle after tag change should be unchanged")
	}
	gone := `{"uploadTotal":100,"downloadTotal":200,"connections":[]}`
	if !sampleStats(st, mkData(gone)) {
		t.Error("conn removal should be changed")
	}
	if sampleStats(st, mkData(gone)) {
		t.Error("idle empty should be unchanged")
	}
	restart := `{"uploadTotal":5,"downloadTotal":6,"connections":[]}`
	if !sampleStats(st, mkData(restart)) || st.OffsetUp != 100 || st.OffsetDown != 200 {
		t.Errorf("restart totals: offset=%d/%d, want 100/200", st.OffsetUp, st.OffsetDown)
	}
}

// v7.18 main/generate/gen 复审修复回归测试：
// metrics/统计属主精确判定 fail-closed、限流写 deadline 与 ws
// 并发上限、generate 暂存事务提交与落盘 state 锁、原子写无
// 可预测 tmp、临时域名刷新清扫残留旧域名。

func TestParseListenSocketsAndExactExe(t *testing.T) {
	// 19090 = 0x4A92；第二行非 LISTEN、第三行别的端口都应忽略
	data := []byte("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100007F:4A92 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000 100 0 0 10 0\n" +
		"   1: 0100007F:4A92 0100007F:C000 01 00000000:00000000 00:00000000 00000000     0        0 12346 1 0000 100 0 0 10 0\n" +
		"   2: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12347 1 0000 100 0 0 10 0\n")
	socks := parseListenSockets(data, statsPort)
	if len(socks) != 1 || socks[0].inode != "12345" || socks[0].uid != 0 {
		t.Errorf("parseListenSockets = %+v", socks)
	}
	for exe, want := range map[string]bool{
		"/etc/sing-box/sing-box":           true,
		"/etc/sing-box/sing-box (deleted)": true,
		"/tmp/sing-box-evil":               false,
		"/tmp/notsing-box":                 false,
		"/etc/sing-box/cloudflared":        false,
	} {
		if got := exactExeName(exe, "sing-box"); got != want {
			t.Errorf("exactExeName(%q, sing-box) = %v, want %v", exe, got, want)
		}
	}
}

func TestCheckPortOwnerNoListenerFailClosed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	listener, err := checkPortOwner(port, "sing-box")
	if listener || err == nil {
		t.Errorf("no listener: listener=%v err=%v, want fail-closed error", listener, err)
	}
}

// 冒充者监听统计口时 fetchConnections 必须在发请求前拒绝，
// secret 不能发出去（服务端不应收到任何请求）。
func TestFetchConnectionsImpostorNoSecret(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		fmt.Fprint(w, `{"uploadTotal":0,"downloadTotal":0,"connections":[]}`)
	}))
	defer srv.Close()
	if _, err := fetchConnections(serverPort(t, srv), "secret"); err == nil {
		t.Error("impostor stats port should be rejected")
	}
	if hit {
		t.Error("request (with secret) was sent to impostor")
	}
}

// v7.30 补测：订阅负向矩阵（错 token/子路径/format/方法/文件缺失/HEAD）。
func TestServeSubscribeNegative(t *testing.T) {
	d := newDaemon()
	d.subscribe = true
	dir := t.TempDir()
	d.configDir = dir
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".subscribe-token"), []byte("tok123"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "subscription.b64"), []byte("QUJD"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		method, path string
		wantHit      bool
		wantCode     int
	}{
		{http.MethodGet, "/wrong/sub", false, 0},
		{http.MethodGet, "/tok123", false, 0},
		{http.MethodGet, "/tok123/", false, 0},
		{http.MethodGet, "/tok123/other", false, 0},
		{http.MethodGet, "/tok123/sub?format=bad", false, 0},
		{http.MethodGet, "/tok123/sub?format=base64", false, 0},
		{http.MethodPost, "/tok123/sub", false, 0},
		{http.MethodGet, "/tok123/sub", true, 200},
		{http.MethodHead, "/tok123/sub", true, 200},
		{http.MethodGet, "/tok123/sub?format=txt", true, 404}, // txt 文件缺失
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		hit := d.serveSubscribe(rec, httptest.NewRequest(c.method, "http://placeholder"+c.path, nil))
		if hit != c.wantHit {
			t.Errorf("%s %s hit=%v want %v", c.method, c.path, hit, c.wantHit)
			continue
		}
		if c.wantHit && rec.Code != c.wantCode {
			t.Errorf("%s %s code=%d want %d", c.method, c.path, rec.Code, c.wantCode)
		}
		if c.method == http.MethodHead && rec.Body.Len() != 0 {
			t.Errorf("HEAD 不应有 body，得 %d 字节", rec.Body.Len())
		}
	}
	d.subscribe = false
	rec := httptest.NewRecorder()
	if d.serveSubscribe(rec, httptest.NewRequest(http.MethodGet, "http://placeholder/tok123/sub", nil)) {
		t.Error("subscribe 关闭时不应命中")
	}
}

// v7.30 补测：rotateLogFile 真截断（尾部行对齐、未超阈值不动、无换行）。
func TestRotateLogFileTruncate(t *testing.T) {
	dir := t.TempDir()
	// 未超阈值不动
	small := filepath.Join(dir, "small.log")
	if err := os.WriteFile(small, []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rotateLogFile(small)
	if data, _ := os.ReadFile(small); string(data) != "hello\n" {
		t.Fatalf("小文件被改动: %q", data)
	}
	// 超阈值：尾部保留且行对齐（首行完整）、末尾标记保留
	big := filepath.Join(dir, "big.log")
	line := strings.Repeat("x", 99) + "\n" // 100 字节/行
	var b strings.Builder
	for b.Len() <= logRotateMaxSize {
		b.WriteString(line)
	}
	b.WriteString("TAIL-MARKER\n")
	if err := os.WriteFile(big, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	rotateLogFile(big)
	data, err := os.ReadFile(big)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > logRotateKeepSize {
		t.Fatalf("截断后 %d 字节 > 保留上限 %d", len(data), logRotateKeepSize)
	}
	if !strings.HasSuffix(string(data), "TAIL-MARKER\n") {
		t.Fatal("尾部标记丢失")
	}
	if first := strings.SplitN(string(data), "\n", 2)[0]; first != strings.Repeat("x", 99) {
		t.Fatalf("首行未行对齐: %q", first)
	}
	// 无换行超大文件：保留尾部上限、不崩
	nonl := filepath.Join(dir, "nonl.log")
	if err := os.WriteFile(nonl, []byte(strings.Repeat("y", logRotateMaxSize+100)), 0o600); err != nil {
		t.Fatal(err)
	}
	rotateLogFile(nonl)
	if st, err := os.Stat(nonl); err != nil || st.Size() > logRotateKeepSize {
		t.Fatalf("无换行截断后 size=%v err=%v", st, err)
	}
	// 不存在文件：跳过不崩
	rotateLogFile(filepath.Join(dir, "nope.log"))
}

// v7.34：调度器到期 timer 等待计算（替代 1 秒 ticker）。
func TestNextTaskWait(t *testing.T) {
	now := time.Unix(1000, 0)
	tasks := []daemonTask{
		{enabled: true, next: now.Add(60 * time.Second)},
		{enabled: true, next: now.Add(5 * time.Second)},
		{enabled: false, next: now.Add(time.Second)}, // 禁用不计
	}
	if got := nextTaskWait(tasks, now); got != 5*time.Second {
		t.Fatalf("wait=%v want 5s", got)
	}
	tasks[1].next = now.Add(-time.Second) // 已到期立即跑
	if got := nextTaskWait(tasks, now); got != 0 {
		t.Fatalf("overdue wait=%v want 0", got)
	}
	if got := nextTaskWait(nil, now); got != time.Hour {
		t.Fatalf("empty wait=%v want 1h", got)
	}
}

// v7.36：手工 UA/主机名/JSON 渲染替代正则，等价性守卫。
func TestIsSingBoxUA(t *testing.T) {
	cases := map[string]bool{
		"SFA (sing-box 1.14.3; go1.24; android)": true,
		"SFI (sing-box 1.14.3)":                  true,
		"sfm":                                    true,
		"SFA/1.0":                                true,
		"SFAndroid":                              false, // sfa 后跟字母不算
		"singbox":                                true,
		"Sing-Box/1.0":                           true,
		"xxsing-boxyy":                           true,
		"sing-bo":                                false,
		"sing- box":                              false,
		"Throne/1.0":                             false,
		"Mozilla/5.0":                            false,
		"":                                       false,
		"sf":                                     false,
	}
	for ua, want := range cases {
		if got := isSingBoxUA(ua); got != want {
			t.Errorf("isSingBoxUA(%q)=%v want %v", ua, got, want)
		}
	}
}

func TestValidHostname(t *testing.T) {
	valid := []string{"a", "example.com", "a-b.c-d.example", "140.150.227.151", "999.1.1.1", "a1.2b"}
	invalid := []string{"", "-a.com", "a-.com", "a..com", ".a.com", "a.com.", "a_b.com", "a com", "a/com"}
	for _, h := range valid {
		if !validHostname(h) {
			t.Errorf("validHostname(%q)=false want true", h)
		}
	}
	for _, h := range invalid {
		if validHostname(h) {
			t.Errorf("validHostname(%q)=true want false", h)
		}
	}
}

func TestRenderSingBoxJSONManual(t *testing.T) {
	d := &daemon{}
	d.serverIP = "140.150.227.151"
	in := `{"a":{"server" : "140.150.227.151"},"b":{"server":"[140.150.227.151]"},"c":{"server":"other.example"},"d":{"server_name":"140.150.227.151"},"e":{"server" :"140.150.227.151x"}}`
	want := `{"a":{"server" : "cdn.example.com"},"b":{"server":"cdn.example.com"},"c":{"server":"other.example"},"d":{"server_name":"140.150.227.151"},"e":{"server" :"140.150.227.151x"}}`
	if got := string(d.renderSingBoxJSON([]byte(in), "cdn.example.com")); got != want {
		t.Errorf("render=%s want %s", got, want)
	}
	none := `{"server":"other.example"}`
	if got := string(d.renderSingBoxJSON([]byte(none), "cdn.example.com")); got != none {
		t.Errorf("no-match render=%s want unchanged", got)
	}
}

// 手工守护 flag 解析：两形/bool 裸写与 =值/默认值/未知与坏值报错。
func TestParseDaemonFlags(t *testing.T) {
	d := newDaemon()
	var ver, once, reset bool
	err := d.parseDaemonFlags([]string{
		"--config-dir", "/etc/sing-box", "--dispatch-port=18080",
		"--subscribe=false", "--watch", "--stats=true",
		"--server-ip=203.0.113.9", "--once",
	}, &ver, &once, &reset)
	if err != nil {
		t.Fatal(err)
	}
	if d.configDir != "/etc/sing-box" || d.dispatchPort != 18080 ||
		d.subscribe || !d.watch || !d.stats || !once ||
		d.serverIP != "203.0.113.9" || !d.wsProxy || d.metricsPort != metricsPortWS {
		t.Errorf("parsed wrong: %+v once=%v", d, once)
	}
	for _, bad := range [][]string{
		{"--nope"}, {"--dispatch-port", "abc"}, {"--watch=maybe"},
		{"--config-dir"},
	} {
		d2 := newDaemon()
		var v, o, r bool
		if err := d2.parseDaemonFlags(bad, &v, &o, &r); err == nil {
			t.Errorf("%v should error", bad)
		}
	}
}
