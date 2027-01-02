package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 失败注入补测（审计点名路径中此前未覆盖的分支）：
// systemd is-active 与启停结果不一致、pid 存活但 status 死、
// GitHub API 403/429 限流、下载截断后重试恢复、镜像 fallback
// 全失败/截断后镜像成功、check 失败保留存量安装、启动 FATAL
// 回滚后重试仍失败。已覆盖项不在此重复：cert PEM 行数不等同步
// （TestCertSyncJSONLinesLineCountChange）、statsReset 两态
// （TestStatsResetAndLoadFailure）、校验和不符单源拒绝
// （TestDownloadBinarySHAMismatchRejected）、截断恒失败重试
// （TestDownloadRetryClassification）、新装 check 失败不落盘
// （TestGenerateConfigCheckFailTransactional）、启动回滚后重试
// 成功（TestStartServiceRollbackOnStartupFail）。

func errStr(a *app) string { return a.errOut.(*strings.Builder).String() }

// roundTripFunc 截获 secureHTTPClient 的全部请求（经
// testTransportOverride 注入），使 github.com/api.github.com/
// 镜像域名都可离线注入失败，不走真实网络。
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func injectTransport(t *testing.T, fn roundTripFunc) {
	t.Helper()
	old := testTransportOverride
	testTransportOverride = fn
	t.Cleanup(func() { testTransportOverride = old })
}

func synthResp(req *http.Request, code int, body string, contentLength int64) *http.Response {
	if contentLength < 0 {
		contentLength = int64(len(body))
	}
	return &http.Response{
		StatusCode:    code,
		Header:        make(http.Header),
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: contentLength,
		Request:       req,
	}
}

func shortenDownloadSleep(t *testing.T) {
	t.Helper()
	old := downloadRetrySleep
	downloadRetrySleep = 10 * time.Millisecond
	t.Cleanup(func() { downloadRetrySleep = old })
}

// removeServiceUnit：stop 后 is-active 恒活（进程不死）须发
// SIGKILL、等满后警告并报失败，但 unit 文件仍移除、disable/
// daemon-reload 照常执行；is-active 立即死则快速成功、不 kill。
func TestFailInjectRemoveServiceUnitStillActive(t *testing.T) {
	log := filepath.Join(t.TempDir(), "cmds.log")
	fakePATH(t, map[string]string{
		"systemctl": "echo \"systemctl $@\" >> " + log + "; exit 0", // is-active 恒活
	})
	a := feedApp(t, "")
	unit := filepath.Join(a.systemdDir, "sing-box.service")
	writeFile(t, unit, "[Service]\n")
	if a.removeServiceUnit("sing-box") {
		t.Error("still-active unit removal should report failure")
	}
	if _, err := os.Stat(unit); !os.IsNotExist(err) {
		t.Error("unit file should still be removed")
	}
	if !strings.Contains(outStr(a), "停止后仍在运行") {
		t.Errorf("still-running warning missing:\n%s", outStr(a))
	}
	cmds, _ := os.ReadFile(log)
	for _, want := range []string{"systemctl stop sing-box", "systemctl disable sing-box", "systemctl daemon-reload"} {
		if !strings.Contains(string(cmds), want) {
			t.Errorf("commands missing %q:\n%s", want, cmds)
		}
	}
	if n := strings.Count(string(cmds), "kill -s SIGKILL"); n != 1 {
		t.Errorf("SIGKILL issued %d times, want exactly 1:\n%s", n, cmds)
	}

	// is-active 失败（exit 3 = inactive）：不等、不 kill、报成功
	log2 := filepath.Join(t.TempDir(), "cmds.log")
	fakePATH(t, map[string]string{
		"systemctl": "echo \"systemctl $@\" >> " + log2 + "; [ \"$1\" = is-active ] && exit 3; exit 0",
	})
	b := feedApp(t, "")
	unit2 := filepath.Join(b.systemdDir, "sing-box.service")
	writeFile(t, unit2, "[Service]\n")
	if !b.removeServiceUnit("sing-box") {
		t.Errorf("inactive unit removal should succeed:\n%s", outStr(b))
	}
	if _, err := os.Stat(unit2); !os.IsNotExist(err) {
		t.Error("unit file should be removed")
	}
	cmds2, _ := os.ReadFile(log2)
	if strings.Contains(string(cmds2), "kill") {
		t.Errorf("must not SIGKILL an inactive unit:\n%s", cmds2)
	}
}

// toggleService：enable --now 报成功但 is-active 恒死不得报
// 已启动；disable --now 报成功但 is-active 恒活不得报已停止。
func TestFailInjectToggleIsActiveMismatch(t *testing.T) {
	requireRoot(t)
	probe := feedApp(t, "")
	probe.pkg = "" // 按 /etc/os-release 判，Alpine 走 OpenRC 轨不适用
	if probe.isAlpine() {
		t.Skip("Alpine 走 OpenRC 轨，本测试只验 systemd 轨")
	}

	log := filepath.Join(t.TempDir(), "cmds.log")
	fakePATH(t, map[string]string{
		"systemctl": "echo \"systemctl $@\" >> " + log + "; [ \"$1\" = is-active ] && exit 3; exit 0",
	})
	a := feedApp(t, "")
	if code := a.toggleService("sing-box", "Sing-box"); code != 1 {
		t.Fatalf("start-but-inactive code=%d, want 1, out:\n%s", code, outStr(a))
	}
	if !strings.Contains(outStr(a), "启动失败") || strings.Contains(outStr(a), "已启动") {
		t.Errorf("must report start failure, not success:\n%s", outStr(a))
	}
	if cmds, _ := os.ReadFile(log); !strings.Contains(string(cmds), "enable --now sing-box") {
		t.Errorf("enable --now not attempted:\n%s", cmds)
	}

	fakePATH(t, map[string]string{"systemctl": "exit 0"}) // is-active 恒活
	b := feedApp(t, "")
	if code := b.toggleService("sing-box", "Sing-box"); code != 1 {
		t.Fatalf("stop-but-active code=%d, want 1, out:\n%s", code, outStr(b))
	}
	if !strings.Contains(outStr(b), "停止失败（仍在运行）") || strings.Contains(outStr(b), "已停止") {
		t.Errorf("must report stop failure, not success:\n%s", outStr(b))
	}
}

// pidfile 指向存活 pid（本测试进程，模拟 pid 复用/残留）但
// rc-service status 死：权威判定以 status 为准——不报运行、
// manualStop 不发 stop 只删自启、manualStart 照常启动。
func TestFailInjectPidAliveButStatusDead(t *testing.T) {
	a, running, runlevel, log := fakeOpenRC(t, false, false)
	// running 标记不建 => status 失败；pidfile 写存活的自身 pid
	writeFile(t, filepath.Join(a.runDir, "sing-box.pid"), strconv.Itoa(os.Getpid()))
	writeFile(t, runlevel, "1")
	if !pidAlive(os.Getpid()) {
		t.Fatal("self pid should be alive for this test")
	}
	if a.manualRunning("sing-box") {
		t.Error("status dead must read as not running despite live pidfile pid")
	}
	if a.pidfileRunning("sing-box") {
		t.Error("live but unrelated pid (pid reuse) must not read as ours")
	}
	b := feedApp(t, "")
	b.pkg = "apk"
	b.initdDir, b.runDir = a.initdDir, a.runDir
	if b.serviceActive("sing-box") {
		t.Error("serviceActive (Alpine) must follow status, not pidfile")
	}

	if !a.manualStop("sing-box", "sing-box") {
		t.Fatalf("manualStop of status-dead service should succeed:\n%s", outStr(a))
	}
	if cmds, _ := os.ReadFile(log); strings.Contains(string(cmds), "rc-service sing-box stop") {
		t.Errorf("must not stop a status-dead service:\n%s", cmds)
	}
	if _, err := os.Stat(runlevel); !os.IsNotExist(err) {
		t.Error("manualStop must still remove boot registration")
	}
	if strings.Contains(outStr(a), "仍存活") {
		t.Errorf("live pidfile pid must not be reported as surviving service:\n%s", outStr(a))
	}

	if !a.manualStart("sing-box", "sing-box") {
		t.Fatalf("manualStart should start despite stale live pidfile:\n%s", outStr(a))
	}
	if _, err := os.Stat(running); err != nil {
		t.Error("service should be running after manualStart")
	}
}

// GitHub 限流两态：403 不重试（重试无意义、立即换源），
// 429 重试同 URL，恢复后成功；429 恒发则重试满 3 次失败。
func TestFailInjectHTTPDownload403vs429(t *testing.T) {
	shortenDownloadSleep(t)
	hits := map[string]int{}
	srv := newTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits[r.URL.Path]++
		switch r.URL.Path {
		case "/403":
			w.WriteHeader(http.StatusForbidden)
		case "/429-then-ok":
			if hits[r.URL.Path] < 3 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.Write([]byte("payload"))
		case "/429-always":
			w.WriteHeader(http.StatusTooManyRequests)
		}
	}))
	a := testApp(t)
	dest := filepath.Join(t.TempDir(), "bin")
	writeFile(t, dest, "old")
	if a.httpDownload(srv.URL+"/403", dest) || hits["/403"] != 1 {
		t.Errorf("403 should fail without retry: hits=%d", hits["/403"])
	}
	if data, _ := os.ReadFile(dest); string(data) != "old" {
		t.Errorf("403 must not touch dest, got %q", data)
	}
	if !a.httpDownload(srv.URL+"/429-then-ok", dest) || hits["/429-then-ok"] != 3 {
		t.Errorf("429 should retry then succeed: hits=%d", hits["/429-then-ok"])
	}
	if data, _ := os.ReadFile(dest); string(data) != "payload" {
		t.Errorf("payload after 429 recovery = %q", data)
	}
	if a.httpDownload(srv.URL+"/429-always", dest) || hits["/429-always"] != 3 {
		t.Errorf("persistent 429 should retry 3x and fail: hits=%d", hits["/429-always"])
	}
}

// 下载截断后重试恢复：首试 Content-Length 不符的短 body 不得
// 落盘或与重试内容拼接，重试完整 payload 才算成功。
func TestFailInjectTruncatedThenRetrySucceeds(t *testing.T) {
	shortenDownloadSleep(t)
	hits := 0
	srv := newTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if hits == 1 {
			w.Header().Set("Content-Length", "100")
			w.Write([]byte("short"))
			return
		}
		w.Write([]byte("payload"))
	}))
	a := testApp(t)
	dest := filepath.Join(t.TempDir(), "bin")
	if !a.httpDownload(srv.URL+"/bin", dest) || hits != 2 {
		t.Fatalf("truncated-then-ok should succeed on retry: hits=%d", hits)
	}
	if data, _ := os.ReadFile(dest); string(data) != "payload" {
		t.Errorf("dest=%q, want exactly payload (no truncated prefix)", data)
	}
}

// GitHub API 限流端到端：atom 403 + API 429 时稳定版回退
// fallback 并明说，任意版返回空（调用方据此报错），不拿
// 限流响应体当版本。
func TestFailInjectLatestVersionRateLimited(t *testing.T) {
	t.Setenv("SB_GH_MIRROR", "none")
	var urls []string
	injectTransport(t, func(req *http.Request) (*http.Response, error) {
		urls = append(urls, req.URL.String())
		if strings.Contains(req.URL.Path, "releases.atom") {
			return synthResp(req, http.StatusForbidden, "rate limited", -1), nil
		}
		return synthResp(req, http.StatusTooManyRequests, "rate limited", -1), nil
	})
	a := testApp(t)
	if got := a.latestVersion(true); got != fallbackVersion {
		t.Errorf("stable under rate limit = %q, want fallback %q", got, fallbackVersion)
	}
	if !strings.Contains(outStr(a), "fallback") {
		t.Errorf("fallback warning missing:\n%s", outStr(a))
	}
	if got := a.latestVersion(false); got != "" {
		t.Errorf("any-version under rate limit = %q, want empty", got)
	}
	joined := strings.Join(urls, "\n")
	for _, want := range []string{"releases.atom", "api.github.com/repos/SagerNet/sing-box/releases/latest", "releases?per_page=20"} {
		if !strings.Contains(joined, want) {
			t.Errorf("requests missing %q:\n%s", want, joined)
		}
	}
}

// 镜像 fallback 全失败：直连与镜像依次尝试（顺序固定），
// accept 不被调用，返回的错误是最后一个来源（镜像）的失败，
// 不吞错、不假成功；两边 200 但内容都被 accept 拒绝时同理。
func TestFailInjectMirrorFallbackAllFail(t *testing.T) {
	t.Setenv("SB_GH_MIRROR", "https://mirror.example.com/")
	raw := "https://github.com/o/r/releases/download/v1/asset"
	var urls []string
	mode := "status"
	injectTransport(t, func(req *http.Request) (*http.Response, error) {
		urls = append(urls, req.URL.String())
		if mode == "garbage" {
			return synthResp(req, 200, "garbage", -1), nil
		}
		if req.URL.Host == "mirror.example.com" {
			return synthResp(req, http.StatusForbidden, "", -1), nil
		}
		return synthResp(req, http.StatusServiceUnavailable, "", -1), nil
	})

	acceptCalls := 0
	err := fetchViaMirrors(raw, 5*time.Second, 1<<20,
		func(u string, b []byte) (bool, error) { acceptCalls++; return true, nil })
	if err == nil {
		t.Fatal("all sources failing must return error")
	}
	if !strings.Contains(err.Error(), "mirror.example.com") || !strings.Contains(err.Error(), "403") {
		t.Errorf("error should be last source (mirror 403), got %v", err)
	}
	if acceptCalls != 0 {
		t.Errorf("accept called %d times on non-200 bodies", acceptCalls)
	}
	wantURLs := []string{raw, "https://mirror.example.com/" + raw}
	if fmt.Sprint(urls) != fmt.Sprint(wantURLs) {
		t.Errorf("attempt order = %v, want %v", urls, wantURLs)
	}

	mode = "garbage"
	urls = nil
	err = fetchViaMirrors(raw, 5*time.Second, 1<<20,
		func(u string, b []byte) (bool, error) {
			return false, fmt.Errorf("reject %s", u)
		})
	if err == nil || !strings.Contains(err.Error(), "reject https://mirror.example.com/") {
		t.Errorf("accept-reject-all error should be mirror's, got %v", err)
	}
	if len(urls) != 2 {
		t.Errorf("both sources should be tried, got %v", urls)
	}
}

// 镜像全失败的下载形态：直连校验和不符 + 镜像截断，
// 现有 dest 原样保留（不被坏内容覆盖），两类失败都明说。
func TestFailInjectDownloadMirrorAllFailPreservesDest(t *testing.T) {
	shortenDownloadSleep(t)
	t.Setenv("SB_GH_MIRROR", "https://mirror.example.com/")
	hits := map[string]int{}
	injectTransport(t, func(req *http.Request) (*http.Response, error) {
		hits[req.URL.Host]++
		if req.URL.Host == "mirror.example.com" {
			return synthResp(req, 200, "short", 100), nil // 截断
		}
		return synthResp(req, 200, "evil", -1), nil // 校验和不符
	})
	a := testApp(t)
	dest := filepath.Join(t.TempDir(), "bin")
	writeFile(t, dest, "old-binary")
	url := "https://github.com/o/r/releases/download/v1/asset"
	if a.downloadBinarySHA(url, dest, nil, sha256FileBytes([]byte("payload"))) {
		t.Error("checksum-mismatch + truncated mirror must fail")
	}
	if data, _ := os.ReadFile(dest); string(data) != "old-binary" {
		t.Errorf("existing dest overwritten on all-source failure: %q", data)
	}
	if hits["github.com"] != 1 || hits["mirror.example.com"] != 3 {
		t.Errorf("hits=%v, want direct 1 (mismatch, no retry) + mirror 3 (truncated retries)", hits)
	}
	out := outStr(a) + errStr(a)
	for _, want := range []string{"SHA256 校验不通过", "改试镜像"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

// 直连截断（重试满）后镜像给完整且校验和正确的 payload：
// fallback 成功落盘，截断内容不进 dest。
func TestFailInjectMirrorFallbackAfterTruncation(t *testing.T) {
	shortenDownloadSleep(t)
	t.Setenv("SB_GH_MIRROR", "https://mirror.example.com/")
	hits := map[string]int{}
	injectTransport(t, func(req *http.Request) (*http.Response, error) {
		hits[req.URL.Host]++
		if req.URL.Host == "mirror.example.com" {
			return synthResp(req, 200, "payload", -1), nil
		}
		return synthResp(req, 200, "short", 100), nil // 直连恒截断
	})
	a := testApp(t)
	dest := filepath.Join(t.TempDir(), "bin")
	url := "https://github.com/o/r/releases/download/v1/asset"
	if !a.downloadBinarySHA(url, dest, nil, sha256FileBytes([]byte("payload"))) {
		t.Fatalf("mirror fallback after truncation should succeed:\n%s%s", outStr(a), errStr(a))
	}
	if data, _ := os.ReadFile(dest); string(data) != "payload" {
		t.Errorf("dest=%q, want payload from mirror", data)
	}
	if hits["github.com"] != 3 || hits["mirror.example.com"] != 1 {
		t.Errorf("hits=%v, want direct 3 truncated retries + mirror 1", hits)
	}
	if !strings.Contains(outStr(a), "改试镜像") {
		t.Errorf("mirror fallback notice missing:\n%s", outStr(a))
	}
}

// check 失败事务回滚的存量形态：已有安装的 config/token/
// last-args/订阅产物逐字节保留，不产生备份、不宣称成功。
// （新装形态已由 TestGenerateConfigCheckFailTransactional 覆盖。）
func TestFailInjectCheckFailPreservesExistingInstall(t *testing.T) {
	a := genFixture(t, false)
	a.ensureDirs()
	old := map[string]string{
		a.configFile():         "{\"old\":true}\n",
		a.subscribeTokenFile(): "oldtoken0123456789abcdef01234567",
		a.lastArgsFile():       "ARGO='false'\n",
		a.subTxtFile():         "vless://old-link\n",
		a.subB64File():         "b2xk\n",
		a.clientConfigFile():   "{\"outbounds\":[\"old\"]}\n",
	}
	for p, c := range old {
		writeFile(t, p, c)
	}
	if code := expectExitCode(t, func() { a.generateConfig() }); code != 1 {
		t.Fatalf("check fail exit=%d, want 1, out:\n%s%s", code, outStr(a), errStr(a))
	}
	for p, want := range old {
		if data, err := os.ReadFile(p); err != nil || string(data) != want {
			t.Errorf("%s changed on check failure: %q err=%v, want %q", p, data, err, want)
		}
	}
	if baks, _ := filepath.Glob(a.configFile() + ".bak.*"); len(baks) != 0 {
		t.Errorf("check failure must not create config backup: %v", baks)
	}
	if !strings.Contains(errStr(a), "校验失败") || !strings.Contains(errStr(a), "现有配置未改动") {
		t.Errorf("check-failure message missing:\n%s", errStr(a))
	}
	if a.genTmp != "" {
		if _, err := os.Stat(a.genTmp); !os.IsNotExist(err) {
			t.Error("genTmp with staged credentials must be cleaned on check failure")
		}
	}
}

// 启动 FATAL 回滚后重试仍失败：config 已回滚为旧值、退出 1
// 且明说回滚配置也启动失败（不假报已恢复运行）；无备份
// （新装）启动失败不回滚、坏配置原样保留待排查。
func TestFailInjectStartRollbackRetryAlsoFails(t *testing.T) {
	log := filepath.Join(t.TempDir(), "cmds.log")
	fakePATH(t, map[string]string{
		"systemctl":  "echo \"systemctl $@\" >> " + log + "; [ \"$1\" = is-active ] && exit 1; exit 0",
		"journalctl": "echo 'FATAL bad config'",
	})
	a := testApp(t)
	a.pkg = "apt" // 非 Alpine，走 systemd 分支
	a.ensureDirs()
	writeFile(t, a.configFile(), "BADCONFIG")
	bak := a.configFile() + ".bak.20270101000000"
	writeFile(t, bak, "GOODCONFIG")
	a.genBackup = bak
	if code := expectExitCode(t, a.startService); code != 1 {
		t.Fatalf("startService exit=%d, want 1", code)
	}
	if data, _ := os.ReadFile(a.configFile()); string(data) != "GOODCONFIG" {
		t.Errorf("config=%q, want GOODCONFIG (rolled back even though retry failed)", data)
	}
	all := outStr(a) + errStr(a)
	for _, want := range []string{"已全量回滚", "回滚配置也启动失败"} {
		if !strings.Contains(all, want) {
			t.Errorf("output missing %q:\n%s", want, all)
		}
	}
	if cmds, _ := os.ReadFile(log); strings.Count(string(cmds), "systemctl restart sing-box") != 2 {
		t.Errorf("restart should be attempted twice (new + rollback):\n%s", cmds)
	}

	// 无备份：不回滚、不删坏配置，退出码透传启动失败
	b := testApp(t)
	b.pkg = "apt"
	b.ensureDirs()
	writeFile(t, b.configFile(), "BADCONFIG")
	if code := expectExitCode(t, b.startService); code != 1 {
		t.Fatalf("no-backup startService exit=%d, want 1", code)
	}
	if data, _ := os.ReadFile(b.configFile()); string(data) != "BADCONFIG" {
		t.Errorf("config=%q, want BADCONFIG untouched without backup", data)
	}
	if strings.Contains(outStr(b)+errStr(b), "已全量回滚") {
		t.Errorf("must not claim rollback without backup:\n%s%s", outStr(b), errStr(b))
	}
}
