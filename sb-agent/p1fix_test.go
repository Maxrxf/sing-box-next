package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// 设计审核 P1 五项回归：涓滴下载绝对上限、非 install 命令
// setting flag 拒绝、cert 链 error 化、genStaging 三表守卫、
// OpenRC 路径/时序缝解锁注册移除覆盖。

// 涓滴：持续有字节（不停滞）也不能无限拖，downloadMaxDuration
// 到期整试失败重试，3 试后返回 false 且总时长有界。
func TestP1DownloadTrickleAbsoluteTimeout(t *testing.T) {
	shortenDownloadSleep(t)
	oldMax, oldStall := downloadMaxDuration, downloadStallTimeout
	downloadMaxDuration, downloadStallTimeout = 300*time.Millisecond, 10*time.Second
	t.Cleanup(func() { downloadMaxDuration, downloadStallTimeout = oldMax, oldStall })
	hits := 0
	srv := newTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		fl, _ := w.(http.Flusher)
		for i := 0; i < 100; i++ { // 每 50ms 1 字节：永不停滞，旧实现无限拖
			if _, err := w.Write([]byte("x")); err != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
			time.Sleep(50 * time.Millisecond)
		}
	}))
	a := testApp(t)
	dest := filepath.Join(t.TempDir(), "bin")
	start := time.Now()
	if a.httpDownload(srv.URL+"/trickle", dest) {
		t.Fatal("trickle download must fail at absolute duration cap")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("trickle took %v, want bounded by 3x maxDuration", elapsed)
	}
	if hits != 3 {
		t.Errorf("hits=%d, want 3 attempts", hits)
	}
}

// 非 install/generate/fast 命令带 setting flag 明确报错退出 1，
// 不再静默吞掉；install 带 flag 与 nodes --full 照常。
func TestP1SettingFlagRejectedOnNonInstallCmd(t *testing.T) {
	for _, args := range [][]string{
		{"-d", "--sni", "example.com"},
		{"-r", "--warp", "true"},
		{"update-agent", "--agent-url", "https://example.com/sb-agent-linux-{arch}"},
		{"-n", "--sni", "example.com"},
		{"setup", "--protocols", "bcd"},
		{"-u", "--fresh"},
	} {
		a := testApp(t)
		func() {
			defer func() {
				if e, ok := recover().(exitError); !ok || e.code != 1 {
					t.Errorf("%v: want exitError{1}", args)
				}
			}()
			a.parseArgs(args)
			t.Errorf("%v: parseArgs should reject setting flag", args)
		}()
		if !strings.Contains(errStr(a), "只对 install/generate-config 生效") {
			t.Errorf("%v: rejection message missing:\n%s", args, errStr(a))
		}
	}
	a := testApp(t)
	if cmd, _ := a.parseArgs([]string{"install", "--sni", "example.com"}); cmd != "install" || a.sni != "example.com" {
		t.Errorf("install --sni broken: cmd=%s sni=%s", cmd, a.sni)
	}
	b := testApp(t)
	if cmd, _ := b.parseArgs([]string{"-n", "--full"}); cmd != "nodes" || !b.nodesFull {
		t.Errorf("nodes --full broken: cmd=%s full=%v", cmd, b.nodesFull)
	}
}

// cert 链 error 化：ensureCert200At 失败返回 certError 不 panic/
// 不退出（守护可重试），成功路径与 CLI wrapper 一致。
func TestP1EnsureCert200AtErrorNotFatal(t *testing.T) {
	a := testApp(t)
	a.ensureDirs()
	// 无私钥：error 返回而非 exitError 冒泡
	if _, err := ensureCert200At(a.paths, "gateway.icloud.com", io.Discard); err == nil {
		t.Fatal("missing key must return error")
	} else if ce, ok := err.(*certError); !ok || !strings.Contains(ce.what, "私钥") {
		t.Errorf("want certError about key, got %T %v", err, err)
	}
	// 非法 SNI 同样 error
	if _, err := ensureCert200At(a.paths, "bad sni!", io.Discard); err == nil {
		t.Fatal("bad SNI must return error")
	}
	// 有主证书后成功且可复用
	a.ensureCert()
	p, err := ensureCert200At(a.paths, a.sni, io.Discard)
	if err != nil || p != a.cert200File() {
		t.Fatalf("ensureCert200At = %q, %v", p, err)
	}
	if !cert200Reusable(p, a.keyFile(), strOr(a.sni, defaultSNI)) {
		t.Error("cert200 from At variant must be reusable")
	}
}

// genStaging 三表守卫：seed⊆commit⊆snap、无重复、snap 与
// paths.go 方法一一对应。新增状态文件漏表在此变红。
func TestGenStagingTablesConsistent(t *testing.T) {
	commit := make([]string, len(commitStagedFiles))
	for i, f := range commitStagedFiles {
		commit[i] = f.rel
	}
	for name, table := range map[string][]string{
		"seed": seedStagingRels, "commit": commit, "snap": snapRels,
	} {
		seen := map[string]bool{}
		for _, rel := range table {
			if seen[rel] {
				t.Errorf("%s table duplicate %q", name, rel)
			}
			seen[rel] = true
		}
	}
	for _, rel := range seedStagingRels {
		if !slices.Contains(commit, rel) {
			t.Errorf("seed %q not in commit table (seeded but never committed)", rel)
		}
	}
	for _, rel := range commit {
		if !slices.Contains(snapRels, rel) {
			t.Errorf("commit %q not in snap table (rollback half-new)", rel)
		}
	}
	// token/secret 内存落盘不在 commit 表，但必须在 snap 表
	for _, rel := range []string{".subscribe-token", ".stats-secret"} {
		if !slices.Contains(snapRels, rel) {
			t.Errorf("snap table missing %q", rel)
		}
	}
	a := testApp(t)
	want := []string{
		a.configFile(), a.lastArgsFile(), a.subTxtFile(), a.subB64File(),
		a.subInfoFile(), a.clientConfigFile(), a.certFile(), a.keyFile(),
		a.cert200File(), a.tunnelJSONFile(), a.tunnelYMLFile(),
		a.argoTokenFile(), a.argoDomainFile(), a.warpFile(),
		a.clientTemplateCacheFile(), a.clientTemplateSourceFile(),
		a.subscribeTokenFile(), a.statsSecretFile(),
		a.argoTempDomainFile(), a.argoSubTempDomainFile(),
	}
	if len(snapRels) != len(want) {
		t.Fatalf("snapRels len=%d, want %d", len(snapRels), len(want))
	}
	for i, rel := range snapRels {
		if a.join(rel) != want[i] {
			t.Errorf("snapRels[%d]=%q -> %s, want %s (paths.go drift)", i, rel, a.join(rel), want[i])
		}
	}
}

// OpenRC 缝：openrcRunPath 指向假文件后 hasOpenRC/ensureOpenRC/
// registerServiceEnv(OpenRC 轨)/openrcRemove 全可沙盒覆盖。
func TestP1OpenRCSeamsRegisterRemove(t *testing.T) {
	oldRun, oldPoll, oldStart := openrcRunPath, svcPollInterval, svcStartWait
	svcPollInterval, svcStartWait = time.Millisecond, time.Millisecond
	t.Cleanup(func() { openrcRunPath, svcPollInterval, svcStartWait = oldRun, oldPoll, oldStart })

	dir := t.TempDir()
	running, runlevel := filepath.Join(dir, "running"), filepath.Join(dir, "runlevel")
	log := filepath.Join(dir, "cmds.log")
	fakePATH(t, map[string]string{
		"rc-service": `echo "rc-service $@ $2" >> ` + log + `
case "$2" in
--list) echo openrc ;;
status) [ -f ` + running + ` ] ;;
start) : > ` + running + ` ;;
stop) /bin/rm -f ` + running + ` ;;
esac`,
		"rc-update": `echo "rc-update $@" >> ` + log + `
case "$1" in
show) [ -f ` + runlevel + ` ] && echo 'sing-box | default' ;;
add) : > ` + runlevel + ` ;;
del) /bin/rm -f ` + runlevel + ` ;;
esac`,
	})
	a := feedApp(t, "")
	a.pkg = "apk"                             // Alpine 轨
	a.agentResolved, a.agentMode = true, true // 不触发 agent 下载判定
	openrcRunPath = filepath.Join(dir, "openrc-run")
	if a.hasOpenRC() {
		t.Fatal("hasOpenRC true without openrc-run file")
	}
	writeFile(t, openrcRunPath, "#!/bin/sh\n")
	os.Chmod(openrcRunPath, 0o755)
	if !a.hasOpenRC() {
		t.Fatal("hasOpenRC false with fake openrc-run + PATH fakes")
	}
	a.ensureOpenRC() // 已启动（--list 含 openrc）不 fatal
	if !a.registerServiceEnv("sing-box", "sing-box", "/bin/true run", "") {
		t.Fatalf("registerServiceEnv OpenRC failed:\n%s", outStr(a))
	}
	def := filepath.Join(a.initdDir, "sing-box")
	if data, err := os.ReadFile(def); err != nil || !strings.Contains(string(data), "openrc-run") {
		t.Errorf("openrc definition missing/wrong: %v\n%s", err, data)
	}
	if _, err := os.Stat(runlevel); err != nil {
		t.Error("register must add to runlevel")
	}
	// 启动后移除：stop+del+删定义全走通
	writeFile(t, running, "1")
	if !a.openrcRemove("sing-box") {
		t.Errorf("openrcRemove failed:\n%s", outStr(a))
	}
	if _, err := os.Stat(def); !os.IsNotExist(err) {
		t.Error("definition should be removed")
	}
	if _, err := os.Stat(runlevel); !os.IsNotExist(err) {
		t.Error("runlevel registration should be removed")
	}
}
