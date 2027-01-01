package main

// audit3（v7.18 main/generate/gen/gen2 复审修复）回归测试：
// metrics/统计属主精确判定 fail-closed、限流写 deadline 与 ws
// 并发上限、generate 暂存事务提交与落盘 state 锁、原子写无
// 可预测 tmp、临时域名刷新清扫残留旧域名。

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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

type deadlineRecorder struct {
	http.ResponseWriter
	deadline time.Time
}

func (d *deadlineRecorder) SetWriteDeadline(t time.Time) error {
	d.deadline = t
	return nil
}

func TestDispatchWriteDeadlineAndWSCap(t *testing.T) {
	oldCfg, oldLim, oldTimeout := cfg, dispatchLimiter, dispatchWriteTimeout
	oldPath, oldAt := wsPathCached, wsPathAt
	defer func() {
		cfg, dispatchLimiter, dispatchWriteTimeout = oldCfg, oldLim, oldTimeout
		wsPathCached, wsPathAt = oldPath, oldAt
	}()
	dispatchLimiter = newRateLimiter(60, 30)
	dispatchWriteTimeout = 5 * time.Second

	// 非 ws 路径设写 deadline（慢读不长期占 dispatchSem）
	cfg.wsProxy = false
	cfg.subscribe = false
	rec := &deadlineRecorder{ResponseWriter: httptest.NewRecorder()}
	before := time.Now()
	dispatchHandler(rec, httptest.NewRequest(http.MethodGet, "http://placeholder/x", nil))
	if rec.deadline.Before(before.Add(4*time.Second)) ||
		rec.deadline.After(time.Now().Add(6*time.Second)) {
		t.Errorf("write deadline = %v, want ~now+5s", rec.deadline)
	}

	// ws 并发上限：槽占满时新 ws 连接 503，不进代理
	cfg.wsProxy = true
	wsPathMu.Lock()
	wsPathCached, wsPathAt = "/abc123-vless", time.Now()
	wsPathMu.Unlock()
	for len(wsSem) < cap(wsSem) {
		wsSem <- struct{}{}
	}
	defer func() {
		for len(wsSem) > 0 {
			<-wsSem
		}
	}()
	rec2 := httptest.NewRecorder()
	dispatchHandler(rec2, httptest.NewRequest(http.MethodGet, "http://placeholder/abc123-vless", nil))
	if rec2.Code != http.StatusServiceUnavailable {
		t.Errorf("ws over cap code = %d, want 503", rec2.Code)
	}
}

func TestWriteFileAtomic600NoPredictableTmp(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "secret")
	victim := filepath.Join(dir, "victim")
	os.WriteFile(victim, []byte("keep"), 0o600)
	// 预置旧式可预测 tmp symlink，写入不能被重定向到 victim
	planted := fmt.Sprintf("%s.tmp.%d", dst, os.Getpid())
	if err := os.Symlink(victim, planted); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if !writeFileAtomic600(dst, []byte("data")) {
		t.Fatal("writeFileAtomic600 failed")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Errorf("victim overwritten via predictable tmp: %q", b)
	}
	if b, _ := os.ReadFile(dst); string(b) != "data" {
		t.Errorf("dst = %q", b)
	}
	if info, err := os.Stat(dst); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("dst perm = %v err=%v", info.Mode().Perm(), err)
	}
	os.Remove(planted)
	if left, _ := filepath.Glob(dst + ".tmp.*"); len(left) != 0 {
		t.Errorf("tmp leftovers: %v", left)
	}
}

func TestRefreshTempDomainSweepsStale(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
	// .argo-domain 缺失、产物里残留旧临时域名：刷新必须清扫，
	// 不能只换占位符后报成功（watcher 不会再重试）
	os.WriteFile(filepath.Join(dir, "sub/subscription.txt"),
		[]byte("vless://u@old-one.trycloudflare.com:443#ws\nhttps://old-one.trycloudflare.com/tok/sub\n"), 0o600)
	if err := refreshTempDomainFiles(dir, "new-one.trycloudflare.com"); err != nil {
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

func TestCommitStagedLocked(t *testing.T) {
	a := testApp(t)
	a.ensureDirs()
	stage := t.TempDir()
	// 暂存新证书/私钥、tunnel.yml（含暂存路径）、无 .argo-token
	// 与模板缓存（切模式/作废 => 真实文件应被删）
	os.MkdirAll(filepath.Join(stage, "cert"), 0o700)
	os.WriteFile(filepath.Join(stage, "cert/key.pem"), []byte("NEWKEY"), 0o600)
	os.WriteFile(filepath.Join(stage, "cert/cert.pem"), []byte("NEWCERT"), 0o644)
	os.WriteFile(filepath.Join(stage, "tunnel.yml"),
		[]byte("credentials-file: "+stage+"/tunnel.json\n"), 0o644)
	os.WriteFile(filepath.Join(a.configDir, "cert/key.pem"), []byte("OLDKEY"), 0o600)
	os.WriteFile(filepath.Join(a.configDir, ".argo-token"), []byte("OLDTOKEN"), 0o600)
	os.WriteFile(filepath.Join(a.configDir, "conf/client-template.json"), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(a.configDir, ".client-template-source"), []byte("x"), 0o600)
	a.subscribeToken = "newsubtoken"
	a.stats, a.statsSecret = "true", "newstatssecret"

	if err := a.commitStagedLocked(&genStaging{app: a, stageDir: stage}); err != nil {
		t.Fatal(err)
	}
	for rel, want := range map[string]string{
		"cert/key.pem":     "NEWKEY",
		"cert/cert.pem":    "NEWCERT",
		".subscribe-token": "newsubtoken",
		".stats-secret":    "newstatssecret",
	} {
		if b, err := os.ReadFile(filepath.Join(a.configDir, rel)); err != nil || string(b) != want {
			t.Errorf("%s = %q err=%v, want %q", rel, b, err, want)
		}
	}
	yml, _ := os.ReadFile(filepath.Join(a.configDir, "tunnel.yml"))
	if strings.Contains(string(yml), stage) ||
		!strings.Contains(string(yml), a.configDir+"/tunnel.json") {
		t.Errorf("tunnel.yml stage path not rewritten: %s", yml)
	}
	for _, rel := range []string{".argo-token", "conf/client-template.json", ".client-template-source"} {
		if _, err := os.Stat(filepath.Join(a.configDir, rel)); !os.IsNotExist(err) {
			t.Errorf("%s should be removed on commit, stat err=%v", rel, err)
		}
	}
	if info, err := os.Stat(filepath.Join(a.configDir, "cert/key.pem")); err != nil ||
		info.Mode().Perm() != 0o600 {
		t.Errorf("key perm = %v err=%v", info.Mode().Perm(), err)
	}
}

// writeGeneratedOutputs 落盘段持 state 锁：外部持锁时不落盘，
// 释放后才完成（与守护 watcher/cert 同步互斥）。
func TestWriteGeneratedOutputsHoldsStateLock(t *testing.T) {
	a := testApp(t)
	a.ensureDirs()
	bin := filepath.Join(a.configDir, "fake-sing-box")
	os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	a.binPath = bin
	a.genTmp = t.TempDir()
	for name, content := range map[string]string{
		"config.json": `{"inbounds":[]}`, "links.txt": "vless://x\n",
		"subscription.b64": "eA==\n", "info.txt": "info\n",
		"sing-box.json": `{"outbounds":[]}`,
	} {
		os.WriteFile(filepath.Join(a.genTmp, name), []byte(content), 0o600)
	}
	os.WriteFile(a.configFile(), []byte("OLDCONFIG"), 0o600)
	a.protosArr = []string{"vless-ws-tls"}
	a.effPorts = []int{2096}
	a.wsEnabled = false
	a.subscribe = "true"

	lock, err := tryFlockFile(filepath.Join(a.configDir, stateLockName), 0)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		a.writeGeneratedOutputs()
		close(done)
	}()
	time.Sleep(300 * time.Millisecond)
	if b, _ := os.ReadFile(a.configFile()); string(b) != "OLDCONFIG" {
		t.Errorf("config installed while state lock held: %s", b)
	}
	unlockFlock(lock)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("writeGeneratedOutputs did not finish after lock release")
	}
	if b, _ := os.ReadFile(a.configFile()); !strings.Contains(string(b), "inbounds") {
		t.Errorf("config not installed after lock release: %s", b)
	}
}
