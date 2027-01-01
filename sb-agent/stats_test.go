package main

import (
	"fmt"
	"net"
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
