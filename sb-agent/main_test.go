package main

import (
	"bufio"
	"encoding/base64"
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

const badDomain = "bad-one.trycloudflare.com"
const goodDomain = "good-one.trycloudflare.com"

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

// 按 Host 动态订阅：域名/IPv6/IPv4 替换直连地址，trycloudflare 保持原样，ws 不变
func TestDynamicHostRender(t *testing.T) {
	old := cfg
	defer func() { cfg = old }()
	cfg.serverIP = "140.150.227.151"
	cfg.dynamicSub = true
	cfg.subscribe = true
	dir := t.TempDir()
	cfg.configDir = dir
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
		if !serveSubscribe(rec, req) {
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
	cfg.dynamicSub = false
	if txt = get("example.com", "/tok123/sub?format=txt", ""); txt != links {
		t.Fatalf("动态订阅关时应保持原样:\n%s", txt)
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
}

// 临时域名刷新：SNI/Host 换新域名，优选连接地址不变
func TestRefreshTempDomainPreferred(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
	link := "vless://uuid@openai.com:443?security=tls&sni=old-temp.trycloudflare.com&type=ws&host=old-temp.trycloudflare.com#n-ws\n"
	os.WriteFile(filepath.Join(dir, "sub/subscription.txt"), []byte(link), 0o600)
	os.WriteFile(filepath.Join(dir, ".argo-domain"), []byte("old-temp.trycloudflare.com"), 0o644)
	refreshTempDomainFiles(dir, "new-temp.trycloudflare.com")
	data, _ := os.ReadFile(filepath.Join(dir, "sub/subscription.txt"))
	if !strings.Contains(string(data), "@openai.com:443") ||
		!strings.Contains(string(data), "sni=new-temp.trycloudflare.com") ||
		strings.Contains(string(data), "old-temp") {
		t.Errorf("refresh wrong: %s", data)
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

func TestRenewCert200Checked(t *testing.T) {
	if _, err := os.Stat("/usr/bin/openssl"); err != nil {
		if !lookPath("openssl") {
			t.Skip("no openssl")
		}
	}
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "cert"), 0o755)
	os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
	// 1 天证书 -> 临期触发重签
	if !cmdOK("openssl", "req", "-x509", "-newkey", "rsa:2048",
		"-keyout", filepath.Join(dir, "cert/key.pem"),
		"-out", filepath.Join(dir, "cert/cert_200.pem"),
		"-days", "1", "-nodes", "-subj", "/CN=gateway.icloud.com",
		"-addext", "subjectAltName=DNS:gateway.icloud.com") {
		t.Skip("openssl cert gen failed")
	}
	oldPEM, _ := os.ReadFile(filepath.Join(dir, "cert/cert_200.pem"))
	os.WriteFile(filepath.Join(dir, "sub/subscription.txt"),
		[]byte("naive+https://u:p@1.2.3.4:2083?tls_certificate="+jqURI(string(oldPEM))+"#n\n"), 0o600)
	oldCfg, oldPending := cfg, certPending
	cfg.configDir = dir
	defer func() { cfg, certPending = oldCfg, oldPending }()
	// 重启 sing-box 在测试环境多半失败并保留 pending，renewed
	// 仍应为 true（错误不吞、由调度器重试）；此处只断言重签触发。
	if renewed, _ := renewCert200Checked(); !renewed {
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
	if renewed, _ := renewCert200Checked(); renewed {
		t.Error("fresh cert should not renew again")
	}
}
