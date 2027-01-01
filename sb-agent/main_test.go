package main

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
