package main

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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
