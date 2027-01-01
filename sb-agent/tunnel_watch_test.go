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
)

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
