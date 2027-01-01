package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 中危：https->http 降级重定向被拒
func TestSecureHTTPClientRejectsDowngrade(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:9/evil", http.StatusFound)
	}))
	defer srv.Close()
	client := secureHTTPClient(5 * time.Second)
	client.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	if _, err := client.Get(srv.URL); err == nil {
		t.Error("https->http downgrade redirect should be rejected")
	} else if !strings.Contains(err.Error(), "降级") {
		t.Errorf("unexpected error: %v", err)
	}
}

// CONFIG_DIR 规范化黑名单
func TestConfigDirSafe(t *testing.T) {
	for _, bad := range []string{"", "relative/path", ".", "/", "/etc", "/usr/local", "/tmp", "/sing-box", "/etc/../etc",
		"/etc/sing box", "/etc/sing'box", `/etc/sing"box`, "/etc/$sing-box", "/etc/%n", "/etc/sing`box", `/etc/sing\box`} {
		if configDirSafe(bad) {
			t.Errorf("configDirSafe(%q) = true, want false", bad)
		}
	}
	for _, good := range []string{"/etc/sing-box", "/opt/sing-box", "/var/lib/sing-box"} {
		if !configDirSafe(good) {
			t.Errorf("configDirSafe(%q) = false, want true", good)
		}
	}
}

// 原子写：内容/权限正确，覆盖运行中文件走 rename
func TestWriteFileAtomicSys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "f.txt")
	if err := writeFileAtomicSys(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	st, _ := os.Stat(path)
	if string(data) != "hello" || st.Mode().Perm() != 0o600 {
		t.Errorf("data=%q perm=%o", data, st.Mode().Perm())
	}
	if err := writeFileAtomicSys(path, []byte("world!"), 0o644); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(path)
	st, _ = os.Stat(path)
	if string(data) != "world!" || st.Mode().Perm() != 0o644 {
		t.Errorf("after rewrite data=%q perm=%o", data, st.Mode().Perm())
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("tmp leftovers: %v", entries)
	}
}
