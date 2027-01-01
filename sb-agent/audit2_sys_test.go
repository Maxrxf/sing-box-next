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

// H2 fail-closed：无哈希/坏哈希拒绝下载，dest 不落盘
func TestDownloadBinarySHAFailClosedNoHash(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("payload"))
	}))
	defer srv.Close()
	a := &app{out: &strings.Builder{}, errOut: &strings.Builder{}, logFile: os.DevNull}
	dest := filepath.Join(t.TempDir(), "bin")
	for _, sha := range []string{"", "xyz", strings.Repeat("g", 64)} {
		if a.downloadBinarySHA(srv.URL+"/bin", dest, nil, sha) {
			t.Errorf("sha=%q should fail-closed", sha)
		}
		if _, err := os.Stat(dest); err == nil {
			t.Errorf("dest should not exist after fail-closed sha=%q", sha)
		}
	}
	if a.downloadBinary(srv.URL+"/bin", dest, nil) {
		t.Error("downloadBinary without hash should fail-closed")
	}
}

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
	for _, bad := range []string{"", "relative/path", ".", "/", "/etc", "/usr/local", "/tmp", "/sing-box", "/etc/../etc"} {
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

// cloudflared 所有模式 --no-autoupdate（服务定义层注入）
func TestEnsureNoAutoupdate(t *testing.T) {
	for _, cmd := range []string{
		"/etc/sing-box/cloudflared tunnel --edge-ip-version auto run",
		"/etc/sing-box/cloudflared tunnel --config /etc/sing-box/tunnel.yml run",
	} {
		if got := ensureNoAutoupdate(cmd); !strings.Contains(got, "tunnel --no-autoupdate ") {
			t.Errorf("ensureNoAutoupdate(%q) = %q", cmd, got)
		}
		oc := openrcDefinition("argo", "Argo", cmd, "/etc/sing-box")
		if !strings.Contains(oc, "--no-autoupdate") {
			t.Errorf("openrc missing --no-autoupdate:\n%s", oc)
		}
		unit := systemdDefinition("argo", cmd, "/etc/sing-box")
		if !strings.Contains(unit, "--no-autoupdate") {
			t.Errorf("systemd missing --no-autoupdate:\n%s", unit)
		}
	}
	already := "/bin/cloudflared tunnel --no-autoupdate run"
	if got := ensureNoAutoupdate(already); got != already {
		t.Errorf("double inject: %q", got)
	}
	if got := ensureNoAutoupdate("/usr/local/bin/sing-box run -c /x"); strings.Contains(got, "no-autoupdate") {
		t.Errorf("sing-box cmd polluted: %q", got)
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

// 自动更新 fail-closed：仓库无 SHA256SUMS 时拒绝更新；有且匹配时更新成功
func TestUpdateAgentCoreSHA256SUMSFailClosed(t *testing.T) {
	arch := agentArch()
	if arch == "" {
		t.Skip("unsupported arch")
	}
	binBody := "#!/bin/sh\necho 'sb-agent v9.9.9'\n"
	sha := sha256FileBytes([]byte(binBody))
	mkSrv := func(withSums bool) *httptest.Server {
		mux := http.NewServeMux()
		mux.HandleFunc("/VERSION", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("v99.0 sb-agent v9.9.9\n"))
		})
		mux.HandleFunc("/sb-agent-linux-"+arch, func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(binBody))
		})
		if withSums {
			mux.HandleFunc("/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte(sha + "  sb-agent-linux-" + arch + "\n"))
			})
		}
		return httptest.NewServer(mux)
	}
	t.Setenv("SB_GH_MIRROR", "none")

	dir := t.TempDir()
	srv := mkSrv(false)
	defer srv.Close()
	if updated, msg := updateAgentCore(srv.URL+"/sb-agent-linux-{arch}", dir); updated {
		t.Errorf("no SHA256SUMS should fail-closed, got updated: %s", msg)
	}
	if _, err := os.Stat(filepath.Join(dir, "sb-agent")); err == nil {
		t.Error("dest should not exist after fail-closed update")
	}

	srv2 := mkSrv(true)
	defer srv2.Close()
	updated, msg := updateAgentCore(srv2.URL+"/sb-agent-linux-{arch}", dir)
	if !updated {
		t.Fatalf("with SHA256SUMS should update: %s", msg)
	}
	if out := cmdOut(filepath.Join(dir, "sb-agent"), "--version"); !strings.Contains(out, "v9.9.9") {
		t.Errorf("updated binary version = %q", out)
	}
}

// H5：openssl 失败被 runOpenssl 带回错误（不吞错）
func TestRunOpensslErrorSurfaced(t *testing.T) {
	if !lookPath("openssl") {
		t.Skip("no openssl")
	}
	if err := runOpenssl("req", "-x509", "-newkey", "rsa:2048",
		"-keyout", "/nonexistent-dir-xyz/key.pem", "-out", "/nonexistent-dir-xyz/cert.pem",
		"-days", "1", "-nodes", "-subj", "/CN=example.com"); err == nil {
		t.Error("openssl to bad path should error")
	}
}

// H5：ensureCert 生成配对证书；key 被换成不配对时重生成恢复配对
func TestEnsureCertPairing(t *testing.T) {
	if !lookPath("openssl") {
		t.Skip("no openssl")
	}
	dir := t.TempDir()
	a := &app{out: &strings.Builder{}, errOut: &strings.Builder{}, logFile: os.DevNull, configDir: dir}
	cert, key := a.ensureCert()
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		t.Fatalf("generated pair mismatch: %v", err)
	}
	cert200 := a.ensureCert200()
	if _, err := tls.LoadX509KeyPair(cert200, key); err != nil {
		t.Fatalf("cert200 pair mismatch: %v", err)
	}
	// 弄坏 key（换另一把）-> ensureCert 应重生成并恢复配对
	other := filepath.Join(dir, "other-key.pem")
	if err := runOpenssl("genrsa", "-out", other, "2048"); err != nil {
		t.Skipf("genrsa: %v", err)
	}
	data, _ := os.ReadFile(other)
	os.WriteFile(key, data, 0o600)
	cert, key = a.ensureCert()
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		t.Fatalf("after repair pair mismatch: %v", err)
	}
}
