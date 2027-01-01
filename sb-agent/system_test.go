package main

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// H2 fail-closed：无哈希/坏哈希拒绝下载，dest 不落盘；http 源
// 即使哈希正确也拒绝（https-only）；https+正确哈希成功。
func TestDownloadBinarySHAFailClosedNoHash(t *testing.T) {
	srv := newTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("payload"))
	}))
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
	goodSHA := sha256FileBytes([]byte("payload"))
	if a.downloadBinarySHA("http://127.0.0.1:9/bin", dest, nil, goodSHA) {
		t.Error("http download should be rejected even with valid sha")
	}
	if !a.downloadBinarySHA(srv.URL+"/bin", dest, nil, goodSHA) {
		t.Error("https download with valid sha should succeed")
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

// cloudflared 所有模式 --no-autoupdate（服务定义层注入）
func TestEnsureNoAutoupdate(t *testing.T) {
	for _, cmd := range []string{
		"/etc/sing-box/cloudflared tunnel --edge-ip-version auto run",
		"/etc/sing-box/cloudflared tunnel --config /etc/sing-box/tunnel.yml run",
	} {
		if got := ensureNoAutoupdate(cmd); !strings.Contains(got, "tunnel --no-autoupdate ") {
			t.Errorf("ensureNoAutoupdate(%q) = %q", cmd, got)
		}
		oc := openrcDefinitionEnv("argo", "Argo", cmd, "/etc/sing-box", "")
		if !strings.Contains(oc, "--no-autoupdate") {
			t.Errorf("openrc missing --no-autoupdate:\n%s", oc)
		}
		unit := systemdDefinitionEnv("argo", cmd, "/etc/sing-box", "")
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
		return newTLSTestServer(t, mux)
	}
	t.Setenv("SB_GH_MIRROR", "none")

	dir := t.TempDir()
	srv := mkSrv(false)
	if updated, msg := updateAgentCore(srv.URL+"/sb-agent-linux-{arch}", dir); updated {
		t.Errorf("no SHA256SUMS should fail-closed, got updated: %s", msg)
	}
	if _, err := os.Stat(filepath.Join(dir, "sb-agent")); err == nil {
		t.Error("dest should not exist after fail-closed update")
	}

	srv2 := mkSrv(true)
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

// svc argv 引用：带空格的值只能成为单个参数，无法注入守护 flag
func TestSvcArgQuotingNoFlagInjection(t *testing.T) {
	cmd := "/etc/sing-box/sb-agent --config-dir /etc/sing-box " +
		svcQuoteArg("--server-ip=1.2.3.4 --auto-update=true") + " --watch=true"
	argv := splitSvcCmd(cmd)
	if len(argv) != 5 || argv[3] != "--server-ip=1.2.3.4 --auto-update=true" {
		t.Fatalf("argv split wrong: %q", argv)
	}
	unit := systemdDefinitionEnv("agent", cmd, "/etc/sing-box", "")
	if !strings.Contains(unit, `ExecStart=/etc/sing-box/sb-agent --config-dir /etc/sing-box "--server-ip=1.2.3.4 --auto-update=true" --watch=true`) {
		t.Errorf("systemd ExecStart not quoted as single arg:\n%s", unit)
	}
	oc := openrcDefinitionEnv("agent", "sb-agent 守护进程", cmd, "/etc/sing-box", "")
	if !strings.Contains(oc, `command_args="--config-dir /etc/sing-box '--server-ip=1.2.3.4 --auto-update=true' --watch=true"`) {
		t.Errorf("openrc command_args not quoted as single arg:\n%s", oc)
	}
	// systemd %/$ 转义（specifier/变量展开不得生效）
	unit = systemdDefinitionEnv("agent", "/bin/agent "+svcQuoteArg("--x=%n$HOME"), "/etc/sing-box", "")
	if !strings.Contains(unit, "--x=%%n$$HOME") {
		t.Errorf("systemd %%/$ not escaped:\n%s", unit)
	}
	// 单引号往返
	if got := splitSvcCmd(svcQuoteArg("a'b c")); len(got) != 1 || got[0] != "a'b c" {
		t.Errorf("quote roundtrip: %q", got)
	}
}

// 空 digest 不缓存：API 限流（403）后同进程重试能取到
func TestGithubAssetDigestEmptyNotCached(t *testing.T) {
	sha := strings.Repeat("a", 64)
	calls := 0
	srv := newTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusForbidden) // 模拟 API 限流
			return
		}
		fmt.Fprintf(w, `{"assets":[{"name":"asset.tar.gz","digest":"sha256:%s"}]}`, sha)
	}))
	oldBase := githubAPIBase
	githubAPIBase = srv.URL
	t.Cleanup(func() {
		githubAPIBase = oldBase
		assetDigestCacheMu.Lock()
		delete(assetDigestCache, "o/r@v1/asset.tar.gz")
		assetDigestCacheMu.Unlock()
	})
	if got := githubAssetDigest("o/r", "v1", "asset.tar.gz"); got != "" {
		t.Fatalf("rate-limited digest = %q, want empty", got)
	}
	if got := githubAssetDigest("o/r", "v1", "asset.tar.gz"); got != sha {
		t.Fatalf("retry digest = %q, want %q (empty must not be cached)", got, sha)
	}
	if calls != 2 {
		t.Fatalf("api calls = %d, want 2", calls)
	}
}

// applyTempDomain 写失败不报假成功、不更新 argoDomainEff
func TestApplyTempDomainFailureNotFakeSuccess(t *testing.T) {
	dir := t.TempDir()
	a := &app{out: &strings.Builder{}, errOut: &strings.Builder{}, logFile: os.DevNull, configDir: dir}
	// sub/subscription.txt 做成目录 -> 刷新读文件失败
	if err := os.MkdirAll(filepath.Join(dir, "sub/subscription.txt"), 0o755); err != nil {
		t.Fatal(err)
	}
	if a.applyTempDomain("abc-def.trycloudflare.com") {
		t.Error("applyTempDomain should fail when sub files unwritable")
	}
	if a.argoDomainEff != "" {
		t.Errorf("argoDomainEff = %q, want unchanged empty", a.argoDomainEff)
	}
	os.RemoveAll(filepath.Join(dir, "sub"))
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "sub/subscription.txt"), []byte("x TRY_CLOUDFLARE_SUB y"), 0o600)
	if !a.applyTempDomain("abc-def.trycloudflare.com") {
		t.Error("applyTempDomain should succeed with writable sub")
	}
	if a.argoDomainEff != "abc-def.trycloudflare.com" {
		t.Errorf("argoDomainEff = %q", a.argoDomainEff)
	}
}

// 隐式候选信任：uid=0 且组/其他不可写才可信
func TestImplicitCandidateTrusted(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sb-agent")
	os.WriteFile(p, []byte("x"), 0o755)
	st, _ := os.Stat(p)
	uid, ok := fileOwnerUID(st)
	if !ok {
		t.Skip("no Stat_t")
	}
	if got, want := implicitCandidateTrusted(st), uid == 0; got != want {
		t.Errorf("755 uid=%d trusted=%v want %v", uid, got, want)
	}
	os.Chmod(p, 0o775)
	st, _ = os.Stat(p)
	if implicitCandidateTrusted(st) {
		t.Error("group-writable candidate must not be trusted")
	}
	os.Chmod(p, 0o777)
	st, _ = os.Stat(p)
	if implicitCandidateTrusted(st) {
		t.Error("world-writable candidate must not be trusted")
	}
}

// cert200 守护复用判据：ensureCert200 产物可复用，多 SAN 不可
func TestCert200Reusable(t *testing.T) {
	if !lookPath("openssl") {
		t.Skip("no openssl")
	}
	dir := t.TempDir()
	a := &app{out: &strings.Builder{}, errOut: &strings.Builder{}, logFile: os.DevNull, configDir: dir}
	_, key := a.ensureCert()
	cert200 := a.ensureCert200()
	sni := a.certSNI()
	if !cert200Reusable(cert200, key, sni) {
		t.Error("ensureCert200 output should be daemon-reusable")
	}
	if cert200Reusable(cert200, key, "other.example.com") {
		t.Error("wrong SNI should not be reusable")
	}
	// 多 SAN（守护重签取 SAN[0] 会签错域名）-> 不可复用，ensure 重签修复
	multi := filepath.Join(dir, "multi.pem")
	if err := runOpenssl("req", "-x509", "-new", "-key", key, "-out", multi,
		"-days", "200", "-nodes", "-subj", "/CN="+sni,
		"-addext", "subjectAltName=DNS:other.example.com,DNS:"+sni); err != nil {
		t.Skipf("openssl multi SAN: %v", err)
	}
	if cert200Reusable(multi, key, sni) {
		t.Error("multi-SAN cert200 should not be reusable")
	}
	data, _ := os.ReadFile(multi)
	os.WriteFile(cert200, data, 0o644)
	a.ensureCert200()
	if !cert200Reusable(cert200, key, sni) {
		t.Error("ensureCert200 should repair multi-SAN cert")
	}
}

func TestDownloadBinarySHAMismatchRejected(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("payload"))
	}))
	defer srv.Close()
	testTransportOverride = srv.Client().Transport
	defer func() { testTransportOverride = nil }()
	a := &app{out: &strings.Builder{}, errOut: &strings.Builder{}, logFile: os.DevNull}
	dest := filepath.Join(t.TempDir(), "bin")
	good := sha256FileBytes([]byte("payload"))
	if a.downloadBinarySHA(srv.URL+"/bin", dest, nil, strings.Repeat("0", 64)) {
		t.Error("hash mismatch should be rejected")
	}
	if _, err := os.Stat(dest); err == nil {
		t.Error("dest should not exist after mismatch")
	}
	if !a.downloadBinarySHA(srv.URL+"/bin", dest, nil, good) {
		t.Error("matching hash should succeed")
	}
}

func sha256FileBytes(b []byte) string {
	f, _ := os.CreateTemp("", "sha-*")
	f.Write(b)
	f.Close()
	defer os.Remove(f.Name())
	return sha256File(f.Name())
}
