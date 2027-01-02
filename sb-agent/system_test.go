package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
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

// 证书 Go 原生生成：CN+唯一 SAN、总有效期恰 days 天、私钥解析
// 认 PKCS#1/PKCS#8/EC（存量 openssl key 可继续签 cert_200）。
func TestSelfSignedPEM(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := selfSignedPEM("gateway.icloud.com", key, 200)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pemBytes)
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject.CommonName != "gateway.icloud.com" ||
		len(c.DNSNames) != 1 || c.DNSNames[0] != "gateway.icloud.com" {
		t.Errorf("CN/SAN wrong: %q %v", c.Subject.CommonName, c.DNSNames)
	}
	if got := c.NotAfter.Sub(c.NotBefore); got != 200*24*time.Hour {
		t.Errorf("validity=%v want 200d", got)
	}
	if err := c.CheckSignatureFrom(c); err != nil {
		t.Errorf("self signature: %v", err)
	}
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if _, err := parsePrivateKeyPEM(pkcs1); err != nil {
		t.Errorf("pkcs1: %v", err)
	}
	pkcs8der, _ := x509.MarshalPKCS8PrivateKey(key)
	pkcs8 := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8der})
	if _, err := parsePrivateKeyPEM(pkcs8); err != nil {
		t.Errorf("pkcs8: %v", err)
	}
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDer, _ := x509.MarshalECPrivateKey(ecKey)
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDer})
	signer, err := parsePrivateKeyPEM(ecPEM)
	if err != nil {
		t.Fatalf("ec: %v", err)
	}
	if _, err := selfSignedPEM("example.com", signer, 1); err != nil {
		t.Errorf("ec sign: %v", err)
	}
	if _, err := parsePrivateKeyPEM([]byte("not pem")); err == nil {
		t.Error("garbage key should error")
	}
}

// H5：ensureCert 生成配对证书；key 被换成不配对时重生成恢复配对
func TestEnsureCertPairing(t *testing.T) {
	dir := t.TempDir()
	a := &app{runtimeState: runtimeState{out: &strings.Builder{}, errOut: &strings.Builder{}, logFile: os.DevNull}, paths: paths{configDir: dir}}
	cert, key := a.ensureCert()
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		t.Fatalf("generated pair mismatch: %v", err)
	}
	cert200 := a.ensureCert200()
	if _, err := tls.LoadX509KeyPair(cert200, key); err != nil {
		t.Fatalf("cert200 pair mismatch: %v", err)
	}
	// 弄坏 key（换另一把）-> ensureCert 应重生成并恢复配对
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(otherKey)})
	os.WriteFile(key, data, 0o600)
	cert, key = a.ensureCert()
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		t.Fatalf("after repair pair mismatch: %v", err)
	}
}

// cert200 守护复用判据：ensureCert200 产物可复用，多 SAN 不可
func TestCert200Reusable(t *testing.T) {
	dir := t.TempDir()
	a := &app{runtimeState: runtimeState{out: &strings.Builder{}, errOut: &strings.Builder{}, logFile: os.DevNull}, paths: paths{configDir: dir}}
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
	keyData, _ := os.ReadFile(key)
	signer, err := parsePrivateKeyPEM(keyData)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Minute).Truncate(time.Second)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: sni},
		DNSNames:     []string{"other.example.com", sni},
		NotBefore:    now, NotAfter: now.Add(200 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(multi, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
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

// applyTempDomain 写失败不报假成功、不更新 argoDomainEff
func TestApplyTempDomainFailureNotFakeSuccess(t *testing.T) {
	dir := t.TempDir()
	a := &app{runtimeState: runtimeState{out: &strings.Builder{}, errOut: &strings.Builder{}, logFile: os.DevNull}, paths: paths{configDir: dir}}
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

func TestSvcDefinitions(t *testing.T) {
	openrc := openrcDefinitionEnv("agent", "sb-agent 守护进程", "/etc/sing-box/sb-agent --config-dir /etc/sing-box --watch=true", "/etc/sing-box", "")
	for _, want := range []string{
		"#!/sbin/openrc-run", `name="sing-box-agent"`, `command="/etc/sing-box/sb-agent"`,
		`command_args="--config-dir /etc/sing-box --watch=true"`,
		`pidfile="/run/sing-box-agent.pid"`, `output_log="/etc/sing-box/log/agent.log"`,
	} {
		if !strings.Contains(openrc, want) {
			t.Errorf("openrc missing %q\n%s", want, openrc)
		}
	}
	// args 转义
	esc := openrcDefinitionEnv("argo", "Argo", `/bin/cloudflared run --token a"b$c`, "/etc/sing-box", "")
	if !strings.Contains(esc, `a\"b\$c`) {
		t.Errorf("openrc escape wrong:\n%s", esc)
	}
	unit := systemdDefinitionEnv("sing-box", "/usr/local/bin/sing-box run -c /etc/sing-box/conf/config.json", "/etc/sing-box", "")
	for _, want := range []string{
		"Description=sing-box service\nDocumentation=https://sing-box.sagernet.org/",
		"ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/conf/config.json",
		"ExecReload=/bin/kill -HUP $MAINPID", "LimitNOFILE=1000000",
		// ProtectSystem=strict 下 WARP cache.db（conf/cache.db）须可写
		"ProtectSystem=strict", "ReadWritePaths=/etc/sing-box",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit missing %q\n%s", want, unit)
		}
	}
	agent := systemdDefinitionEnv("agent", "/etc/sing-box/sb-agent --watch=true", "/etc/sing-box", "")
	if !strings.Contains(agent, "ReadWritePaths=/etc/sing-box") || !strings.Contains(agent, "After=network.target sing-box.service") {
		t.Errorf("agent unit wrong:\n%s", agent)
	}
	argo := systemdDefinitionEnv("argo-ws", "/bin/cloudflared tunnel run", "/etc/sing-box", "")
	if !strings.Contains(argo, "Description=Cloudflare Tunnel (argo-ws)") {
		t.Errorf("argo unit wrong:\n%s", argo)
	}
}

func TestServiceEnvAndRespawn(t *testing.T) {
	oc := openrcDefinitionEnv("argo", "Argo", "/etc/sing-box/cloudflared tunnel run", "/etc/sing-box", "/etc/sing-box/.argo-token")
	for _, want := range []string{`supervisor="supervise-daemon"`, "respawn_delay=5", ".argo-token", "set -a"} {
		if !strings.Contains(oc, want) {
			t.Errorf("openrc missing %q:\n%s", want, oc)
		}
	}
	if strings.Contains(oc, "--token") {
		t.Error("openrc must not contain token flag")
	}
	unit := systemdDefinitionEnv("argo", "/etc/sing-box/cloudflared tunnel run", "/etc/sing-box", "/etc/sing-box/.argo-token")
	if !strings.Contains(unit, "EnvironmentFile=/etc/sing-box/.argo-token") {
		t.Errorf("systemd missing EnvironmentFile:\n%s", unit)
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

func TestVersionCompare(t *testing.T) {
	if versionCompare("1.14.11", "1.15.0-alpha.1") >= 0 {
		t.Fatal("stable < prerelease-next wrong")
	}
	if versionCompare("1.15.0", "1.15.0-alpha.1") <= 0 {
		t.Fatal("release should > prerelease")
	}
	if maxVersion([]string{"1.14.9", "1.14.11", "1.14.10"}) != "1.14.11" {
		t.Fatal("maxVersion wrong")
	}
	// semver 预发布：数字标识数值比且 < 字母数字标识，传递链
	// 2 < 10 < 1a（旧实现跨类字典序非传递）；标识少者小；
	// 缺段补 0；构建元数据忽略；超 int64 数字段不溢出。
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.0.0-2", "1.0.0-10", -1},
		{"1.0.0-10", "1.0.0-1a", -1},
		{"1.0.0-1a", "1.0.0-2", 1},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"1.0.0-alpha.1", "1.0.0-alpha.beta", -1},
		{"1.0.0-alpha.beta", "1.0.0-beta", -1},
		{"1.0.0-beta", "1.0.0-beta.2", -1},
		{"1.0.0-beta.2", "1.0.0-beta.11", -1},
		{"1.0.0-beta.11", "1.0.0-rc.1", -1},
		{"1.0.0-rc.1", "1.0.0", -1},
		{"7.45", "7.45.0", 0},
		{"1.0.0+build", "1.0.0", 0},
		{"99999999999999999999.0.0", "100000000000000000000.0.0", -1},
	} {
		if got := versionCompare(c.a, c.b); got != c.want {
			t.Errorf("versionCompare(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
	for _, bad := range []string{"0]", "{}]", "[]}", "1 2", "{} {}"} {
		if _, err := parseOrdered([]byte(bad)); err == nil {
			t.Errorf("parseOrdered(%q) trailing accepted", bad)
		}
	}
}

// H2 fail-closed：无哈希/坏哈希拒绝下载，dest 不落盘；http 源
// 即使哈希正确也拒绝（https-only）；https+正确哈希成功。
func TestDownloadBinarySHAFailClosedNoHash(t *testing.T) {
	srv := newTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("payload"))
	}))
	a := &app{runtimeState: runtimeState{out: &strings.Builder{}, errOut: &strings.Builder{}, logFile: os.DevNull}}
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

func TestDownloadBinarySHAMismatchRejected(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("payload"))
	}))
	defer srv.Close()
	testTransportOverride = srv.Client().Transport
	defer func() { testTransportOverride = nil }()
	a := &app{runtimeState: runtimeState{out: &strings.Builder{}, errOut: &strings.Builder{}, logFile: os.DevNull}}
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
	if updated, msg := updateAgentCore(srv.URL+"/sb-agent-linux-{arch}", paths{configDir: dir}); updated {
		t.Errorf("no SHA256SUMS should fail-closed, got updated: %s", msg)
	}
	if _, err := os.Stat(filepath.Join(dir, "sb-agent")); err == nil {
		t.Error("dest should not exist after fail-closed update")
	}

	srv2 := mkSrv(true)
	updated, msg := updateAgentCore(srv2.URL+"/sb-agent-linux-{arch}", paths{configDir: dir})
	if !updated {
		t.Fatalf("with SHA256SUMS should update: %s", msg)
	}
	if out := cmdOut(filepath.Join(dir, "sb-agent"), "--version"); !strings.Contains(out, "v9.9.9") {
		t.Errorf("updated binary version = %q", out)
	}
}

func TestParseVersionFile(t *testing.T) {
	s, a := parseVersionFile("v7.6 sb-agent v2.0.3\n")
	if s != "7.6" || a != "v2.0.3" {
		t.Fatalf("got %q %q", s, a)
	}
	s, a = parseVersionFile("v7.6\n")
	if s != "7.6" || a != "" {
		t.Fatalf("got %q %q", s, a)
	}
}

func TestAgentVersionURL(t *testing.T) {
	os.Unsetenv("SB_AGENT_VERSION_URL")
	if got := agentVersionURL(defaultAgentURL); got != defaultVersionURL {
		t.Fatalf("got %q", got)
	}
	// 自定义源按同目录布局推导 VERSION，不拿上游版本校验自定义二进制
	if got := agentVersionURL("https://example.com/agent-{arch}"); got != "https://example.com/VERSION" {
		t.Fatalf("custom got %q", got)
	}
	if got := agentVersionURL("https://example.com/dir/agent-{arch}?x=1"); got != "https://example.com/dir/VERSION" {
		t.Fatalf("custom dir got %q", got)
	}
}

func TestValidateHTTPSURL(t *testing.T) {
	for _, good := range []string{
		"https://github.com/Maxrxf/sing-box-next/releases/latest/download/sb-agent-linux-{arch}",
		"https://example.com/agent-amd64",
	} {
		if err := validateHTTPSURL(good); err != nil {
			t.Errorf("validateHTTPSURL(%q) = %v, want nil", good, err)
		}
	}
	for _, bad := range []string{
		"", "http://example.com/agent-{arch}", "ftp://example.com/a",
		"https://user:pass@example.com/a", "https://example.com/a b",
		"https:///a", "example.com/a", "https://example.com/a#frag",
	} {
		if err := validateHTTPSURL(bad); err == nil {
			t.Errorf("validateHTTPSURL(%q) = nil, want error", bad)
		}
	}
}

func TestMirrorURLsHTTPSOnly(t *testing.T) {
	gh := "https://github.com/Maxrxf/sing-box-next/releases/latest/download/VERSION"
	t.Setenv("SB_GH_MIRROR", "http://mirror.example.com/")
	if urls := mirrorURLs(gh); len(urls) != 1 {
		t.Errorf("http mirror should be ignored, got %v", urls)
	}
	t.Setenv("SB_GH_MIRROR", "https://mirror.example.com/")
	urls := mirrorURLs(gh)
	if len(urls) != 2 || urls[1] != "https://mirror.example.com/"+gh {
		t.Errorf("https mirror not appended: %v", urls)
	}
	if urls := mirrorURLs("https://example.com/agent"); len(urls) != 1 {
		t.Errorf("non-github URL should not get mirror: %v", urls)
	}
	t.Setenv("SB_GH_MIRROR", "none")
	if urls := mirrorURLs(gh); len(urls) != 1 {
		t.Errorf("mirror none should disable: %v", urls)
	}
}

// 默认源走 GitHub Release assets：VERSION/SHA256SUMS 同目录推导
// 落在 releases/latest/download/ 下，与二进制同 release 发布。
func TestDefaultReleaseLayout(t *testing.T) {
	os.Unsetenv("SB_AGENT_VERSION_URL")
	if got := agentVersionURL(defaultAgentURL); got != "https://github.com/Maxrxf/sing-box-next/releases/latest/download/VERSION" {
		t.Fatalf("version URL got %q", got)
	}
	sums, entry, ok := agentSHAEntry(defaultAgentURL, "arm64")
	if !ok || sums != "https://github.com/Maxrxf/sing-box-next/releases/latest/download/SHA256SUMS" || entry != "sb-agent-linux-arm64" {
		t.Fatalf("sums got %q %q %v", sums, entry, ok)
	}
	if got := normalizeAgentURL(legacyDefaultAgentURL); got != defaultAgentURL {
		t.Fatalf("legacy default not migrated: %q", got)
	}
	if got := normalizeAgentURL("https://example.com/agent-{arch}"); got != "https://example.com/agent-{arch}" {
		t.Fatalf("custom URL must stay: %q", got)
	}
	t.Setenv("SB_GH_MIRROR", "https://mirror.example.com/")
	urls := mirrorURLs("https://github.com/Maxrxf/sing-box-next/releases/latest/download/sb-agent-linux-amd64")
	if len(urls) != 2 || urls[1] != "https://mirror.example.com/https://github.com/Maxrxf/sing-box-next/releases/latest/download/sb-agent-linux-amd64" {
		t.Fatalf("release mirror fallback got %v", urls)
	}
}

func TestAgentSHAEntryCustomFilename(t *testing.T) {
	sums, entry, ok := agentSHAEntry("https://example.com/dir/my-agent-{arch}", "amd64")
	if !ok || sums != "https://example.com/dir/SHA256SUMS" || entry != "my-agent-amd64" {
		t.Fatalf("got %q %q %v", sums, entry, ok)
	}
	if _, _, ok := agentSHAEntry("https://example.com/", "amd64"); ok {
		t.Error("no filename should not derive")
	}
}

// 假仓库：VERSION 更高 + 假二进制（--version 输出匹配），验证替换
func TestUpdateAgentCoreFakeRepo(t *testing.T) {
	dir := t.TempDir()
	arch := agentArch()
	if arch == "" {
		t.Skip("unsupported arch")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/VERSION", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("v99.0 sb-agent v9.9.9\n"))
	})
	fakeBin := []byte("#!/bin/sh\necho 'sb-agent v9.9.9'\n")
	mux.HandleFunc("/sb-agent-linux-"+arch, func(w http.ResponseWriter, r *http.Request) {
		w.Write(fakeBin)
	})
	mux.HandleFunc("/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%x  sb-agent-linux-%s\n", sha256.Sum256(fakeBin), arch)
	})
	srv := newTLSTestServer(t, mux)
	t.Setenv("SB_GH_MIRROR", "none")
	agentURL := srv.URL + "/sb-agent-linux-{arch}"
	updated, msg := updateAgentCore(agentURL, paths{configDir: dir})
	if !updated {
		t.Fatalf("not updated: %s", msg)
	}
	st, err := os.Stat(filepath.Join(dir, "sb-agent"))
	if err != nil || st.Mode()&0o111 == 0 {
		t.Fatalf("dest missing/not exec: %v", err)
	}
	// 版本不高于当前：不更新
	mux2 := http.NewServeMux()
	mux2.HandleFunc("/VERSION", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("v1.0 sb-agent v1.0.0\n"))
	})
	srv2 := newTLSTestServer(t, mux2)
	updated, msg = updateAgentCore(srv2.URL+"/sb-agent-linux-{arch}", paths{configDir: dir})
	if updated {
		t.Fatalf("should not update: %s", msg)
	}
}

// 自定义文件名 agent-url：同目录 VERSION/SHA256SUMS（条目名=文件名）
func TestUpdateAgentCoreCustomFilename(t *testing.T) {
	dir := t.TempDir()
	arch := agentArch()
	if arch == "" {
		t.Skip("unsupported arch")
	}
	fakeBin := []byte("#!/bin/sh\necho 'sb-agent v9.9.9'\n")
	mux := http.NewServeMux()
	mux.HandleFunc("/rel/VERSION", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("v99.0 sb-agent v9.9.9\n"))
	})
	mux.HandleFunc("/rel/my-agent-"+arch, func(w http.ResponseWriter, r *http.Request) {
		w.Write(fakeBin)
	})
	mux.HandleFunc("/rel/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%x  my-agent-%s\n", sha256.Sum256(fakeBin), arch)
	})
	srv := newTLSTestServer(t, mux)
	t.Setenv("SB_GH_MIRROR", "none")
	updated, msg := updateAgentCore(srv.URL+"/rel/my-agent-{arch}", paths{configDir: dir})
	if !updated {
		t.Fatalf("custom filename not updated: %s", msg)
	}
}

// http agent-url 拒绝并报错，不下载
func TestUpdateAgentCoreHTTPRejected(t *testing.T) {
	dir := t.TempDir()
	updated, msg := updateAgentCore("http://127.0.0.1:9/sb-agent-linux-{arch}", paths{configDir: dir})
	if updated || !strings.Contains(msg, "https") {
		t.Fatalf("http should be rejected: %v %q", updated, msg)
	}
	if _, err := os.Stat(filepath.Join(dir, "sb-agent")); err == nil {
		t.Error("dest should not exist after http rejection")
	}
}

// 更新锁：已有更新持锁时后到者报忙，不双写
func TestUpdateAgentCoreLockBusy(t *testing.T) {
	dir := t.TempDir()
	lock, err := tryFlockFile(filepath.Join(dir, ".agent-update.lock"), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unlockFlock(lock)
	updated, msg := updateAgentCore(defaultAgentURL, paths{configDir: dir})
	if updated || !strings.Contains(msg, "已有 agent 更新") {
		t.Fatalf("lock busy should report: %v %q", updated, msg)
	}
}

// 自动更新源解析：last-args 自定义源优先于环境/上游默认，
// 禁用哨兵（”/'-'）与 AUTO_UPDATE=false 跳过，非法自定义源
// 原样交 https 校验拒绝、不回退上游。
func TestAutoUpdateSourceLastArgs(t *testing.T) {
	custom := "https://example.com/a/sb-agent-linux-{arch}"
	for _, c := range []struct {
		name, env, lastArgs, wantURL string
		wantSkip                     bool
	}{
		{"env only", custom, "", custom, false},
		{"last-args beats env", defaultAgentURL, "AGENT_URL='" + custom + "'\n", custom, false},
		{"disabled empty", custom, "AGENT_URL=''\n", "", true},
		{"disabled dash", custom, "AGENT_URL='-'\n", "", true},
		{"auto-update off", custom, "AUTO_UPDATE='false'\nAGENT_URL='" + custom + "'\n", "", true},
		{"auto-update last wins", custom, "AUTO_UPDATE='false'\nAUTO_UPDATE='true'\n", custom, false},
		{"env disabled", "-", "", "", true},
		{"http custom no fallback", defaultAgentURL, "AGENT_URL='http://example.com/x'\n", "http://example.com/x", false},
		{"legacy normalized", custom, "AGENT_URL='" + legacyDefaultAgentURL + "'\n", defaultAgentURL, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("SB_AGENT_URL", c.env)
			d := newDaemon()
			d.configDir = t.TempDir()
			if c.lastArgs != "" {
				os.MkdirAll(filepath.Join(d.configDir, "conf"), 0o755)
				os.WriteFile(d.lastArgsFile(), []byte(c.lastArgs), 0o600)
			}
			url, skip := d.autoUpdateSource()
			if url != c.wantURL || (skip != "") != c.wantSkip {
				t.Errorf("autoUpdateSource = (%q, %q), want url=%q skip=%v", url, skip, c.wantURL, c.wantSkip)
			}
		})
	}
}

// 守护自动更新走 last-args 自定义源（环境指上游也不覆盖），
// 替换后 exec 同路径新二进制（argv/env 保持）；exec 失败不退出、
// 旧进程继续（函数正常返回）。禁用哨兵则不查不更不 exec。
func TestDaemonAutoUpdateCustomSourceExec(t *testing.T) {
	arch := agentArch()
	if arch == "" {
		t.Skip("unsupported arch")
	}
	fakeBin := []byte("#!/bin/sh\necho 'sb-agent v9.9.9'\n")
	mux := http.NewServeMux()
	mux.HandleFunc("/rel/VERSION", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("v99.0 sb-agent v9.9.9\n"))
	})
	mux.HandleFunc("/rel/my-agent-"+arch, func(w http.ResponseWriter, r *http.Request) {
		w.Write(fakeBin)
	})
	mux.HandleFunc("/rel/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%x  my-agent-%s\n", sha256.Sum256(fakeBin), arch)
	})
	srv := newTLSTestServer(t, mux)
	t.Setenv("SB_GH_MIRROR", "none")
	t.Setenv("SB_AGENT_URL", defaultAgentURL) // 环境指上游，last-args 自定义须胜出
	t.Setenv("SB_TEST_EXEC_MARKER", "1")
	var gotArgv0 string
	var gotArgv, gotEnv []string
	oldExec := execSelf
	execSelf = func(argv0 string, argv, envv []string) error {
		gotArgv0, gotArgv, gotEnv = argv0, argv, envv
		return fmt.Errorf("exec stub failure")
	}
	defer func() { execSelf = oldExec }()

	d := newDaemon()
	d.configDir = t.TempDir()
	os.MkdirAll(filepath.Join(d.configDir, "conf"), 0o755)
	os.WriteFile(d.lastArgsFile(),
		[]byte("AGENT_URL='"+srv.URL+"/rel/my-agent-{arch}'\n"), 0o600)
	d.daemonAutoUpdate() // exec 失败须返回而非退出进程
	if data, err := os.ReadFile(d.agentFile()); err != nil || string(data) != string(fakeBin) {
		t.Fatalf("custom source binary not installed: %q %v", data, err)
	}
	if gotArgv0 != d.agentFile() || strings.Join(gotArgv, "\x00") != strings.Join(os.Args, "\x00") {
		t.Errorf("exec argv0/argv = %q %v, want %q %v", gotArgv0, gotArgv, d.agentFile(), os.Args)
	}
	found := false
	for _, e := range gotEnv {
		found = found || e == "SB_TEST_EXEC_MARKER=1"
	}
	if !found {
		t.Error("exec env should preserve process environment")
	}

	// 禁用哨兵：不下载、不 exec
	gotArgv0 = ""
	d2 := newDaemon()
	d2.configDir = t.TempDir()
	os.MkdirAll(filepath.Join(d2.configDir, "conf"), 0o755)
	os.WriteFile(d2.lastArgsFile(), []byte("AGENT_URL='-'\nAUTO_UPDATE='true'\n"), 0o600)
	d2.daemonAutoUpdate()
	if gotArgv0 != "" {
		t.Error("disabled agent-url should not exec")
	}
	if _, err := os.Stat(d2.agentFile()); !os.IsNotExist(err) {
		t.Error("disabled agent-url should not download")
	}
}

func TestParseSHA256SUMS(t *testing.T) {
	body := "aaaa" + strings.Repeat("a", 60) + "  sb-agent-linux-amd64\n" +
		strings.Repeat("b", 64) + " *sb-agent-linux-arm64\n"
	if got := parseSHA256SUMS(body, "sb-agent-linux-arm64"); got != strings.Repeat("b", 64) {
		t.Errorf("arm64 sha = %q", got)
	}
	if got := parseSHA256SUMS(body, "nope"); got != "" {
		t.Errorf("missing sha = %q, want empty", got)
	}
}

// v7.30 补测：tar 提取守卫（异名/符号链接条目跳过、正常包落位、
// 不可执行不动现有二进制）。
func TestExtractSingboxTarGuards(t *testing.T) {
	mkTar := func(t *testing.T, entries []struct {
		name string
		typ  byte
		body string
	}) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "pkg.tar.gz")
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		gz := gzip.NewWriter(f)
		tw := tar.NewWriter(gz)
		for _, e := range entries {
			hdr := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: 0o755, Size: int64(len(e.body))}
			if e.typ == tar.TypeSymlink {
				hdr.Linkname = "/etc/passwd"
				hdr.Size = 0
			}
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
			if hdr.Size > 0 {
				if _, err := tw.Write([]byte(e.body)); err != nil {
					t.Fatal(err)
				}
			}
		}
		tw.Close()
		gz.Close()
		f.Close()
		return p
	}
	base := "sing-box-1.0.0-linux-amd64"
	script := "#!/bin/sh\nexit 0\n"
	// 正常包：落位且可执行
	a := testApp(t)
	a.binPath = filepath.Join(t.TempDir(), "sing-box")
	if !a.extractSingboxTar(mkTar(t, []struct {
		name string
		typ  byte
		body string
	}{{base + "/sing-box", tar.TypeReg, script}}), base) {
		t.Fatal("正常 tar 提取失败")
	}
	if data, err := os.ReadFile(a.binPath); err != nil || string(data) != script {
		t.Fatalf("落位内容错误: %q %v", data, err)
	}
	// 异名 + 符号链接冒充：拒绝且现有二进制不动
	if err := os.WriteFile(a.binPath, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, entries := range [][]struct {
		name string
		typ  byte
		body string
	}{
		{{"evil/sing-box", tar.TypeReg, script}},
		{{base + "/sing-box", tar.TypeSymlink, ""}},
		{{"../sing-box", tar.TypeReg, script}},
		{{base + "/sing-box", tar.TypeReg, "not-a-binary"}},
	} {
		if a.extractSingboxTar(mkTar(t, entries), base) {
			t.Errorf("恶意/无效 tar 不应提取成功: %+v", entries)
		}
		if data, _ := os.ReadFile(a.binPath); string(data) != "OLD" {
			t.Fatalf("现有二进制被动: %q", data)
		}
	}
	// 坏 tar.gz 解包拒绝，现有二进制不动
	bad := filepath.Join(t.TempDir(), "bad.tar.gz")
	os.WriteFile(bad, []byte("garbage"), 0o644)
	if a.extractSingboxTar(bad, base) {
		t.Error("坏 tar.gz 应拒绝")
	}
	if data, _ := os.ReadFile(a.binPath); string(data) != "OLD" {
		t.Fatalf("坏 tar 后现有二进制被动: %q", data)
	}
}

// 持久化文件清理只删自有行：同端口带源限定的行、他端口行、
// 策略行、注释原样保留；hopping 只删自有标记行。
func TestStripPersistedFWOnlyOwnLines(t *testing.T) {
	rules := overrideFWDirs(t)
	path := filepath.Join(rules, "rules.v4")
	writeFile(t, path, "*filter\n:INPUT DROP [0:0]\n"+
		"-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT\n"+
		"-A INPUT -p tcp --dport 443 -j ACCEPT\n"+
		"-A INPUT -s 203.0.113.0/24 -p tcp -m tcp --dport 443 -j ACCEPT\n"+
		"-A INPUT -p tcp -m tcp --dport 8443 -j ACCEPT\n"+
		"-A INPUT -i lo -j ACCEPT\nCOMMIT\n*nat\n"+
		"-A PREROUTING -p udp -m udp --dport 50000:51000 -m comment --comment \"sing-box-hy2-hopping\" -j REDIRECT --to-ports 443\n"+
		"-A PREROUTING -p udp --dport 53 -j REDIRECT --to-ports 5353\nCOMMIT\n")
	if !stripPersistedFW("tcp", "443") {
		t.Fatal("stripPersistedFW should succeed")
	}
	data, _ := os.ReadFile(path)
	for _, gone := range []string{"-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT\n",
		"-A INPUT -p tcp --dport 443 -j ACCEPT\n"} {
		if strings.Contains(string(data), gone) {
			t.Errorf("own rule line not stripped: %q\\n%s", gone, data)
		}
	}
	for _, kept := range []string{":INPUT DROP", "-s 203.0.113.0/24", "--dport 8443",
		"-i lo -j ACCEPT", "sing-box-hy2-hopping"} {
		if !strings.Contains(string(data), kept) {
			t.Errorf("foreign line must be kept: %q\\n%s", kept, data)
		}
	}
	if !stripPersistedFW("", "") {
		t.Fatal("stripPersistedFW hopping should succeed")
	}
	data, _ = os.ReadFile(path)
	if strings.Contains(string(data), "sing-box-hy2-hopping") ||
		!strings.Contains(string(data), "--dport 53 -j REDIRECT") {
		t.Errorf("hopping strip wrong:\\n%s", data)
	}
}
