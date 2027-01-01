package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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

func TestProtocolsAExpands(t *testing.T) {
	a := &app{out: &strings.Builder{}, errOut: &strings.Builder{}, logFile: os.DevNull}
	a.parseArgs([]string{"install", "--protocols", "a"})
	if a.protocols != defaultProtocols() {
		t.Errorf("protocols = %q, want all", a.protocols)
	}
	a.validateProtocols("a")
	if len(a.protosArr) != 7 {
		t.Errorf("protosArr = %v, want 7", a.protosArr)
	}
}

func TestTemplateHTTPBanned(t *testing.T) {
	a := &app{out: &strings.Builder{}, errOut: &strings.Builder{}, logFile: os.DevNull,
		configDir: t.TempDir(), genTmp: t.TempDir(), clientTemplate: "http://example.com/tpl"}
	if a.prepareClientTemplate() {
		t.Error("http template should be rejected")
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
