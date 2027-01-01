package main

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
