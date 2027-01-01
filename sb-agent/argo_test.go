package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
