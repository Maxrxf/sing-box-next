package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// H1: 保存的 SERVER_IP 被使用，IPv6 规范化；链接 IPv6 加方括号
func TestAudit2ServerIPSavedAndIPv6Link(t *testing.T) {
	a := testApp(t)
	a.serverIP = "2001:db8::1"
	a.resolveServerIP()
	if a.genServerIP != "2001:db8::1" {
		t.Fatalf("genServerIP=%s", a.genServerIP)
	}
	if linkHost("2001:db8::1") != "[2001:db8::1]" || linkHost("1.2.3.4") != "1.2.3.4" ||
		linkHost("[2001:db8::1]") != "[2001:db8::1]" {
		t.Fatal("linkHost wrong")
	}
	p := testParams()
	p.ServerIP = "2001:db8::1"
	out := runGenParams(t, p)
	links, _ := os.ReadFile(filepath.Join(out, "links.txt"))
	if !strings.Contains(string(links), "@[2001:db8::1]:") {
		t.Errorf("IPv6 links not bracketed:\n%s", links)
	}
	if strings.Contains(string(links), "@2001:db8::1:") {
		t.Errorf("IPv6 link unbracketed:\n%s", links)
	}
}

func TestWriteFileAtomic600NoPredictableTmp(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "secret")
	victim := filepath.Join(dir, "victim")
	os.WriteFile(victim, []byte("keep"), 0o600)
	// 预置旧式可预测 tmp symlink，写入不能被重定向到 victim
	planted := fmt.Sprintf("%s.tmp.%d", dst, os.Getpid())
	if err := os.Symlink(victim, planted); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if !writeFileAtomic600(dst, []byte("data")) {
		t.Fatal("writeFileAtomic600 failed")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Errorf("victim overwritten via predictable tmp: %q", b)
	}
	if b, _ := os.ReadFile(dst); string(b) != "data" {
		t.Errorf("dst = %q", b)
	}
	if info, err := os.Stat(dst); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("dst perm = %v err=%v", info.Mode().Perm(), err)
	}
	os.Remove(planted)
	if left, _ := filepath.Glob(dst + ".tmp.*"); len(left) != 0 {
		t.Errorf("tmp leftovers: %v", left)
	}
}

func TestCommitStagedLocked(t *testing.T) {
	a := testApp(t)
	a.ensureDirs()
	stage := t.TempDir()
	// 暂存新证书/私钥、tunnel.yml（含暂存路径）、无 .argo-token
	// 与模板缓存（切模式/作废 => 真实文件应被删）
	os.MkdirAll(filepath.Join(stage, "cert"), 0o700)
	os.WriteFile(filepath.Join(stage, "cert/key.pem"), []byte("NEWKEY"), 0o600)
	os.WriteFile(filepath.Join(stage, "cert/cert.pem"), []byte("NEWCERT"), 0o644)
	os.WriteFile(filepath.Join(stage, "tunnel.yml"),
		[]byte("credentials-file: "+stage+"/tunnel.json\n"), 0o644)
	os.WriteFile(filepath.Join(a.configDir, "cert/key.pem"), []byte("OLDKEY"), 0o600)
	os.WriteFile(filepath.Join(a.configDir, ".argo-token"), []byte("OLDTOKEN"), 0o600)
	os.WriteFile(filepath.Join(a.configDir, "conf/client-template.json"), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(a.configDir, ".client-template-source"), []byte("x"), 0o600)
	a.subscribeToken = "newsubtoken"
	a.stats, a.statsSecret = "true", "newstatssecret"

	if err := a.commitStagedLocked(&genStaging{app: a, stageDir: stage}); err != nil {
		t.Fatal(err)
	}
	for rel, want := range map[string]string{
		"cert/key.pem":     "NEWKEY",
		"cert/cert.pem":    "NEWCERT",
		".subscribe-token": "newsubtoken",
		".stats-secret":    "newstatssecret",
	} {
		if b, err := os.ReadFile(filepath.Join(a.configDir, rel)); err != nil || string(b) != want {
			t.Errorf("%s = %q err=%v, want %q", rel, b, err, want)
		}
	}
	yml, _ := os.ReadFile(filepath.Join(a.configDir, "tunnel.yml"))
	if strings.Contains(string(yml), stage) ||
		!strings.Contains(string(yml), a.configDir+"/tunnel.json") {
		t.Errorf("tunnel.yml stage path not rewritten: %s", yml)
	}
	for _, rel := range []string{".argo-token", "conf/client-template.json", ".client-template-source"} {
		if _, err := os.Stat(filepath.Join(a.configDir, rel)); !os.IsNotExist(err) {
			t.Errorf("%s should be removed on commit, stat err=%v", rel, err)
		}
	}
	if info, err := os.Stat(filepath.Join(a.configDir, "cert/key.pem")); err != nil ||
		info.Mode().Perm() != 0o600 {
		t.Errorf("key perm = %v err=%v", info.Mode().Perm(), err)
	}
}

// writeGeneratedOutputs 落盘段持 state 锁：外部持锁时不落盘，
// 释放后才完成（与守护 watcher/cert 同步互斥）。
func TestWriteGeneratedOutputsHoldsStateLock(t *testing.T) {
	a := testApp(t)
	a.ensureDirs()
	bin := filepath.Join(a.configDir, "fake-sing-box")
	os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	a.binPath = bin
	a.genTmp = t.TempDir()
	for name, content := range map[string]string{
		"config.json": `{"inbounds":[]}`, "links.txt": "vless://x\n",
		"subscription.b64": "eA==\n", "info.txt": "info\n",
		"sing-box.json": `{"outbounds":[]}`,
	} {
		os.WriteFile(filepath.Join(a.genTmp, name), []byte(content), 0o600)
	}
	os.WriteFile(a.configFile(), []byte("OLDCONFIG"), 0o600)
	a.protosArr = []string{"vless-ws-tls"}
	a.effPorts = []int{2096}
	a.wsEnabled = false
	a.subscribe = "true"

	lock, err := tryFlockFile(filepath.Join(a.configDir, stateLockName), 0)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		a.writeGeneratedOutputs()
		close(done)
	}()
	time.Sleep(300 * time.Millisecond)
	if b, _ := os.ReadFile(a.configFile()); string(b) != "OLDCONFIG" {
		t.Errorf("config installed while state lock held: %s", b)
	}
	unlockFlock(lock)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("writeGeneratedOutputs did not finish after lock release")
	}
	if b, _ := os.ReadFile(a.configFile()); !strings.Contains(string(b), "inbounds") {
		t.Errorf("config not installed after lock release: %s", b)
	}
}
