package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// v7.31: vArgoJSON 真解析，含子串垃圾不放行。
func TestVArgoJSONStrict(t *testing.T) {
	if vArgoJSON(`{"TunnelSecret":"s","TunnelID":"i"} trailing`) {
		t.Error("trailing garbage accepted")
	}
	if vArgoJSON(`{"TunnelSecret":"","TunnelID":"i"}`) {
		t.Error("empty secret accepted")
	}
	if !vArgoJSON(`{"AccountTag":"x","TunnelID":"i","TunnelSecret":"s"}`) {
		t.Error("valid cred rejected")
	}
}

func FuzzVArgoJSON(f *testing.F) {
	f.Add(`{"TunnelSecret":"s","TunnelID":"i"}`)
	f.Add("TunnelSecret TunnelID")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		if vArgoJSON(s) {
			var cred struct {
				TunnelID     string
				TunnelSecret string
			}
			if json.Unmarshal([]byte(s), &cred) != nil || cred.TunnelID == "" || cred.TunnelSecret == "" {
				t.Fatalf("accepted invalid: %q", s)
			}
		}
	})
}

func FuzzConfigDirSafe(f *testing.F) {
	for _, s := range []string{"/etc/sing-box", "/", "/etc", "relative", "/a b/c", "/tmp/x", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if configDirSafe(s) {
			if !filepath.IsAbs(s) || strings.ContainsAny(s, " \t'\"$%`\\") {
				t.Fatalf("unsafe accepted: %q", s)
			}
			if len(strings.Split(strings.Trim(filepath.Clean(s), "/"), "/")) < 2 {
				t.Fatalf("shallow accepted: %q", s)
			}
		}
	})
}

// readLine 64KB 上限：超长行截断且后续行可读。
func TestReadLineCap(t *testing.T) {
	a := testApp(t)
	long := strings.Repeat("x", 200<<10)
	a.in = bufio.NewReader(strings.NewReader(long + "\nnext\n"))
	line, ok := a.readLine("")
	if !ok || len(line) != 64<<10 {
		t.Fatalf("cap: ok=%v len=%d", ok, len(line))
	}
	line, ok = a.readLine("")
	if !ok || line != "next" {
		t.Fatalf("next line: %q %v", line, ok)
	}
	// EOF 无换行残行
	a.in = bufio.NewReader(strings.NewReader("abc"))
	if line, ok = a.readLine(""); !ok || line != "abc" {
		t.Fatalf("eof partial: %q %v", line, ok)
	}
	if _, ok = a.readLine(""); ok {
		t.Fatal("eof should be not ok")
	}
}

// agentVersionOf 只认首行 sb-agent vX.Y.Z。
func TestAgentVersionOfStrict(t *testing.T) {
	dir := t.TempDir()
	mk := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if v := agentVersionOf(mk("a", "echo 'sb-agent v1.2.3'")); v != "v1.2.3" {
		t.Errorf("valid: %q", v)
	}
	if v := agentVersionOf(mk("b", "echo 'junk sb-agent v9.9.9'")); v != "" {
		t.Errorf("junk prefix accepted: %q", v)
	}
	if v := agentVersionOf(mk("c", "echo hello; echo 'sb-agent v9.9.9'")); v != "" {
		t.Errorf("second line accepted: %q", v)
	}
}

// clearHoppingRedirect 内容损坏保留状态文件、不执行清理。
func TestClearHoppingCorruptKeepsState(t *testing.T) {
	a := testApp(t)
	state := a.hoppingStateFile()
	if err := os.WriteFile(state, []byte("evil;rm 443\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a.clearHoppingRedirect()
	if _, err := os.Stat(state); err != nil {
		t.Fatal("corrupt state file removed")
	}
}

// cmdOut 超时/限输出：狂输出截断 1MB。
func TestCmdOutBounded(t *testing.T) {
	out := cmdOut("sh", "-c", "yes | head -c 3000000")
	if len(out) > 1<<20 {
		t.Fatalf("output unbounded: %d", len(out))
	}
}

// sb 已被别家工具占用时不 clobber；卸载不删别家的。
func TestSbShortcutNoClobber(t *testing.T) {
	a := testApp(t)
	a.sbPath = filepath.Join(a.configDir, "sb")
	if err := os.WriteFile(a.sbPath, []byte("#!/bin/sh\necho other\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	a.agentMode = true
	a.agentBin = filepath.Join(a.configDir, "sb-agent")
	// resolveAgentMode 会重探；直接测 remove 不删别家 + install 前置判定
	a.removeSbShortcut()
	if _, err := os.Stat(a.sbPath); err != nil {
		t.Fatal("other tool sb removed")
	}
}

// showNodes 缺链接文件返回非零，不假成功。
func TestShowNodesMissingTxt(t *testing.T) {
	a := testApp(t)
	a.ensureDirs()
	if err := os.WriteFile(a.subInfoFile(), []byte("info\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := a.showNodes(); rc == 0 {
		t.Fatal("missing txt should return nonzero")
	}
}

func TestCmdCombinedBounded(t *testing.T) {
	out, err := cmdCombined(5*time.Second, "sh", "-c", "echo out; echo err >&2; exit 3")
	if err == nil || !strings.Contains(string(out), "out") || !strings.Contains(string(out), "err") {
		t.Fatalf("combined: %q %v", out, err)
	}
}
