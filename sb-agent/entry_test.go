package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v7.18: CLI 锁在 /run（runDir）按 configDir 哈希区分多实例，不在 configDir；
// runDir 不可写回退 TempDir。
func TestCLILockPathHashedOutsideConfigDir(t *testing.T) {
	a := testApp(t)
	a.runDir = t.TempDir()
	lock, ok := a.acquireCLILock("menu", "")
	if !ok || lock == nil {
		t.Fatalf("lock: ok=%v lock=%v", ok, lock)
	}
	if _, err := os.Stat(a.cliLockPathIn(a.runDir)); err != nil {
		t.Errorf("lock file not in runDir: %v", err)
	}
	if entries, _ := os.ReadDir(a.configDir); len(entries) != 0 {
		t.Errorf("lock polluted configDir: %v", entries)
	}
	// 同 configDir 第二个进程被挡，不同 configDir（多实例）可并行
	b := testApp(t)
	b.configDir, b.runDir = a.configDir, a.runDir
	if _, ok := b.acquireCLILock("change", ""); ok {
		t.Error("same configDir should be blocked")
	}
	c := testApp(t)
	c.runDir = a.runDir
	lock2, ok := c.acquireCLILock("change", "")
	if !ok || lock2 == nil {
		t.Errorf("different configDir should lock independently: ok=%v", ok)
	}
	unlockFlock(lock)
	unlockFlock(lock2)
	// runDir 不存在/不可写 -> 回退 TempDir
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	d := testApp(t)
	d.runDir = filepath.Join(tmp, "no-such-dir", "run")
	lock3, ok := d.acquireCLILock("menu", "")
	if !ok || lock3 == nil {
		t.Fatalf("fallback lock: ok=%v lock=%v", ok, lock3)
	}
	if _, err := os.Stat(d.cliLockPathIn(tmp)); err != nil {
		t.Errorf("fallback lock not in TempDir: %v", err)
	}
	unlockFlock(lock3)
}

func TestPeekCLICommand(t *testing.T) {
	for args, want := range map[string][2]string{
		"": {"menu", ""}, "-l": {"fast", ""}, "-t": {"stats", ""},
		"-t reset": {"stats", "reset"}, "install": {"install", ""}, "-u": {"uninstall", ""},
	} {
		var argv []string
		if args != "" {
			argv = strings.Split(args, " ")
		}
		cmd, act := peekCLICommand(argv)
		if cmd != want[0] || act != want[1] {
			t.Errorf("peek(%q)=%s,%s want %s,%s", args, cmd, act, want[0], want[1])
		}
	}
}

func TestCLILockExclusion(t *testing.T) {
	a := testApp(t)
	lock, ok := a.acquireCLILock("menu", "")
	if !ok || lock == nil {
		t.Fatalf("first lock: ok=%v lock=%v", ok, lock)
	}
	b := testApp(t)
	b.configDir = a.configDir
	if _, ok := b.acquireCLILock("change", ""); ok {
		t.Error("second mutating CLI should be blocked")
	}
	// 只读命令不锁
	if l, ok := b.acquireCLILock("nodes", ""); !ok || l != nil {
		t.Errorf("read-only should not lock: ok=%v lock=%v", ok, l)
	}
	if l, ok := b.acquireCLILock("stats", ""); !ok || l != nil {
		t.Errorf("stats view should not lock: ok=%v lock=%v", ok, l)
	}
	unlockFlock(lock)
	lock2, ok := b.acquireCLILock("stats", "reset")
	if !ok || lock2 == nil {
		t.Errorf("stats reset should lock after release: ok=%v", ok)
	}
	unlockFlock(lock2)
}
