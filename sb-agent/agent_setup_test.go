package main

import (
	"os"
	"path/filepath"
	"testing"
)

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
