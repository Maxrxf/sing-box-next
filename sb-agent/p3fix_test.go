package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// P3 回归（v7.50）：ws 日志限频、CLI 锁 symlink/属主、二次信号
// 强退、usage 派生、runCmd stdio 注入、零值 app 安全。

func TestWSLogRateLimit(t *testing.T) {
	d := newDaemon()
	t0 := time.Now()
	d.logWSProxyError(errors.New("boom"), t0)
	if d.wsLogSuppressed != 0 {
		t.Fatalf("first log suppressed=%d", d.wsLogSuppressed)
	}
	for i := 0; i < 5; i++ {
		d.logWSProxyError(errors.New("boom"), t0.Add(time.Second))
	}
	if d.wsLogSuppressed != 5 {
		t.Fatalf("suppressed=%d want 5", d.wsLogSuppressed)
	}
	d.logWSProxyError(errors.New("boom"), t0.Add(wsLogInterval+time.Second))
	if d.wsLogSuppressed != 0 {
		t.Fatalf("after window suppressed=%d want 0 (reported+reset)", d.wsLogSuppressed)
	}
}

func TestTryFlockFileSymlinkAndOwner(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "sb-cli-x.lock")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if f, err := tryFlockFile(link, 0); err == nil {
		unlockFlock(f)
		t.Fatal("symlink lock file accepted")
	}
	// 他人属主文件（root 沙盒可 chown；非 root 跳过此段）
	if os.Geteuid() == 0 {
		foreign := filepath.Join(dir, "foreign.lock")
		if err := os.WriteFile(foreign, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(foreign, 65534, 65534); err == nil {
			if f, err := tryFlockFile(foreign, 0); err == nil {
				unlockFlock(f)
				t.Fatal("foreign-owned lock file accepted")
			}
		}
	}
	// 合法锁仍可拿且互斥
	own := filepath.Join(dir, "own.lock")
	f, err := tryFlockFile(own, 0)
	if err != nil {
		t.Fatalf("own lock: %v", err)
	}
	defer unlockFlock(f)
	if _, err := tryFlockFile(own, 0); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatalf("second flock err=%v want EWOULDBLOCK", err)
	}
}

func TestWatchSignalsSecondForceExit(t *testing.T) {
	sigCh := make(chan os.Signal, 2)
	ctx, cancel := context.WithCancel(context.Background())
	exited := make(chan struct{})
	go watchSignals(sigCh, cancel, func() { close(exited) })
	sigCh <- syscall.SIGTERM
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("first signal did not cancel ctx")
	}
	select {
	case <-exited:
		t.Fatal("force exit on first signal")
	default:
	}
	sigCh <- syscall.SIGTERM
	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		t.Fatal("second signal did not force exit")
	}
}

func TestPrintUsageDerived(t *testing.T) {
	var buf bytes.Buffer
	a := &app{runtimeState: runtimeState{out: &buf, prog: "sb"}}
	a.printUsage()
	out := buf.String()
	for _, d := range protoDefs {
		if !strings.Contains(out, d.letter+"="+d.name) {
			t.Errorf("usage missing proto %s=%s", d.letter, d.name)
		}
	}
	for _, d := range settingDefs {
		if d.flag != "" && !strings.Contains(out, d.flag) {
			t.Errorf("usage missing setting flag %s", d.flag)
		}
	}
	for _, fl := range specialFlags {
		if !strings.Contains(out, fl) {
			t.Errorf("usage missing special flag %s", fl)
		}
	}
}

func TestRunCmdStdioInjection(t *testing.T) {
	var outBuf, errBuf bytes.Buffer
	oldIn, oldOut, oldErr := cmdStdin, cmdStdout, cmdStderr
	cmdStdin, cmdStdout, cmdStderr = strings.NewReader("hello\n"), &outBuf, &errBuf
	defer func() { cmdStdin, cmdStdout, cmdStderr = oldIn, oldOut, oldErr }()
	if err := runCmd("cat"); err != nil {
		t.Fatalf("runCmd cat: %v", err)
	}
	if outBuf.String() != "hello\n" {
		t.Fatalf("stdout=%q want hello", outBuf.String())
	}
}

func TestZeroValueAppSafe(t *testing.T) {
	a := &app{} // 未经 newApp：out/errOut/in 全 nil
	a.out, a.errOut = io.Discard, io.Discard
	a.logFile = os.DevNull
	a.infof("x")
	a.warnf("x")
	a.errf("x")
	a.dangerf("x")
	a.hint("x")
	a.printf("x\n")
	a.println("x")
	a.printUsage()
	// 真零值（连 discard 都不给）：访问器惰性补 stdio 不 panic。
	// 输出会打到测试 stdout 一次，量小可接受；只验不 panic。
	z := &app{runtimeState: runtimeState{logFile: os.DevNull}}
	if z.outW() == nil || z.errW() == nil || z.inR() == nil {
		t.Fatal("zero app accessors returned nil")
	}
	z.logLine(nil, "zero-app logLine")
}
