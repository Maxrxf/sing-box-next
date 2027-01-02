package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 设计审核 P2 回归：exec 停机闸门、先绑端口单例（端口校验）、
// 长任务隔离（调度器取消即退）、统计锁外 fetch 快照比对、
// lint 原因/jObj 查重/fail-loud、编排层缝、PORTS env 通道。

func TestP2ExecStoppingGate(t *testing.T) {
	old := execSelf
	called := false
	execSelf = func(string, []string, []string) error { called = true; return nil }
	t.Cleanup(func() { execSelf = old })
	d := newDaemon()
	d.configDir = t.TempDir()
	if err := d.execSelfIfNotStopping(); err != nil || !called {
		t.Fatalf("未停机应 exec: err=%v called=%v", err, called)
	}
	called = false
	d.beginStopping()
	if err := d.execSelfIfNotStopping(); err == nil || called {
		t.Errorf("停机后应放弃 exec: err=%v called=%v", err, called)
	}
}

func TestP2DispatchPortValidation(t *testing.T) {
	for _, port := range []string{"0", "-1", "65536"} {
		d := newDaemon()
		var v, o, r bool
		if err := d.parseDaemonFlags([]string{"--config-dir", "/tmp/x", "--dispatch-port", port}, &v, &o, &r); err == nil {
			t.Errorf("dispatch-port %s 应拒绝", port)
		}
	}
	d := newDaemon()
	var v, o, r bool
	if err := d.parseDaemonFlags([]string{"--config-dir", "/tmp/x", "--dispatch-port", "18080"}, &v, &o, &r); err != nil {
		t.Errorf("合法端口被拒: %v", err)
	}
}

func TestP2SchedulerCancelReturns(t *testing.T) {
	d := newDaemon()
	d.configDir = t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); d.scheduler(ctx) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("scheduler 未随 ctx 取消退出")
	}
}

// fetch 期间状态被 reset 改写：采样丢弃旧总量重试，不把累计
// 跳回 reset 前（锁外 fetch 的不变式）。
func TestP2StatsSampleSnapshotRetry(t *testing.T) {
	stubOwnerCheck(t)
	d := newDaemon()
	d.configDir = t.TempDir()
	os.WriteFile(filepath.Join(d.configDir, ".stats-secret"), []byte("s\n"), 0o600)
	os.WriteFile(d.statsStateFile(), []byte(`{"offset_up":1000,"last_up":100}`), 0o600)
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if hits == 1 { // 模拟并发 reset 在 fetch 期间落盘
			os.WriteFile(d.statsStateFile(), []byte(`{"offset_up":-100,"last_up":100}`), 0o600)
		}
		fmt.Fprint(w, `{"uploadTotal":100,"downloadTotal":0,"connections":[]}`)
	}))
	defer srv.Close()
	d.statsPort = serverPort(t, srv)
	if err := d.statsSampleOnce(); err != nil {
		t.Fatal(err)
	}
	st, _, err := d.loadStatsStateEx()
	if err != nil {
		t.Fatal(err)
	}
	if st.OffsetUp != -100 {
		t.Errorf("offset_up=%d, want -100（reset 基线不被旧采样覆盖）", st.OffsetUp)
	}
	if hits < 2 {
		t.Errorf("hits=%d, want retry after snapshot change", hits)
	}
}

func TestP2LintReasonDupAndFailLoud(t *testing.T) {
	v, err := parseOrdered([]byte(`{"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","outbounds":["nope"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if reason := lintConfigSemantics(v.(jObj), false); !strings.Contains(reason, "nope") {
		t.Errorf("lint reason=%q, want 含引用名 nope", reason)
	}
	dup := jObj{{"a", 1}, {"a", 2}}
	if reason := lintConfigSemantics(jObj{{"log", dup}}, false); !strings.Contains(reason, "重复键") {
		t.Errorf("构造侧重复键 lint reason=%q", reason)
	}
	for name, fn := range map[string]func(){
		"marshal dup":     func() { marshalOrdered(dup) },
		"marshal unknown": func() { marshalOrdered(struct{ X int }{1}) },
		"toOrdered unknown": func() {
			toOrdered(map[string]any{"x": struct{ X int }{1}})
		},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s 应 fail-loud panic", name)
				}
			}()
			fn()
		}()
	}
	// 合法标量形态不误伤
	out := marshalOrdered(toOrdered(map[string]any{"i": 1, "f": 1.5, "s": "x", "b": true, "n": nil}))
	if !strings.Contains(string(out), `"i": 1`) {
		t.Errorf("scalar marshal wrong: %s", out)
	}
}

func TestP2PortsEnvChannel(t *testing.T) {
	t.Setenv("PORTS", "1111,2222")
	a := testApp(t)
	a.deriveStateFromConfig() // 无 config：PORTS env 应生效（旧实现被 clearDerivedState 清掉）
	if a.ports != "1111,2222" {
		t.Errorf("ports=%q, want PORTS env 1111,2222", a.ports)
	}
}

func TestP2ResolveAgentModeSeam(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "sb-agent-linux-amd64")
	os.WriteFile(fake, []byte("#!/bin/sh\necho 'sb-agent v9.9.9'\n"), 0o755)
	old := osExecutable
	osExecutable = func() (string, error) { return filepath.Join(dir, "bootstrap"), nil }
	t.Cleanup(func() { osExecutable = old })
	a := testApp(t)
	a.arch = "amd64"
	a.resolveAgentMode()
	if !a.agentMode || a.agentBin != a.agentFile() {
		t.Errorf("同目录候选应被采信: mode=%v bin=%q", a.agentMode, a.agentBin)
	}
}

// TestMain 套件时序缝统一缩短（生产默认值不变）：服务轮询/
// 启动等待/模板与下载重试在沙盒里无真实进程要等，44s 套件
// 大头是这些硬编码睡眠。全局变量多、t.Parallel 不安全，
// 提速靠时序缝而非并行；新测试改缝须 t.Cleanup 还原。
func TestMain(m *testing.M) {
	svcPollInterval = time.Millisecond
	svcStartWait = time.Millisecond
	svcActiveWait = 10 * time.Millisecond
	templateRetrySleep = time.Millisecond
	downloadRetrySleep = 10 * time.Millisecond
	os.Exit(m.Run())
}
