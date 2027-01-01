package main

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newTLSTestServer https 假仓库：下载源 https-only 后测试也走
// https，自签证书信任经 testTransportOverride 注入。
func newTLSTestServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	testTransportOverride = srv.Client().Transport
	t.Cleanup(func() {
		testTransportOverride = nil
		srv.Close()
	})
	return srv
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
		"https://raw.githubusercontent.com/Maxrxf/sing-box-next/main/sb-agent-linux-{arch}",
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
	gh := "https://raw.githubusercontent.com/Maxrxf/sing-box-next/main/VERSION"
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
	updated, msg := updateAgentCore(agentURL, dir)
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
	updated, msg = updateAgentCore(srv2.URL+"/sb-agent-linux-{arch}", dir)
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
	updated, msg := updateAgentCore(srv.URL+"/rel/my-agent-{arch}", dir)
	if !updated {
		t.Fatalf("custom filename not updated: %s", msg)
	}
}

// http agent-url 拒绝并报错，不下载
func TestUpdateAgentCoreHTTPRejected(t *testing.T) {
	dir := t.TempDir()
	updated, msg := updateAgentCore("http://127.0.0.1:9/sb-agent-linux-{arch}", dir)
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
	updated, msg := updateAgentCore(defaultAgentURL, dir)
	if updated || !strings.Contains(msg, "已有 agent 更新") {
		t.Fatalf("lock busy should report: %v %q", updated, msg)
	}
}

// 重启命令拉起失败须上报（daemonAutoUpdate 据此不退出假装重启）
func TestStartDaemonRestartErrorSurfaced(t *testing.T) {
	t.Setenv("PATH", "")
	if err := startDaemonRestart(); err == nil {
		t.Error("no sh in PATH should error")
	}
}
