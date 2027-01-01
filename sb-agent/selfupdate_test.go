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

// 自动更新 fail-closed：仓库无 SHA256SUMS 时拒绝更新；有且匹配时更新成功
func TestUpdateAgentCoreSHA256SUMSFailClosed(t *testing.T) {
	arch := agentArch()
	if arch == "" {
		t.Skip("unsupported arch")
	}
	binBody := "#!/bin/sh\necho 'sb-agent v9.9.9'\n"
	sha := sha256FileBytes([]byte(binBody))
	mkSrv := func(withSums bool) *httptest.Server {
		mux := http.NewServeMux()
		mux.HandleFunc("/VERSION", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("v99.0 sb-agent v9.9.9\n"))
		})
		mux.HandleFunc("/sb-agent-linux-"+arch, func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(binBody))
		})
		if withSums {
			mux.HandleFunc("/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte(sha + "  sb-agent-linux-" + arch + "\n"))
			})
		}
		return newTLSTestServer(t, mux)
	}
	t.Setenv("SB_GH_MIRROR", "none")

	dir := t.TempDir()
	srv := mkSrv(false)
	if updated, msg := updateAgentCore(srv.URL+"/sb-agent-linux-{arch}", dir); updated {
		t.Errorf("no SHA256SUMS should fail-closed, got updated: %s", msg)
	}
	if _, err := os.Stat(filepath.Join(dir, "sb-agent")); err == nil {
		t.Error("dest should not exist after fail-closed update")
	}

	srv2 := mkSrv(true)
	updated, msg := updateAgentCore(srv2.URL+"/sb-agent-linux-{arch}", dir)
	if !updated {
		t.Fatalf("with SHA256SUMS should update: %s", msg)
	}
	if out := cmdOut(filepath.Join(dir, "sb-agent"), "--version"); !strings.Contains(out, "v9.9.9") {
		t.Errorf("updated binary version = %q", out)
	}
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
		"https://github.com/Maxrxf/sing-box-next/releases/latest/download/sb-agent-linux-{arch}",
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
	gh := "https://github.com/Maxrxf/sing-box-next/releases/latest/download/VERSION"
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

// 默认源走 GitHub Release assets：VERSION/SHA256SUMS 同目录推导
// 落在 releases/latest/download/ 下，与二进制同 release 发布。
func TestDefaultReleaseLayout(t *testing.T) {
	os.Unsetenv("SB_AGENT_VERSION_URL")
	if got := agentVersionURL(defaultAgentURL); got != "https://github.com/Maxrxf/sing-box-next/releases/latest/download/VERSION" {
		t.Fatalf("version URL got %q", got)
	}
	sums, entry, ok := agentSHAEntry(defaultAgentURL, "arm64")
	if !ok || sums != "https://github.com/Maxrxf/sing-box-next/releases/latest/download/SHA256SUMS" || entry != "sb-agent-linux-arm64" {
		t.Fatalf("sums got %q %q %v", sums, entry, ok)
	}
	if got := normalizeAgentURL(legacyDefaultAgentURL); got != defaultAgentURL {
		t.Fatalf("legacy default not migrated: %q", got)
	}
	if got := normalizeAgentURL("https://example.com/agent-{arch}"); got != "https://example.com/agent-{arch}" {
		t.Fatalf("custom URL must stay: %q", got)
	}
	t.Setenv("SB_GH_MIRROR", "https://mirror.example.com/")
	urls := mirrorURLs("https://github.com/Maxrxf/sing-box-next/releases/latest/download/sb-agent-linux-amd64")
	if len(urls) != 2 || urls[1] != "https://mirror.example.com/https://github.com/Maxrxf/sing-box-next/releases/latest/download/sb-agent-linux-amd64" {
		t.Fatalf("release mirror fallback got %v", urls)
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
