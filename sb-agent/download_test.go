package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionCompare(t *testing.T) {
	if versionCompare("1.14.11", "1.15.0-alpha.1") >= 0 {
		t.Fatal("stable < prerelease-next wrong")
	}
	if versionCompare("1.15.0", "1.15.0-alpha.1") <= 0 {
		t.Fatal("release should > prerelease")
	}
	if maxVersion([]string{"1.14.9", "1.14.11", "1.14.10"}) != "1.14.11" {
		t.Fatal("maxVersion wrong")
	}
}

// H2 fail-closed：无哈希/坏哈希拒绝下载，dest 不落盘；http 源
// 即使哈希正确也拒绝（https-only）；https+正确哈希成功。
func TestDownloadBinarySHAFailClosedNoHash(t *testing.T) {
	srv := newTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("payload"))
	}))
	a := &app{out: &strings.Builder{}, errOut: &strings.Builder{}, logFile: os.DevNull}
	dest := filepath.Join(t.TempDir(), "bin")
	for _, sha := range []string{"", "xyz", strings.Repeat("g", 64)} {
		if a.downloadBinarySHA(srv.URL+"/bin", dest, nil, sha) {
			t.Errorf("sha=%q should fail-closed", sha)
		}
		if _, err := os.Stat(dest); err == nil {
			t.Errorf("dest should not exist after fail-closed sha=%q", sha)
		}
	}
	goodSHA := sha256FileBytes([]byte("payload"))
	if a.downloadBinarySHA("http://127.0.0.1:9/bin", dest, nil, goodSHA) {
		t.Error("http download should be rejected even with valid sha")
	}
	if !a.downloadBinarySHA(srv.URL+"/bin", dest, nil, goodSHA) {
		t.Error("https download with valid sha should succeed")
	}
}

// 空 digest 不缓存：API 限流（403）后同进程重试能取到
func TestGithubAssetDigestEmptyNotCached(t *testing.T) {
	sha := strings.Repeat("a", 64)
	calls := 0
	srv := newTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusForbidden) // 模拟 API 限流
			return
		}
		fmt.Fprintf(w, `{"assets":[{"name":"asset.tar.gz","digest":"sha256:%s"}]}`, sha)
	}))
	oldBase := githubAPIBase
	githubAPIBase = srv.URL
	t.Cleanup(func() {
		githubAPIBase = oldBase
		assetDigestCacheMu.Lock()
		delete(assetDigestCache, "o/r@v1/asset.tar.gz")
		assetDigestCacheMu.Unlock()
	})
	if got := githubAssetDigest("o/r", "v1", "asset.tar.gz"); got != "" {
		t.Fatalf("rate-limited digest = %q, want empty", got)
	}
	if got := githubAssetDigest("o/r", "v1", "asset.tar.gz"); got != sha {
		t.Fatalf("retry digest = %q, want %q (empty must not be cached)", got, sha)
	}
	if calls != 2 {
		t.Fatalf("api calls = %d, want 2", calls)
	}
}

func TestDownloadBinarySHAMismatchRejected(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("payload"))
	}))
	defer srv.Close()
	testTransportOverride = srv.Client().Transport
	defer func() { testTransportOverride = nil }()
	a := &app{out: &strings.Builder{}, errOut: &strings.Builder{}, logFile: os.DevNull}
	dest := filepath.Join(t.TempDir(), "bin")
	good := sha256FileBytes([]byte("payload"))
	if a.downloadBinarySHA(srv.URL+"/bin", dest, nil, strings.Repeat("0", 64)) {
		t.Error("hash mismatch should be rejected")
	}
	if _, err := os.Stat(dest); err == nil {
		t.Error("dest should not exist after mismatch")
	}
	if !a.downloadBinarySHA(srv.URL+"/bin", dest, nil, good) {
		t.Error("matching hash should succeed")
	}
}

func sha256FileBytes(b []byte) string {
	f, _ := os.CreateTemp("", "sha-*")
	f.Write(b)
	f.Close()
	defer os.Remove(f.Name())
	return sha256File(f.Name())
}
