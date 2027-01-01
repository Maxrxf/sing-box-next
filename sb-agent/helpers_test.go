package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func testApp(t *testing.T) *app {
	t.Helper()
	a := newApp()
	a.configDir = t.TempDir()
	a.logFile = filepath.Join(a.configDir, "install.log")
	a.out = &strings.Builder{}
	a.errOut = &strings.Builder{}
	return a
}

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
