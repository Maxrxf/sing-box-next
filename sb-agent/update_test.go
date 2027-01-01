package main

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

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
	if got := agentVersionURL("https://example.com/agent-{arch}"); got != defaultVersionURL {
		t.Fatalf("custom got %q", got)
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
	srv := httptest.NewServer(mux)
	defer srv.Close()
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
	srv2 := httptest.NewServer(mux2)
	defer srv2.Close()
	updated, msg = updateAgentCore(srv2.URL+"/sb-agent-linux-{arch}", dir)
	if updated {
		t.Fatalf("should not update: %s", msg)
	}
}
