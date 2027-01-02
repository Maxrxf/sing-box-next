package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestPanelClientAndState(t *testing.T) {
	var sawAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/enroll":
			var req enrollRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Code != "code" || req.Variant != variantName {
				t.Errorf("bad enroll request: %+v err=%v", req, err)
			}
			json.NewEncoder(w).Encode(enrollResponse{NodeID: "n1", Token: "secret", NextIntervalSeconds: 29})
		case "/api/v1/report":
			sawAuth = r.Header.Get("Authorization")
			var req reportRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Samples) != 2 {
				t.Errorf("bad report request: %+v err=%v", req, err)
			}
			json.NewEncoder(w).Encode(reportResponse{NextIntervalSeconds: 3, Commands: []map[string]any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := newPanelClient(server.URL)
	enrolled, err := client.enroll(context.Background(), enrollRequest{Code: "code", Variant: variantName})
	if err != nil || enrolled.NodeID != "n1" {
		t.Fatalf("enroll: %+v %v", enrolled, err)
	}
	resp, err := client.report(context.Background(), enrolled.Token, reportRequest{Seq: 1, Samples: []Sample{{TS: 1}, {TS: 4}}})
	if err != nil || resp.NextIntervalSeconds != 3 || sawAuth != "Bearer secret" {
		t.Fatalf("report: %+v auth=%q err=%v", resp, sawAuth, err)
	}

	dir := t.TempDir()
	state := panelState{PanelURL: server.URL, NodeID: "n1", Token: "secret", Variant: variantName}
	if err := saveState(dir, state); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, ".panel.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state mode = %o", info.Mode().Perm())
	}
	loaded, err := loadState(dir)
	if err != nil || loaded != state {
		t.Fatalf("loaded state: %+v %v", loaded, err)
	}
}

func TestNormalizePanelURL(t *testing.T) {
	if _, err := normalizePanelURL("http://example.com"); err == nil {
		t.Fatal("plain http public panel should be rejected")
	}
	if got, err := normalizePanelURL("https://panel.example.com/"); err != nil || got != "https://panel.example.com" {
		t.Fatalf("normalize = %q %v", got, err)
	}
}
