package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
)

const version = "v0.1.0-dev"
const defaultStateDir = "/etc/sub-agent"
const sampleInterval = 3 * time.Second

type panelState struct {
	PanelURL string `json:"panel_url"`
	NodeID   string `json:"node_id"`
	Token    string `json:"token"`
	Variant  string `json:"variant"`
}

type enrollRequest struct {
	Code    string     `json:"code"`
	Variant string     `json:"variant"`
	Static  StaticInfo `json:"static"`
}

type enrollResponse struct {
	NodeID              string `json:"node_id"`
	Token               string `json:"token"`
	NextIntervalSeconds int    `json:"next_interval_seconds"`
}

type event struct {
	Type string `json:"type"`
	TS   int64  `json:"ts"`
}

type reportRequest struct {
	Seq     uint64      `json:"seq"`
	Samples []Sample    `json:"samples"`
	Events  []event     `json:"events,omitempty"`
	Static  *StaticInfo `json:"static,omitempty"`
}

type reportResponse struct {
	NextIntervalSeconds int              `json:"next_interval_seconds"`
	Commands            []map[string]any `json:"commands"`
}

type panelClient struct {
	base string
	http *http.Client
}

func main() {
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(30)
	}
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(16 << 20)
	}
	if os.Getenv("GOMAXPROCS") == "" && runtime.GOMAXPROCS(0) > 2 {
		runtime.GOMAXPROCS(2)
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return usage()
	}
	switch args[0] {
	case "enroll":
		return cmdEnroll(args[1:])
	case "daemon":
		return cmdDaemon(args[1:])
	case "status":
		return cmdStatus(args[1:])
	case "version", "--version", "-v":
		fmt.Printf("%s %s\n", variantName, version)
		return nil
	case "help", "--help", "-h":
		return usage()
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage() error {
	fmt.Printf(`%s %s

Usage:
  %s enroll --panel https://panel.example.com --code CODE [--state-dir /etc/sub-agent]
  %s daemon [--state-dir /etc/sub-agent]
  %s status [--state-dir /etc/sub-agent]
  %s version
`, variantName, version, variantName, variantName, variantName, variantName)
	return nil
}

func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	panel := fs.String("panel", "", "panel base URL")
	code := fs.String("code", "", "one-time enrollment code")
	stateDir := fs.String("state-dir", defaultStateDir, "state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *panel == "" || *code == "" {
		return errors.New("--panel and --code are required")
	}
	base, err := normalizePanelURL(*panel)
	if err != nil {
		return err
	}
	client := newPanelClient(base)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	resp, err := client.enroll(ctx, enrollRequest{Code: *code, Variant: variantName, Static: newCollector("/").static()})
	if err != nil {
		return err
	}
	state := panelState{PanelURL: base, NodeID: resp.NodeID, Token: resp.Token, Variant: variantName}
	if err := saveState(*stateDir, state); err != nil {
		return err
	}
	fmt.Printf("enrolled node %s (%s), next report in %ds\n", resp.NodeID, variantName, clampInterval(resp.NextIntervalSeconds))
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	stateDir := fs.String("state-dir", defaultStateDir, "state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	state, err := loadState(*stateDir)
	if err != nil {
		return err
	}
	sample := newCollector("/").sample(time.Now())
	fmt.Printf("variant: %s\nversion: %s\npanel: %s\nnode: %s\ncpu: %.1f%%\nmemory: %d/%d bytes\nuptime: %ds\n",
		variantName, version, state.PanelURL, state.NodeID, sample.CPUPercent, sample.MemoryUsed, sample.MemoryTotal, sample.UptimeSeconds)
	return nil
}

func cmdDaemon(args []string) error {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	stateDir := fs.String("state-dir", defaultStateDir, "state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	state, err := loadState(*stateDir)
	if err != nil {
		return err
	}
	if state.Variant != "" && state.Variant != variantName {
		return fmt.Errorf("state was enrolled as %s but binary is %s", state.Variant, variantName)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runDaemon(ctx, state, newCollector("/"), newPanelClient(state.PanelURL))
}

func runDaemon(ctx context.Context, state panelState, col *collector, client *panelClient) error {
	static := col.static()
	pending := []Sample{col.sample(time.Now())}
	events := []event{{Type: "boot", TS: time.Now().Unix()}}
	interval := 30 * time.Second
	seq := uint64(time.Now().Unix())
	firstReport := true
	failures := 0
	nextReport := time.Now()
	ticker := time.NewTicker(sampleInterval)
	defer ticker.Stop()

	for {
		if !time.Now().Before(nextReport) {
			seq++
			req := reportRequest{Seq: seq, Samples: pending, Events: events}
			if firstReport {
				req.Static = &static
			}
			reportCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			resp, err := client.report(reportCtx, state.Token, req)
			cancel()
			if err == nil {
				firstReport = false
				pending = pending[:0]
				events = nil
				failures = 0
				interval = time.Duration(clampInterval(resp.NextIntervalSeconds)) * time.Second
				nextReport = time.Now().Add(interval)
			} else {
				failures++
				nextReport = time.Now().Add(backoff(failures))
				fmt.Fprintln(os.Stderr, "report failed:", err)
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case now := <-ticker.C:
			pending = append(pending, col.sample(now))
			// Bound memory during a long panel outage. History beyond
			// roughly one day at 3s sampling is dropped oldest-first.
			if len(pending) > 28800 {
				pending = append([]Sample{}, pending[len(pending)-28800:]...)
			}
			_ = interval
		}
	}
}

func newPanelClient(base string) *panelClient {
	return &panelClient{base: strings.TrimRight(base, "/"), http: &http.Client{Timeout: 20 * time.Second}}
}

func (c *panelClient) enroll(ctx context.Context, req enrollRequest) (enrollResponse, error) {
	var resp enrollResponse
	err := c.postJSON(ctx, "/api/v1/enroll", "", req, &resp)
	if err == nil && (resp.NodeID == "" || resp.Token == "") {
		err = errors.New("panel returned incomplete enrollment response")
	}
	return resp, err
}

func (c *panelClient) report(ctx context.Context, token string, req reportRequest) (reportResponse, error) {
	var resp reportResponse
	err := c.postJSON(ctx, "/api/v1/report", token, req, &resp)
	return resp, err
}

func (c *panelClient) postJSON(ctx context.Context, path, token string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "sub-agent/"+version+" ("+variantName+")")
	if token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.http.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("panel returned %s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	if len(data) == 0 {
		return errors.New("panel returned empty response")
	}
	return json.Unmarshal(data, out)
}

func normalizePanelURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", errors.New("panel must be an http(s) URL")
	}
	if u.Scheme == "http" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" {
		return "", errors.New("panel URL must use https outside localhost")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func statePath(dir string) string { return filepath.Join(dir, ".panel.json") }

func saveState(dir string, state panelState) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	tmp := statePath(dir) + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, statePath(dir))
}

func loadState(dir string) (panelState, error) {
	data, err := os.ReadFile(statePath(dir))
	if err != nil {
		return panelState{}, fmt.Errorf("read panel state: %w", err)
	}
	var state panelState
	if err := json.Unmarshal(data, &state); err != nil {
		return panelState{}, err
	}
	if state.PanelURL == "" || state.NodeID == "" || state.Token == "" {
		return panelState{}, errors.New("panel state is incomplete; run enroll again")
	}
	return state, nil
}

func clampInterval(seconds int) int {
	if seconds < 3 {
		return 3
	}
	if seconds > 300 {
		return 300
	}
	return seconds
}

func backoff(failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	seconds := 3 << minInt(failures-1, 6)
	if seconds > 300 {
		seconds = 300
	}
	jitter := rand.Intn(1000)
	return time.Duration(seconds)*time.Second + time.Duration(jitter)*time.Millisecond
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
