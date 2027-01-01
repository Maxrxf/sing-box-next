package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// knownFlags 由 strFlags/boolFlags/specialFlags 派生后，集合须与重构前
// 手维护清单逐项一致，且三表互不重叠（重叠会掩盖漏登记）。
func TestRefactorKnownFlagsDerived(t *testing.T) {
	want := map[string]bool{
		"--sni": true, "--hy2-hopping": true, "--port-map": true, "--hy2-obfs": true,
		"--hy2-up": true, "--hy2-down": true, "--hy2-realm-url": true,
		"--hy2-realm-token": true, "--hy2-realm-id": true, "--hy2-realm-stun": true,
		"--cdn": true, "--cdn-port": true, "--argo-domain": true, "--argo-auth": true,
		"--uuid": true, "--subscribe": true, "--agent-bin": true,
		"--stats": true, "--subscribe-argo": true, "--dynamic-sub": true,
		"--auto-update": true, "--warp": true, "--ports": true, "--protocol": true, "--protocols": true,
		"--fresh": true, "--server-ip": true, "--hy2-realm": true, "--cdn-list": true,
		"--argo": true, "--argo=true": true, "--argo=false": true, "--no-argo": true,
		"--argo-temp": true, "--agent-url": true, "--client-template": true,
		"--node-name": true, "--force-config": true, "--full": true,
		"-h": true, "--help": true,
	}
	if len(knownFlags) != len(want) {
		t.Fatalf("knownFlags 共 %d 项， want %d 项：%v", len(knownFlags), len(want), knownFlags)
	}
	for k := range want {
		if !knownFlags[k] {
			t.Errorf("knownFlags 缺 %s", k)
		}
	}
	a := &app{}
	seen := map[string]string{}
	for name, table := range map[string]map[string]*string{"strFlags": a.strFlags(), "boolFlags": a.boolFlags()} {
		for k := range table {
			if prev, dup := seen[k]; dup {
				t.Errorf("%s 同时登记在 %s 与 %s", k, prev, name)
			}
			seen[k] = name
		}
	}
	for _, k := range specialFlags {
		if prev, dup := seen[k]; dup {
			t.Errorf("%s 同时登记在 %s 与 specialFlags", k, prev)
		}
		seen[k] = "specialFlags"
	}
	// flagValue 语义不变：紧跟已知 flag 视为缺值，未知 - 值照常接受
	if _, ok := flagValue([]string{"--uuid", "--sni", "x"}, 0); ok {
		t.Error("flagValue(--uuid --sni) 应为缺值")
	}
	if v, ok := flagValue([]string{"--node-name", "-"}, 0); !ok || v != "-" {
		t.Errorf("flagValue(--node-name -) = %q,%v want -,true", v, ok)
	}
}

// isArgoJSONAuth 统一判定：须同时含带引号的 "TunnelSecret" 与 "TunnelID"；
// Token 里恰含 TunnelSecret 子串不再误判为 Json。
func TestRefactorIsArgoJSONAuth(t *testing.T) {
	cases := []struct {
		auth string
		want bool
	}{
		{`{"AccountTag":"x","TunnelSecret":"s","TunnelID":"i"}`, true},
		{"", false},
		{strings.Repeat("A", 60) + "TunnelSecret" + strings.Repeat("B", 60), false}, // Token 含子串
		{`{"TunnelSecret":"s"}`, false},                                             // 缺 TunnelID
		{`{"TunnelID":"i"}`, false},                                                 // 缺 TunnelSecret
		{`TunnelSecret TunnelID`, false},                                            // 无引号
	}
	for _, c := range cases {
		a := &app{argoAuth: c.auth}
		if got := a.isArgoJSONAuth(); got != c.want {
			t.Errorf("isArgoJSONAuth(%q) = %v, want %v", c.auth, got, c.want)
		}
	}
}

// clearStaleArgoFiles 跟随统一判定：含 TunnelSecret 子串的 Token 走
// Token 分支（清 tunnel.json/yml、留 .argo-domain），真 Json 反之。
func TestRefactorClearStaleArgoFilesTokenWithTunnelSecret(t *testing.T) {
	setup := func(auth string) (*app, func(string) bool) {
		dir := t.TempDir()
		for _, n := range []string{".argo-domain", "tunnel.json", "tunnel.yml"} {
			if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		exists := func(n string) bool {
			_, err := os.Stat(filepath.Join(dir, n))
			return err == nil
		}
		return &app{configDir: dir, argo: "true", argoAuth: auth}, exists
	}
	a, exists := setup(strings.Repeat("A", 60) + "TunnelSecret" + strings.Repeat("B", 60))
	a.clearStaleArgoFiles()
	if !exists(".argo-domain") || exists("tunnel.json") || exists("tunnel.yml") {
		t.Error("Token（含 TunnelSecret 子串）应保留 .argo-domain、清 tunnel.json/yml")
	}
	a, exists = setup(`{"TunnelSecret":"s","TunnelID":"i"}`)
	a.clearStaleArgoFiles()
	if exists(".argo-domain") || !exists("tunnel.json") || !exists("tunnel.yml") {
		t.Error("Json 应清 .argo-domain、保留 tunnel.json/yml")
	}
}

// last-args 一致性：load 侧 lastArgFields 键集 == save 侧 lastArgRows 键集。
func TestRefactorLastArgKeysConsistent(t *testing.T) {
	a := &app{}
	fields := a.lastArgFields()
	rows := a.lastArgRows("", "")
	rowKeys := map[string]bool{}
	for _, r := range rows {
		if rowKeys[r.key] {
			t.Errorf("lastArgRows 键重复：%s", r.key)
		}
		rowKeys[r.key] = true
		if _, ok := fields[r.key]; !ok {
			t.Errorf("lastArgRows 有 %s，lastArgFields 没有（存了读不回）", r.key)
		}
	}
	for k := range fields {
		if !rowKeys[k] {
			t.Errorf("lastArgFields 有 %s，lastArgRows 没有（读了存不下）", k)
		}
	}
}

// 协议字母派生后输出逐字不变：hint 全串、全选字母、范围边界。
func TestRefactorProtoLetterDerivation(t *testing.T) {
	wantHint := "a=全选 b=xtls-reality c=hysteria2 d=anytls-reality e=tuic f=naive g=snell h=vless-ws-tls"
	if protoLetterHint != wantHint {
		t.Errorf("protoLetterHint = %q, want %q", protoLetterHint, wantHint)
	}
	if got := protocolsToLetters(defaultProtocols()); got != "a" {
		t.Errorf("protocolsToLetters(全选) = %q, want a", got)
	}
	for _, in := range []string{"b", "h", "bh", "bcdefgh"} {
		if _, ok := lettersToProtocols(in); !ok {
			t.Errorf("lettersToProtocols(%q) 应合法", in)
		}
	}
	for _, in := range []string{"i", "bb", "ab", ""} {
		if _, ok := lettersToProtocols(in); ok {
			t.Errorf("lettersToProtocols(%q) 应非法", in)
		}
	}
}
