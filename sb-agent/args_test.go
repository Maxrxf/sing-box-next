package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseArgsInstall(t *testing.T) {
	a := testApp(t)
	cmd, _ := a.parseArgs([]string{"install", "--protocols", "bcd", "--ports", "443,,8443",
		"--port-map", "59876,59876,", "--argo", "false", "--dynamic-sub", "true",
		"--hy2-realm", "https://realm.example.com", "--node-name", "myhost"})
	if cmd != "install" {
		t.Fatalf("cmd=%s", cmd)
	}
	if a.protocols != "xtls-reality,hysteria2,anytls-reality" || a.ports != "443,,8443" || a.portMap != "59876,59876," {
		t.Fatalf("protos/ports/map: %s %s %s", a.protocols, a.ports, a.portMap)
	}
	if a.argo != "false" || a.dynamicSub != "true" || a.hy2Realm != "true" ||
		a.hy2RealmURL != "https://realm.example.com" || a.nodeName != "myhost" || !a.nodeManual {
		t.Fatalf("flags: %+v", a)
	}
}

func TestParseArgsShortcuts(t *testing.T) {
	for in, want := range map[string]string{
		"-l": "fast", "-n": "nodes", "-d": "change", "-r": "protocols",
		"-s": "toggle-singbox", "-a": "toggle-argo", "-t": "stats",
		"-v": "update", "-u": "uninstall",
	} {
		a := testApp(t)
		cmd, _ := a.parseArgs([]string{in})
		if cmd != want {
			t.Fatalf("%s -> %s, want %s", in, cmd, want)
		}
	}
	a := testApp(t)
	_, action := a.parseArgs([]string{"-t", "reset"})
	if action != "reset" {
		t.Fatalf("stats action=%s", action)
	}
}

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

func TestFlagValueMissing(t *testing.T) {
	cases := []struct {
		rest []string
		i    int
		want string
		ok   bool
	}{
		{[]string{"--uuid"}, 0, "", false},
		{[]string{"--uuid", "--sni", "x"}, 0, "", false},
		{[]string{"--uuid", "abc"}, 0, "abc", true},
		{[]string{"--node-name", "-"}, 0, "-", true},
		{[]string{"--hy2-hopping", "20000-30000"}, 0, "20000-30000", true},
	}
	for _, c := range cases {
		got, ok := flagValue(c.rest, c.i)
		if got != c.want || ok != c.ok {
			t.Errorf("flagValue(%v,%d) = %q,%v want %q,%v", c.rest, c.i, got, ok, c.want, c.ok)
		}
	}
	// --argo 无值仍是开（可选值语义不被缺值校验误伤）
	a := testApp(t)
	a.parseArgs([]string{"install", "--argo"})
	if a.argo != "true" {
		t.Errorf("--argo without value: argo=%q, want true", a.argo)
	}
	a = testApp(t)
	a.parseArgs([]string{"install", "--argo", "--protocols", "bcd"})
	if a.argo != "true" || !strings.Contains(a.protocols, "xtls-reality") {
		t.Errorf("--argo followed by flag: argo=%q protocols=%q", a.argo, a.protocols)
	}
}

func TestClearStaleArgoFiles(t *testing.T) {
	setup := func(t *testing.T) *app {
		a := testApp(t)
		for _, name := range []string{".argo-domain", "tunnel.json", "tunnel.yml"} {
			os.WriteFile(filepath.Join(a.configDir, name), []byte("x"), 0o600)
		}
		return a
	}
	exists := func(a *app, name string) bool {
		_, err := os.Stat(filepath.Join(a.configDir, name))
		return err == nil
	}
	// 关 Argo：全清
	a := setup(t)
	a.argo = "false"
	a.clearStaleArgoFiles()
	if exists(a, ".argo-domain") || exists(a, "tunnel.json") || exists(a, "tunnel.yml") {
		t.Error("argo off should clear all stale files")
	}
	// Json 固定：清旧临时域名，tunnel.json 留给 system 重写
	a = setup(t)
	a.argo, a.argoAuth = "true", `{"TunnelID":"i","TunnelSecret":"s"}`
	a.clearStaleArgoFiles()
	if exists(a, ".argo-domain") || !exists(a, "tunnel.json") {
		t.Error("json mode should clear .argo-domain only")
	}
	// Token/临时：清 Json 凭据，保留 .argo-domain 作刷新替换源
	a = setup(t)
	a.argo, a.argoAuth = "true", ""
	a.clearStaleArgoFiles()
	if exists(a, "tunnel.json") || exists(a, "tunnel.yml") || !exists(a, ".argo-domain") {
		t.Error("temp mode should clear tunnel.json/yml, keep .argo-domain")
	}
	// 未表态：不动
	a = setup(t)
	a.argo = ""
	a.clearStaleArgoFiles()
	if !exists(a, ".argo-domain") || !exists(a, "tunnel.json") {
		t.Error("undecided argo should not delete files")
	}
}

func TestResetAppAfterUninstall(t *testing.T) {
	a := testApp(t)
	dir := a.configDir
	a.subscribeToken, a.argoAuth, a.argoDomain = "tok", "auth", "sub.example.com"
	a.protocols, a.ports, a.nodeName = "hysteria2", "443", "old"
	a.resetAppAfterUninstall()
	if a.configDir != dir {
		t.Errorf("configDir changed: %q", a.configDir)
	}
	if a.subscribeToken != "" || a.argoAuth != "" || a.argoDomain != "" ||
		a.ports != "" || a.nodeName != "" {
		t.Errorf("stale fields retained: %+v", a)
	}
	if a.protocols != defaultProtocols() {
		t.Errorf("protocols = %q, want defaults", a.protocols)
	}
}

func TestConfirmStatsReset(t *testing.T) {
	for input, want := range map[string]bool{"y\n": true, "Y\n": true, "n\n": false, "\n": false, "": false} {
		a := testApp(t)
		a.in = bufio.NewReader(strings.NewReader(input))
		if got := a.confirmStatsReset(); got != want {
			t.Errorf("confirmStatsReset(%q) = %v, want %v", input, got, want)
		}
	}
}

func TestTrimTokenFields(t *testing.T) {
	a := testApp(t)
	a.subscribeToken, a.statsSecret = "tok123\n", " secret\r\n"
	a.trimTokenFields()
	if a.subscribeToken != "tok123" || a.statsSecret != "secret" {
		t.Errorf("trim: %q %q", a.subscribeToken, a.statsSecret)
	}
}
