package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// 子项失败聚合 + sb -d 默认值/无变更回归：
// 1) systemd restart 成功但 is-active 为假不得报成功；
// 2) sb -d 每项回车默认值=当前值，不改配置；
// 3) 无变更跳过重生成/重启，token 重置/WARP 重注册不算无变更；
// 4) 改参落底子项失败返回 1 且明说未完全成功。

func TestRestartRegisteredServiceVerifiesActive(t *testing.T) {
	// restart/start 都报成功，但服务秒崩未 active：必须判失败
	fakePATH(t, map[string]string{
		"systemctl": `[ "$1" = is-active ] && exit 1; exit 0`,
	})
	a := feedApp(t, "")
	a.pkg = "deb"
	if a.restartRegisteredService("agent", "sb-agent 守护进程", "sing-box-agent") {
		t.Error("restart ok but not active should fail")
	}
	if !strings.Contains(outStr(a), "启动失败") {
		t.Errorf("inactive warning missing:\n%s", outStr(a))
	}
	// is-active 为真才算成功
	fakePATH(t, map[string]string{"systemctl": "exit 0"})
	b := feedApp(t, "")
	b.pkg = "deb"
	if !b.restartRegisteredService("argo", "Argo", "argo") {
		t.Error("restart + active should succeed")
	}
	// restart 与 start 都失败
	fakePATH(t, map[string]string{"systemctl": "exit 1"})
	c := feedApp(t, "")
	c.pkg = "deb"
	if c.restartRegisteredService("argo", "Argo", "argo") {
		t.Error("restart/start both failing should fail")
	}
}

func TestSubItemFailureReturns(t *testing.T) {
	// 无任何防火墙后端：无拦截证据，警告不计失败（极简机不恒报失败）
	fakePATH(t, map[string]string{})
	a := feedApp(t, "")
	if !a.openFirewall("443", "tcp") {
		t.Error("openFirewall with no backend should warn, not fail")
	}
	if !strings.Contains(outStr(a), "未检测到本机防火墙后端") {
		t.Errorf("no-backend warning missing:\n%s", outStr(a))
	}
	// 未知包管理器且 curl/openssl 不在 PATH：依赖未就绪
	b := feedApp(t, "")
	b.pkg = "tar"
	if b.installDeps() {
		t.Error("installDeps unknown pkg without curl/openssl should fail")
	}
	// 包管理成功即就绪
	fakePATH(t, map[string]string{"apt-get": "exit 0"})
	c := feedApp(t, "")
	c.pkg = "deb"
	if !c.installDeps() {
		t.Error("installDeps apt success should be ready")
	}
	// sb 快捷指令建不了（agent 不可用）返回 false
	d := feedApp(t, "")
	d.agentResolved, d.agentMode = true, false
	if d.installSbShortcut() {
		t.Error("installSbShortcut without agent should fail")
	}
	// cloudflared 装不了：setupArgo 返回 false
	fakePATH(t, map[string]string{"systemctl": "exit 0"})
	e := feedApp(t, "")
	e.pkg = "deb"
	e.argoTunnel, e.argoType, e.arch = true, "json", "unknownarch"
	e.agentResolved, e.agentMode = true, true
	e.agentBin = filepath.Join(e.configDir, "sb-agent")
	if e.setupArgo() {
		t.Error("setupArgo without cloudflared should fail")
	}
}

// sb -d 每项全程回车：默认值必须等于当前值，归一化后无变更。
func TestParamDefaultsEnterKeepsCurrent(t *testing.T) {
	cases := []struct {
		num    int
		input  string
		preset func(a *app)
	}{
		{1, "\n", nil}, // 端口默认布局
		{1, "\n\n", func(a *app) { a.ports = "8443,,9443" }},
		{2, "\n", func(a *app) { a.sni = "example.com" }},
		{2, "\n", nil}, // SNI 空=默认
		{3, "\n", func(a *app) { a.nodeName = "mynode" }},
		{3, "\n", nil},
		{6, "\n", func(a *app) { a.hy2Obfs = "salamander" }},
		{7, "\n", func(a *app) { a.serverIP = "203.0.113.9" }},
		{7, "\n", nil},
		{4, "\n", func(a *app) { a.cdn = "off" }},
		{4, "\n\n", func(a *app) { a.cdn = "cdn.example.com" }},
		{4, "\n\n", nil}, // CDN 默认优选
		{5, "\n", func(a *app) { a.argo = triFalse }},
		{5, "\n", func(a *app) { a.argo = triTrue }}, // 临时隧道
		{8, "\n", func(a *app) { a.subscribe = triFalse }},
		{8, "\n", func(a *app) { a.subscribe = triTrue }},
		{10, "\n", func(a *app) { a.subscribeArgo = triFalse }},
		{10, "\n", func(a *app) { a.subscribeArgo = triTrue }},
		{13, "\n", func(a *app) { a.dynamicSub = triFalse }},
		{13, "\n", func(a *app) { a.dynamicSub = triTrue }},
		{14, "\n", func(a *app) { a.autoUpdate = triFalse }},
		{14, "\n", func(a *app) { a.autoUpdate = triTrue }},
		{9, "\n", nil},
		{9, "\n\n", func(a *app) { a.clientTemplate = "https://tpl.example.com/sing-box" }},
		{9, "\n\n", func(a *app) { a.clientTemplate = "/tmp/tpl.json" }},
		{11, "\n", func(a *app) { a.stats = triFalse }},
		{11, "\n", func(a *app) { a.stats = triTrue }},
		{12, "\n", func(a *app) { a.hy2Realm = triFalse }},
		{12, "\n", func(a *app) {
			a.hy2Realm, a.hy2RealmURL = triTrue, "https://realm.example.com"
		}},
		{15, "\n", func(a *app) { a.warp = triFalse }},
		{15, "\n", func(a *app) { a.warp = triTrue }},
	}
	for _, c := range cases {
		a := feedApp(t, c.input)
		a.protocols = defaultProtocols()
		a.subscribeToken = "tok123"
		if c.preset != nil {
			c.preset(a)
		}
		before, beforeTok := a.settings, a.subscribeToken
		regen, code := paramAction(t, a, c.num)
		if code != 0 {
			t.Errorf("item %d enter: code=%d", c.num, code)
		}
		if regen && !a.paramsUnchanged(before, beforeTok) {
			t.Errorf("item %d enter changed config: before=%+v after=%+v",
				c.num, before, a.settings)
		}
	}
	// token 重置 / WARP 重注册 / token 待铸不算无变更
	a := feedApp(t, "")
	a.subscribeArgo, a.subscribeToken = triTrue, ""
	if a.paramsUnchanged(a.settings, "oldtok") {
		t.Error("token reset must not count as unchanged")
	}
	if a.paramsUnchanged(a.settings, "") {
		t.Error("missing token with subscribeArgo on must regenerate")
	}
	b := feedApp(t, "")
	b.warp, b.warpForce, b.subscribeToken = triTrue, true, "tok"
	before := b.settings
	before.warpForce = false
	if b.paramsUnchanged(before, "tok") {
		t.Error("warp reregister must not count as unchanged")
	}
}

// sb -d 选当前已关的流量统计全程回车：不改配置、不重生成。
func TestChangeParamsNoChangeSkipsRegen(t *testing.T) {
	a := installedFixture(t, "11\n\n")
	cfgBefore, _ := os.ReadFile(a.configFile())
	if code := a.changeParams(); code != 0 {
		t.Fatalf("changeParams no-change code=%d out:\n%s", code, outStr(a))
	}
	if !strings.Contains(outStr(a), "未变更") {
		t.Errorf("no-change message missing:\n%s", outStr(a))
	}
	cfgAfter, _ := os.ReadFile(a.configFile())
	if string(cfgBefore) != string(cfgAfter) {
		t.Error("no-change must not regenerate config")
	}
	if a.stats.or(false) {
		t.Error("stats was off, enter must keep it off")
	}
}

// sb -r 回车保持当前协议：不重生成。
func TestChangeProtocolsNoChangeSkipsRegen(t *testing.T) {
	a := installedFixture(t, "\n")
	cfgBefore, _ := os.ReadFile(a.configFile())
	if code := a.changeProtocols(); code != 0 {
		t.Fatalf("changeProtocols no-change code=%d out:\n%s", code, outStr(a))
	}
	if !strings.Contains(outStr(a), "未变更") {
		t.Errorf("no-change message missing:\n%s", outStr(a))
	}
	cfgAfter, _ := os.ReadFile(a.configFile())
	if string(cfgBefore) != string(cfgAfter) {
		t.Error("no-change must not regenerate config")
	}
}

// 改参落底聚合：agent 服务 restart 后未 active 时返回 1 明说未完全成功。
func TestRegenerateAggregatesSubFailure(t *testing.T) {
	requireRoot(t)
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("generate 证书需 openssl")
	}
	a := genFixture(t, true)
	dir := fakePATH(t, map[string]string{
		// sing-box active；其余（含 sing-box-agent）restart 成功但未 active
		"systemctl": `[ "$1" = is-active ] && [ "$3" != sing-box ] && exit 1; exit 0`,
		"iptables":  "exit 0",
		"ip6tables": "exit 0",
		"uname":     "echo x86_64",
	})
	os.Symlink(openssl, filepath.Join(dir, "openssl"))
	if code := a.regenerateAndRestart(); code != 1 {
		t.Fatalf("regenerate with inactive agent code=%d want 1, out:\n%s", code, outStr(a))
	}
	out := outStr(a) + a.errOut.(*strings.Builder).String()
	if !strings.Contains(out, "未完全成功") || !strings.Contains(out, "启动失败") {
		t.Errorf("partial failure summary missing:\n%s", out)
	}
}

// overrideFWDirs 持久化目录改指临时目录，返回 rules 目录。
func overrideFWDirs(t *testing.T) string {
	t.Helper()
	oldRules, oldSys := fwRulesDir, fwSysconfigDir
	fwRulesDir, fwSysconfigDir = t.TempDir(), t.TempDir()
	t.Cleanup(func() { fwRulesDir, fwSysconfigDir = oldRules, oldSys })
	return fwRulesDir
}

func TestOpenFirewallUfwNoDoubleInsert(t *testing.T) {
	rules := overrideFWDirs(t)
	log := filepath.Join(t.TempDir(), "cmds.log")
	fakePATH(t, map[string]string{
		"ufw": `case "$1" in
status) printf 'Status: active\n443/tcp ALLOW Anywhere\n443/tcp (v6) ALLOW Anywhere (v6)\n' ;;
allow) echo "ufw $@" >> ` + log + ` ;;
esac`,
		"iptables":  "echo iptables $@ >> " + log,
		"ip6tables": "echo ip6tables $@ >> " + log,
	})
	a := feedApp(t, "")
	a.pkg = "deb"
	if !a.openFirewall("443", "tcp") {
		t.Fatalf("ufw open should succeed:\\n%s", outStr(a))
	}
	cmds, _ := os.ReadFile(log)
	if !strings.Contains(string(cmds), "ufw allow 443/tcp") ||
		strings.Contains(string(cmds), "iptables") {
		t.Errorf("ufw success must not direct-insert iptables/ip6tables:\\n%s", cmds)
	}
	state, _ := os.ReadFile(a.installStateFile())
	if !strings.Contains(string(state), "fw|ufw|tcp|443|") ||
		strings.Contains(string(state), "fw|iptables|") {
		t.Errorf("only touched backend should be recorded:\\n%s", state)
	}
	if _, err := os.Stat(filepath.Join(rules, "rules.v4")); !os.IsNotExist(err) {
		t.Error("ufw path must not write iptables persistence files")
	}
}

func TestOpenFirewallUfwV6SupplementOnly(t *testing.T) {
	rules := overrideFWDirs(t)
	log := filepath.Join(t.TempDir(), "cmds.log")
	fakePATH(t, map[string]string{
		"ufw": `case "$1" in
status) printf 'Status: active\n443/tcp ALLOW Anywhere\n' ;;
allow) echo "ufw $@" >> ` + log + ` ;;
esac`,
		"iptables":       "echo iptables $@ >> " + log,
		"ip6tables":      `echo "ip6tables $@" >> ` + log + `; [ "$1" = -C ] && exit 1; exit 0`,
		"ip6tables-save": `printf '*filter\nCOMMIT\n'`,
	})
	a := feedApp(t, "")
	a.pkg = "deb"
	if !a.openFirewall("443", "tcp") {
		t.Fatalf("ufw+v6 supplement should succeed:\\n%s", outStr(a))
	}
	cmds, _ := os.ReadFile(log)
	if strings.Contains(string(cmds), "\niptables ") || strings.HasPrefix(string(cmds), "iptables ") {
		t.Errorf("v4 must not be double-inserted when ufw lacks v6:\\n%s", cmds)
	}
	if !strings.Contains(string(cmds), "ip6tables -A INPUT") {
		t.Errorf("ip6tables supplement missing:\\n%s", cmds)
	}
	if data, err := os.ReadFile(filepath.Join(rules, "rules.v6")); err != nil ||
		!strings.Contains(string(data), "COMMIT") {
		t.Errorf("ip6tables rule not persisted to rules.v6: %v %q", err, data)
	}
}

func TestOpenFirewallFirewalldNoDoubleInsert(t *testing.T) {
	overrideFWDirs(t)
	log := filepath.Join(t.TempDir(), "cmds.log")
	fakePATH(t, map[string]string{
		"firewall-cmd": `case "$*" in
*--state*) echo running ;;
*--query-port*) exit 1 ;;
*) echo "firewall-cmd $@" >> ` + log + ` ;;
esac`,
		"iptables":  "echo iptables $@ >> " + log,
		"ip6tables": "echo ip6tables $@ >> " + log,
	})
	a := feedApp(t, "")
	a.pkg = "rpm"
	if !a.openFirewall("443", "tcp") {
		t.Fatalf("firewalld open should succeed:\\n%s", outStr(a))
	}
	cmds, _ := os.ReadFile(log)
	if !strings.Contains(string(cmds), "--add-port=443/tcp") ||
		strings.Contains(string(cmds), "iptables") {
		t.Errorf("firewalld success must not direct-insert:\\n%s", cmds)
	}
	// permanent 成功但 reload 失败：如实失败、不直插双份
	fakePATH(t, map[string]string{
		"firewall-cmd": `case "$*" in
*--state*) echo running ;;
*--query-port*) exit 1 ;;
*--reload*) exit 1 ;;
*) echo "firewall-cmd $@" >> ` + log + ` ;;
esac`,
		"iptables": "echo iptables $@ >> " + log,
	})
	b := feedApp(t, "")
	b.pkg = "rpm"
	if b.openFirewall("8443", "udp") {
		t.Error("firewalld reload failure should fail")
	}
	cmds, _ = os.ReadFile(log)
	if strings.Contains(string(cmds), "iptables") {
		t.Errorf("reload failure must not direct-insert:\\n%s", cmds)
	}
}

func TestOpenFirewallIptablesPersist(t *testing.T) {
	rules := overrideFWDirs(t)
	fakePATH(t, map[string]string{
		"iptables":       `[ "$1" = -C ] && exit 1; exit 0`,
		"ip6tables":      `[ "$1" = -C ] && exit 1; exit 0`,
		"iptables-save":  `printf '*filter\n-A INPUT -p tcp --dport 443 -j ACCEPT\nCOMMIT\n'`,
		"ip6tables-save": `printf '*filter\nCOMMIT\n'`,
	})
	a := feedApp(t, "")
	a.pkg = "deb"
	if !a.openFirewall("443", "tcp") {
		t.Fatalf("iptables open should succeed:\\n%s", outStr(a))
	}
	for _, f := range []string{"rules.v4", "rules.v6"} {
		if data, err := os.ReadFile(filepath.Join(rules, f)); err != nil ||
			!strings.Contains(string(data), "COMMIT") {
			t.Errorf("%s not persisted: %v %q", f, err, data)
		}
	}
	if strings.Contains(outStr(a), "未能持久化") {
		t.Errorf("persisted rules must not warn:\\n%s", outStr(a))
	}
	// 无持久化机制：运行时已放行，明确警告不计失败
	fwRulesDir = filepath.Join(t.TempDir(), "no-such-dir")
	b := feedApp(t, "")
	b.pkg = "deb"
	if !b.openFirewall("443", "tcp") {
		t.Errorf("no persistence mechanism should warn, not fail:\\n%s", outStr(b))
	}
	if !strings.Contains(outStr(b), "未能持久化") {
		t.Errorf("persistence warning missing:\\n%s", outStr(b))
	}
	// 活跃后端失败且无 iptables 可退：计失败
	fakePATH(t, map[string]string{
		"ufw": `case "$1" in status) echo 'Status: active' ;; *) exit 1 ;; esac`,
	})
	c := feedApp(t, "")
	c.pkg = "deb"
	if c.openFirewall("443", "tcp") {
		t.Error("active ufw failing with no fallback should fail")
	}
}

func TestOpenFirewallPersistMechanisms(t *testing.T) {
	overrideFWDirs(t)
	log := filepath.Join(t.TempDir(), "cmds.log")
	ipt := `[ "$1" = -C ] && exit 1; exit 0`
	// netfilter-persistent 一把存双栈，不写 rules.v4
	fakePATH(t, map[string]string{
		"iptables":             ipt,
		"ip6tables":            ipt,
		"netfilter-persistent": "echo netfilter-persistent $@ >> " + log,
	})
	a := feedApp(t, "")
	a.pkg = "deb"
	if !a.openFirewall("443", "tcp") {
		t.Fatalf("open should succeed:\\n%s", outStr(a))
	}
	cmds, _ := os.ReadFile(log)
	if !strings.Contains(string(cmds), "netfilter-persistent save") ||
		strings.Contains(outStr(a), "未能持久化") {
		t.Errorf("netfilter-persistent save not used:\\n%s\\n%s", cmds, outStr(a))
	}
	// Alpine：rc-service save + rc-update add boot
	fakePATH(t, map[string]string{
		"iptables":   ipt,
		"ip6tables":  ipt,
		"rc-service": "echo rc-service $@ >> " + log,
		"rc-update":  "echo rc-update $@ >> " + log + `; [ "$1" = show ] && exit 0; exit 0`,
	})
	b := feedApp(t, "")
	b.pkg = "apk"
	writeFile(t, filepath.Join(b.initdDir, "iptables"), "#!/bin/sh\n")
	writeFile(t, filepath.Join(b.initdDir, "ip6tables"), "#!/bin/sh\n")
	if !b.openFirewall("443", "tcp") {
		t.Fatalf("alpine open should succeed:\\n%s", outStr(b))
	}
	cmds, _ = os.ReadFile(log)
	for _, want := range []string{"rc-service iptables save", "rc-service ip6tables save",
		"rc-update add iptables boot", "rc-update add ip6tables boot"} {
		if !strings.Contains(string(cmds), want) {
			t.Errorf("alpine persist missing %q:\\n%s", want, cmds)
		}
	}
	if strings.Contains(outStr(b), "未能持久化") {
		t.Errorf("alpine persisted must not warn:\\n%s", outStr(b))
	}
}

// manual 启停持久语义与 systemd enable/disable --now 对齐，
// manualRestart 停止失败不启动不报成功。
func fakeOpenRC(t *testing.T, stopFails, addFails bool) (a *app, running, runlevel, log string) {
	t.Helper()
	dir := t.TempDir()
	running, runlevel = filepath.Join(dir, "running"), filepath.Join(dir, "runlevel")
	log = filepath.Join(dir, "cmds.log")
	stop := "/bin/rm -f " + running
	if stopFails {
		stop = "exit 1"
	}
	add := ": > " + runlevel
	if addFails {
		add = "exit 1"
	}
	fakePATH(t, map[string]string{
		"rc-service": `echo "rc-service $@" >> ` + log + `
case "$2" in
status) [ -f ` + running + ` ] ;;
start) : > ` + running + ` ;;
stop) ` + stop + ` ;;
esac`,
		"rc-update": `echo "rc-update $@" >> ` + log + `
case "$1" in
show) [ -f ` + runlevel + ` ] && echo 'sing-box | default' ;;
add) ` + add + ` ;;
del) /bin/rm -f ` + runlevel + ` ;;
esac`,
	})
	a = feedApp(t, "")
	a.pkg = "deb" // ensureOpenRC 只在 Alpine 轨触发，本测只验 manual 语义
	writeFile(t, filepath.Join(a.initdDir, "sing-box"), "#!/bin/sh\n")
	return a, running, runlevel, log
}

func TestManualStopStartPersistent(t *testing.T) {
	a, running, runlevel, _ := fakeOpenRC(t, false, false)
	writeFile(t, running, "1")
	writeFile(t, runlevel, "1")
	if !a.manualStop("sing-box", "sing-box") {
		t.Fatalf("manualStop should succeed:\\n%s", outStr(a))
	}
	if _, err := os.Stat(running); !os.IsNotExist(err) {
		t.Error("service should be stopped")
	}
	if _, err := os.Stat(runlevel); !os.IsNotExist(err) {
		t.Error("manualStop must remove boot registration (toggle off survives reboot)")
	}
	// 未运行但已注册：manualStop 仍移除自启
	writeFile(t, runlevel, "1")
	if !a.manualStop("sing-box", "sing-box") {
		t.Error("manualStop of stopped-but-enabled should succeed")
	}
	if _, err := os.Stat(runlevel); !os.IsNotExist(err) {
		t.Error("stopped-but-enabled service must lose boot registration")
	}
	if !a.manualStart("sing-box", "sing-box") {
		t.Fatalf("manualStart should succeed:\\n%s", outStr(a))
	}
	if _, err := os.Stat(running); err != nil {
		t.Error("service should be running after manualStart")
	}
	if _, err := os.Stat(runlevel); err != nil {
		t.Error("manualStart must register boot autostart")
	}
}

func TestManualRestartStopFailure(t *testing.T) {
	a, running, runlevel, log := fakeOpenRC(t, true, false)
	writeFile(t, running, "1")
	writeFile(t, runlevel, "1")
	if a.manualRestart("sing-box", "sing-box") {
		t.Error("manualRestart must fail when stop fails (old process, old config)")
	}
	cmds, _ := os.ReadFile(log)
	if strings.Contains(string(cmds), "rc-service sing-box start") {
		t.Errorf("must not start after failed stop:\\n%s", cmds)
	}
	if !strings.Contains(outStr(a), "未重启") {
		t.Errorf("not-restarted warning missing:\\n%s", outStr(a))
	}
	if _, err := os.Stat(runlevel); err != nil {
		t.Error("failed stop must keep boot registration")
	}
}

func TestManualStartRegisterFailure(t *testing.T) {
	a, running, _, _ := fakeOpenRC(t, false, true)
	if a.manualStart("sing-box", "sing-box") {
		t.Error("manualStart must fail when boot registration fails")
	}
	if _, err := os.Stat(running); err != nil {
		t.Error("service should still be started at runtime")
	}
	if !strings.Contains(outStr(a), "开机自启注册失败") {
		t.Errorf("registration warning missing:\\n%s", outStr(a))
	}
}
