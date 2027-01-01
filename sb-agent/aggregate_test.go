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
	// 无任何防火墙后端：放行失败返回 false（不再只警告）
	fakePATH(t, map[string]string{})
	a := feedApp(t, "")
	if a.openFirewall("443", "tcp") {
		t.Error("openFirewall with no backend should fail")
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
