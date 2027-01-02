package main

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 交互/安装关键路径流程测试：stdin 注入驱动菜单/向导/改参数，
// 外部命令（systemctl/apt-get/sysctl 等）用 PATH 假脚本隔离，
// 不碰真实系统、不走网络（国家探测预置为已完成）。

func feedApp(t *testing.T, input string) *app {
	t.Helper()
	a := testApp(t)
	a.in = bufio.NewReader(strings.NewReader(input))
	a.countryDetected, a.countryCode = true, "JP" // 不走网络探测
	a.binPath = filepath.Join(a.configDir, "no-sing-box")
	a.systemdDir = filepath.Join(a.configDir, "systemd")
	a.initdDir = filepath.Join(a.configDir, "initd")
	a.runDir = filepath.Join(a.configDir, "run")
	a.sbPath = filepath.Join(a.configDir, "sb")
	for _, d := range []string{a.systemdDir, a.initdDir, a.runDir} {
		os.MkdirAll(d, 0o755)
	}
	return a
}

func outStr(a *app) string { return a.out.(*strings.Builder).String() }

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("checkRoot 路径需 root（CI 非 root 跳过）")
	}
}

// fakePATH 把假命令脚本放进 PATH 最前（仅假目录， hermetic）：
// scripts 为 name -> sh 脚本体（不含 shebang）。
func fakePATH(t *testing.T, scripts map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range scripts {
		if err := os.WriteFile(filepath.Join(dir, name),
			[]byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	return dir
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// installedFixture 已装状态：config + last-args + 订阅产物齐全。
func installedFixture(t *testing.T, input string) *app {
	t.Helper()
	a := feedApp(t, input)
	a.ensureDirs()
	writeFile(t, a.configFile(),
		`{"inbounds":[{"type":"vless","tag":"xtls-reality","listen_port":443,"users":[{"uuid":"11111111-2222-3333-4444-555555555555"}]}]}`)
	writeFile(t, a.lastArgsFile(), "ARGO='true'\nSUBSCRIBE_ARGO='true'\n")
	writeFile(t, a.subInfoFile(), "INFO-DETAIL\n")
	writeFile(t, a.subTxtFile(), "vless://link1\n")
	writeFile(t, a.subB64File(), "djFsZXNzOi8vbGluazE=\n")
	writeFile(t, a.clientConfigFile(), `{"outbounds":[]}`)
	writeFile(t, a.argoDomainFile(), "abc-def.trycloudflare.com\n")
	writeFile(t, a.subscribeTokenFile(), "tok123\n")
	return a
}

func TestMainMenuExitAndInvalid(t *testing.T) {
	a := feedApp(t, "x\n11\n0\n")
	a.mainMenu()
	out := outStr(a)
	for _, want := range []string{"极速安装", "自定义安装", "查看节点信息", "修改参数",
		"卸载", "退出", "未安装", "无隧道", "请输入正确数字"} {
		if !strings.Contains(out, want) {
			t.Errorf("menu output missing %q:\n%s", want, out)
		}
	}
}

func TestMainMenuEOF(t *testing.T) {
	a := feedApp(t, "")
	a.mainMenu() // EOF 直接返回，不死循环
	if !strings.Contains(outStr(a), "请选择") && !strings.Contains(a.errOut.(*strings.Builder).String(), "请选择") {
		t.Error("menu prompt missing")
	}
}

func TestMainMenuNodesAndToggleGuard(t *testing.T) {
	// 3=看节点（未装提示）6=启停 sing-box（未装拦截）9=统计（未装）0=退出
	a := feedApp(t, "3\n6\n9\n0\n")
	a.mainMenu()
	out := outStr(a)
	if !strings.Contains(out, "还没有安装") {
		t.Errorf("expected not-installed guidance:\n%s", out)
	}
}

func TestMenuStatusLineInstalled(t *testing.T) {
	a := installedFixture(t, "")
	writeFile(t, a.statsStateFile(),
		`{"offset_up":1024,"last_up":1024,"offset_down":2048,"last_down":0}`)
	line := a.menuStatusLine("1.14.0")
	for _, want := range []string{"1 协议", "abc-def.trycloudflare.com", "累计", "sing-box v1.14.0", agentVersion} {
		if !strings.Contains(line, want) {
			t.Errorf("status line %q missing %q", line, want)
		}
	}
	if got := a.menuStatusLine(""); !strings.Contains(got, "sing-box 未装") {
		t.Errorf("empty version status: %q", got)
	}
	if a.menuInstalledVersion() != "" {
		t.Error("missing binary should report empty version")
	}
	if isTTY(nil) {
		t.Error("isTTY(nil) should be false")
	}
	if pidAlive(0) || pidAlive(-1) || !pidAlive(os.Getpid()) {
		t.Error("pidAlive wrong")
	}
	if procCmdline(os.Getpid()) == "" {
		t.Error("procCmdline self empty")
	}
	if a.pidfileRunning("sing-box") {
		t.Error("no pidfile should not be running")
	}
	if a.menuServiceRunning("sing-box") {
		t.Error("no sing-box process should not be running")
	}
}

// 临时隧道 cloudflared argv 不含 configDir：靠 exe 在 configDir
// 下判定运行（菜单/pidfile/卸载验死共用）；别处同名进程不算。
func TestTempTunnelProcDetection(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep binary")
	}
	a := feedApp(t, "")
	start := func(dir string) *exec.Cmd {
		data, err := os.ReadFile(sleep)
		if err != nil {
			t.Fatal(err)
		}
		bin := filepath.Join(dir, "cloudflared")
		if err := os.WriteFile(bin, data, 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "30")
		cmd.Args[0] = "cloudflared" // 临时隧道形态：cmdline 无 configDir
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
		return cmd
	}
	ours := start(a.configDir)
	found := false
	for i := 0; i < 50 && !found; i++ {
		for _, pid := range a.configDirProcesses() {
			found = found || pid == ours.Process.Pid
		}
		if !found {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if !found {
		t.Error("configDirProcesses missed temp-tunnel cloudflared (uninstall would leak orphan)")
	}
	os.WriteFile(filepath.Join(a.runDir, "sing-box-argo.pid"),
		[]byte(strconv.Itoa(ours.Process.Pid)), 0o644)
	if !a.pidfileRunning("argo") || !a.menuServiceRunning("argo") {
		t.Error("temp-tunnel cloudflared should read as running in menu/pidfile")
	}
	other := start(t.TempDir())
	os.WriteFile(filepath.Join(a.runDir, "sing-box-argo.pid"),
		[]byte(strconv.Itoa(other.Process.Pid)), 0o644)
	if a.pidfileRunning("argo") {
		t.Error("foreign cloudflared pidfile should not read as ours")
	}
	for _, pid := range a.configDirProcesses() {
		if pid == other.Process.Pid {
			t.Error("foreign cloudflared counted as configDir process")
		}
	}
}

// 向导默认全程回车、汇总确认取消：不落任何改动。
func TestCustomInstallDefaultCancel(t *testing.T) {
	a := feedApp(t, "\n\n\n\n\n\n\nn\n")
	a.customInstall()
	out := outStr(a)
	for _, want := range []string{"自定义安装", "汇总确认", "Argo：临时隧道",
		"CDN 优选", "已取消，未做任何改动", "xtls-reality", "vless-ws-tls Argo 回环"} {
		if !strings.Contains(out, want) {
			t.Errorf("wizard output missing %q:\n%s", want, out)
		}
	}
	if a.protocols != defaultProtocols() {
		t.Errorf("protocols = %q", a.protocols)
	}
	if _, err := os.Stat(a.configFile()); !os.IsNotExist(err) {
		t.Error("cancelled wizard must not write config")
	}
}

// 向导手动端口 + NAT 映射 + Realm + 关 Argo，汇总取消后断言落值。
func TestCustomInstallManualNATRealm(t *testing.T) {
	// bcd -> 手动端口 8443,,9443 -> Argo 关(4) -> NAT y 起始 59876
	// -> Realm y + URL/token 回车 -> 节点名 mynode -> SNI -> 确认 n
	a := feedApp(t, "bcd\n2\n8443,,9443\n4\ny\n59876\ny\n\n\nmynode\nexample.com\nn\n")
	a.customInstall()
	if a.protocols != "xtls-reality,hysteria2,anytls-reality" {
		t.Errorf("protocols = %q", a.protocols)
	}
	if a.ports != "8443,,9443" {
		t.Errorf("ports = %q", a.ports)
	}
	if a.portMap != "59876,59877,59878" {
		t.Errorf("portMap = %q, want dedup-by-internal sequence", a.portMap)
	}
	if a.argo.or(true) {
		t.Error("argo should be off")
	}
	if !a.hy2Realm.or(false) || a.hy2RealmURL == "" || a.hy2RealmToken == "" {
		t.Errorf("realm not set: %v %q %q", a.hy2Realm, a.hy2RealmURL, a.hy2RealmToken)
	}
	if a.nodeName != "mynode" || a.sni != "example.com" {
		t.Errorf("node/sni = %q/%q", a.nodeName, a.sni)
	}
	if !strings.Contains(outStr(a), "Argo：关") {
		t.Errorf("summary should show argo off:\n%s", outStr(a))
	}
}

// 只选 ws：跳过端口/NAT/SNI 步，关 Argo 被拦回重选。
func TestCustomInstallWSOnly(t *testing.T) {
	a := feedApp(t, "h\n4\n3\n\nn\n")
	a.customInstall()
	out := outStr(a)
	if !strings.Contains(out, "只选了 vless-ws-tls，关闭 Argo 没法装") {
		t.Errorf("ws-only argo-off should be rejected:\n%s", out)
	}
	if strings.Contains(out, "NAT/LXC") || strings.Contains(out, "节点名与 SNI") {
		t.Errorf("ws-only should skip NAT/SNI steps:\n%s", out)
	}
	if !a.argo.or(false) {
		t.Error("argo should end up on (temp)")
	}
}

func TestCustomInstallEOFAndInvalidLetters(t *testing.T) {
	a := feedApp(t, "")
	a.customInstall() // 首步 EOF 直接返回
	b := feedApp(t, "zz\nb\n\n\n\n\n\nn\n")
	b.customInstall()
	if b.protocols != "xtls-reality" {
		t.Errorf("invalid-then-valid letters: protocols=%q", b.protocols)
	}
}

func TestPortMapWizardDefaultAll(t *testing.T) {
	a := feedApp(t, "\n\n59876\n\n\n\n\n")
	if code := a.portMapWizard(); code != 0 {
		t.Fatalf("code=%d out:\n%s", code, outStr(a))
	}
	out := outStr(a)
	// 共用内网端口共用外网：443->59876 两协议，8443->59877 两协议，ws 空位
	if !strings.Contains(out, "--port-map 59876,59876,59877,59877,59878,59879,") {
		t.Errorf("port-map command wrong:\n%s", out)
	}
	if !strings.Contains(out, "generate-config --protocols a ") {
		t.Errorf("letters in command wrong:\n%s", out)
	}
}

func TestPortMapWizardManualPerItem(t *testing.T) {
	// bcd 手动端口，逐项填外网：10000 / 回车同号 / 10002
	a := feedApp(t, "bcd\n2\n8443,,9443\n\n10000\n\n10002\n")
	if code := a.portMapWizard(); code != 0 {
		t.Fatalf("code=%d", code)
	}
	if !strings.Contains(outStr(a), "--port-map 10000,,10002") {
		t.Errorf("per-item map wrong:\n%s", outStr(a))
	}
	if !strings.Contains(outStr(a), "--ports 8443,,9443") {
		t.Errorf("manual ports flag missing:\n%s", outStr(a))
	}
}

func TestPortMapWizardOverflowAndSkip(t *testing.T) {
	a := feedApp(t, "bd\n1\n65535\n\n")
	if code := a.portMapWizard(); code != 1 {
		t.Errorf("overflow code=%d, want 1", code)
	}
	if !strings.Contains(outStr(a), "超出 65535") {
		t.Errorf("overflow message missing:\n%s", outStr(a))
	}
	b := feedApp(t, "b\n1\n50000\n-\n")
	if code := b.portMapWizard(); code != 0 {
		t.Fatalf("skip code=%d", code)
	}
	if !strings.Contains(outStr(b), "--port-map \n") && !strings.Contains(outStr(b), "--port-map  ") {
		t.Errorf("skipped mapping should be empty:\n%s", outStr(b))
	}
	c := feedApp(t, "")
	if code := c.portMapWizard(); code != 1 {
		t.Errorf("EOF code=%d, want 1", code)
	}
}

func TestArgoGuideSelectModes(t *testing.T) {
	// Json：保留已有域名
	a := feedApp(t, "1\n\n{\"AccountTag\":\"x\",\"TunnelSecret\":\"s\",\"TunnelID\":\"i\"}\n")
	a.argoDomain = "tun.example.com"
	if !a.argoGuideSelect() || !a.isArgoJSONAuth() || a.argoDomain != "tun.example.com" {
		t.Errorf("json mode: auth=%q domain=%q", a.argoAuth, a.argoDomain)
	}
	// Token
	tok := strings.Repeat("A", 130)
	b := feedApp(t, "2\nsub.example.com\n"+tok+"\n")
	if !b.argoGuideSelect() || b.argoAuth != tok || b.argoDomain != "sub.example.com" {
		t.Errorf("token mode: domain=%q authlen=%d", b.argoDomain, len(b.argoAuth))
	}
	// 临时：清固定凭据
	c := feedApp(t, "9\n3\n") // 无效输入重试
	c.argoAuth, c.argoDomain = tok, "old.example.com"
	if !c.argoGuideSelect() || c.argoAuth != "" || c.argoDomain != "" || !c.argo.or(false) {
		t.Errorf("temp mode: auth=%q domain=%q argo=%v", c.argoAuth, c.argoDomain, c.argo)
	}
	// 关
	d := feedApp(t, "4\n")
	if !d.argoGuideSelect() || d.argo.or(true) {
		t.Errorf("off mode: argo=%v", d.argo)
	}
	// EOF
	e := feedApp(t, "")
	if e.argoGuideSelect() {
		t.Error("EOF should return false")
	}
}

func paramAction(t *testing.T, a *app, num int) (bool, int) {
	t.Helper()
	for _, it := range a.paramItems() {
		if it.num == num {
			return it.action()
		}
	}
	t.Fatalf("param item %d not found", num)
	return false, 0
}

// 改参数 15 项动作逐项驱动（只验落值与 regen 信号，不真重生成）。
func TestParamItemsActions(t *testing.T) {
	cases := []struct {
		num    int
		input  string
		preset func(a *app)
		check  func(t *testing.T, a *app, regen bool, code int)
	}{
		{1, "1\n", func(a *app) { a.ports = "8443" },
			func(t *testing.T, a *app, regen bool, _ int) {
				if !regen || a.ports != "" {
					t.Errorf("restore CF443: ports=%q regen=%v", a.ports, regen)
				}
			}},
		{1, "2\n443,443\n", nil,
			func(t *testing.T, a *app, regen bool, _ int) {
				if !regen || a.ports != "443,443" || !a.cliPortsSet {
					t.Errorf("manual ports: %q cliSet=%v", a.ports, a.cliPortsSet)
				}
			}},
		{2, "cdn.example.com\n", nil,
			func(t *testing.T, a *app, regen bool, _ int) {
				if !regen || a.sni != "cdn.example.com" {
					t.Errorf("sni=%q", a.sni)
				}
			}},
		{3, "-\n", func(a *app) { a.nodeName = "old" },
			func(t *testing.T, a *app, regen bool, _ int) {
				if !regen || a.nodeName != "" || !a.nodeForceAuto {
					t.Errorf("node auto: %q forceAuto=%v", a.nodeName, a.nodeForceAuto)
				}
			}},
		{3, "newname\n", nil,
			func(t *testing.T, a *app, regen bool, _ int) {
				if a.nodeName != "newname" || !a.nodeManual {
					t.Errorf("node=%q manual=%v", a.nodeName, a.nodeManual)
				}
			}},
		{6, "salamander\n", nil,
			func(t *testing.T, a *app, regen bool, _ int) {
				if a.hy2Obfs != "salamander" {
					t.Errorf("obfs=%q", a.hy2Obfs)
				}
			}},
		{7, "203.0.113.9\n", nil,
			func(t *testing.T, a *app, regen bool, _ int) {
				if a.serverIP != "203.0.113.9" || a.serverIPOver != "203.0.113.9" {
					t.Errorf("ip=%q over=%q", a.serverIP, a.serverIPOver)
				}
			}},
		{7, "-\n", func(a *app) { a.serverIP, a.serverIPOver = "1.2.3.4", "1.2.3.4" },
			func(t *testing.T, a *app, regen bool, _ int) {
				if a.serverIP != "" || a.serverIPOver != "" {
					t.Errorf("ip auto: %q/%q", a.serverIP, a.serverIPOver)
				}
			}},
		{4, "0\n", nil,
			func(t *testing.T, a *app, regen bool, _ int) {
				if a.cdn != "off" {
					t.Errorf("cdn=%q want off", a.cdn)
				}
			}},
		{4, "1\n2\n", nil,
			func(t *testing.T, a *app, regen bool, _ int) {
				if a.cdn != "2" {
					t.Errorf("cdn choice=%q", a.cdn)
				}
			}},
		{5, "3\n", nil,
			func(t *testing.T, a *app, regen bool, _ int) {
				if !regen || !a.argo.or(false) {
					t.Errorf("argo temp: regen=%v argo=%v", regen, a.argo)
				}
			}},
		{8, "false\n", nil,
			func(t *testing.T, a *app, regen bool, _ int) {
				if a.subscribe.or(true) {
					t.Error("subscribe should be off")
				}
			}},
		{10, "2\n", nil,
			func(t *testing.T, a *app, regen bool, _ int) {
				if a.subscribeArgo.or(true) {
					t.Error("subscribeArgo should be off")
				}
			}},
		{10, "3\n", func(a *app) { a.subscribeToken = "oldtok" },
			func(t *testing.T, a *app, regen bool, _ int) {
				if a.subscribeToken != "" || !a.subscribeArgo.or(false) {
					t.Errorf("token reset: tok=%q subArgo=%v", a.subscribeToken, a.subscribeArgo)
				}
			}},
		{13, "1\n", nil,
			func(t *testing.T, a *app, regen bool, _ int) {
				if !a.dynamicSub.or(false) {
					t.Error("dynamicSub should be on")
				}
			}},
		{14, "2\n", func(a *app) { a.autoUpdate = triTrue },
			func(t *testing.T, a *app, regen bool, _ int) {
				if a.autoUpdate.or(true) {
					t.Error("autoUpdate should be off")
				}
			}},
		{9, "1\n", func(a *app) { a.clientTemplate = "https://x.example.com/t" },
			func(t *testing.T, a *app, regen bool, _ int) {
				if a.clientTemplate != "" {
					t.Errorf("template=%q want default", a.clientTemplate)
				}
			}},
		{9, "2\nhttps://tpl.example.com/sing-box\n", nil,
			func(t *testing.T, a *app, regen bool, _ int) {
				if a.clientTemplate != "https://tpl.example.com/sing-box" {
					t.Errorf("template=%q", a.clientTemplate)
				}
			}},
		{9, "3\n/tmp/tpl.json\n", nil,
			func(t *testing.T, a *app, regen bool, _ int) {
				if a.clientTemplate != "/tmp/tpl.json" {
					t.Errorf("template=%q", a.clientTemplate)
				}
			}},
		{11, "2\n", nil,
			func(t *testing.T, a *app, regen bool, _ int) {
				if a.stats.or(true) {
					t.Error("stats should be off")
				}
			}},
		{11, "3\nn\n", nil,
			func(t *testing.T, a *app, regen bool, code int) {
				if regen || code != 0 {
					t.Errorf("stats reset cancel: regen=%v code=%d", regen, code)
				}
			}},
		{12, "1\n", func(a *app) { a.hy2Hopping = "20000:30000" },
			func(t *testing.T, a *app, regen bool, _ int) {
				if !a.hy2Realm.or(false) || a.hy2Hopping != "" {
					t.Errorf("realm on: %v hopping=%q", a.hy2Realm, a.hy2Hopping)
				}
			}},
		{12, "2\n", func(a *app) { a.hy2Realm = triTrue },
			func(t *testing.T, a *app, regen bool, _ int) {
				if a.hy2Realm.or(true) {
					t.Error("realm should be off")
				}
			}},
		{15, "2\n", func(a *app) { a.warp = triTrue },
			func(t *testing.T, a *app, regen bool, _ int) {
				if a.warp.or(true) {
					t.Error("warp should be off")
				}
			}},
		{15, "3\n", nil,
			func(t *testing.T, a *app, regen bool, _ int) {
				if !a.warp.or(false) || !a.warpForce {
					t.Errorf("warp reregister: %v force=%v", a.warp, a.warpForce)
				}
			}},
	}
	for _, c := range cases {
		a := feedApp(t, c.input)
		a.protocols = defaultProtocols()
		if c.preset != nil {
			c.preset(a)
		}
		regen, code := paramAction(t, a, c.num)
		c.check(t, a, regen, code)
	}
	// Realm 自定义：realm_id 输入等于 UUID 时强制轮换
	a := feedApp(t, "3\n\n\n11111111-2222-3333-4444-555555555555\n")
	a.uuidOverride = "11111111-2222-3333-4444-555555555555"
	regen, _ := paramAction(t, a, 12)
	if !regen || a.hy2RealmID == "" || a.hy2RealmID == a.uuidOverride {
		t.Errorf("realm custom rotate: id=%q", a.hy2RealmID)
	}
	// EOF 取消不 regen
	b := feedApp(t, "")
	if regen, code := paramAction(t, b, 2); regen || code != 0 {
		t.Errorf("EOF cancel: regen=%v code=%d", regen, code)
	}
}

func TestPrintChangeParamsMenu(t *testing.T) {
	a := feedApp(t, "")
	a.argo, a.argoDomain = triTrue, "tun.example.com"
	a.argoAuth = `{"TunnelID":"i","TunnelSecret":"s"}`
	a.cdn = "off"
	a.hy2Realm, a.hy2RealmURL = triTrue, "https://realm.hy2.io"
	a.printChangeParamsMenu(a.paramItems())
	out := outStr(a)
	for _, want := range []string{"修改参数", "【协议/端口】", "【隧道/订阅】", "【高级】",
		"固定隧道 Json tun.example.com", "关（Argo ws 连接地址=隧道域名）",
		"1. 端口", "15. WARP 出站", "0. 完成"} {
		if !strings.Contains(out, want) {
			t.Errorf("params menu missing %q:\n%s", want, out)
		}
	}
}

func TestChangeParamsAndProtocolsGuards(t *testing.T) {
	a := feedApp(t, "0\n")
	if code := a.changeParams(); code != 1 {
		t.Errorf("not installed changeParams=%d want 1", code)
	}
	if code := a.changeProtocols(); code != 1 {
		t.Errorf("not installed changeProtocols=%d want 1", code)
	}
	b := installedFixture(t, "0\n")
	if code := b.changeParams(); code != 0 {
		t.Errorf("changeParams return=%d want 0", code)
	}
	if !strings.Contains(outStr(b), "请选择要改的编号") &&
		!strings.Contains(b.errOut.(*strings.Builder).String(), "请选择要改的编号") {
		t.Error("changeParams prompt missing")
	}
	c := installedFixture(t, "")
	if code := c.changeProtocols(); code != 0 {
		t.Errorf("changeProtocols EOF=%d want 0", code)
	}
	// 只选 ws 且拒绝开 Argo（last-args ARGO=false）
	d := installedFixture(t, "h\nn\n")
	writeFile(t, d.lastArgsFile(), "ARGO='false'\n")
	if code := d.changeProtocols(); code != 1 {
		t.Errorf("ws-only decline argo=%d want 1, out:\n%s", code, outStr(d))
	}
}

func TestShowNodesSlimAndFull(t *testing.T) {
	a := installedFixture(t, "")
	if code := a.showNodes(); code != 0 {
		t.Fatalf("showNodes slim=%d out:\n%s", code, outStr(a))
	}
	out := outStr(a)
	for _, want := range []string{"订阅链接：https://abc-def.trycloudflare.com/tok123/sub",
		"vless://link1", "ws 连接地址", "sb -n --full", "完整客户端配置"} {
		if !strings.Contains(out, want) {
			t.Errorf("showNodes slim missing %q:\n%s", want, out)
		}
	}
	b := installedFixture(t, "")
	b.nodesFull = true
	if code := b.showNodes(); code != 0 {
		t.Fatalf("showNodes full=%d", code)
	}
	out = outStr(b)
	for _, want := range []string{"INFO-DETAIL", "订阅 base64", "djFsZXNzOi8vbGluazE="} {
		if !strings.Contains(out, want) {
			t.Errorf("showNodes full missing %q:\n%s", want, out)
		}
	}
	// Argo 关：订阅链接无
	c := installedFixture(t, "")
	writeFile(t, c.lastArgsFile(), "ARGO='false'\n")
	if code := c.showNodes(); code != 0 {
		t.Fatalf("showNodes argo off=%d", code)
	}
	if !strings.Contains(outStr(c), "订阅链接：无") {
		t.Errorf("argo off subscription line:\n%s", outStr(c))
	}
}

func TestToggleServiceArgoNotConfigured(t *testing.T) {
	requireRoot(t)
	a := feedApp(t, "")
	if code := a.toggleService("argo", "Argo"); code != 1 {
		t.Errorf("argo not configured=%d want 1", code)
	}
	if !strings.Contains(outStr(a), "Argo 还没有配置") {
		t.Errorf("message missing:\n%s", outStr(a))
	}
}

func TestToggleServiceSystemdFake(t *testing.T) {
	requireRoot(t)
	state := filepath.Join(t.TempDir(), "active")
	writeFile(t, state, "0\n")
	fakePATH(t, map[string]string{
		"systemctl": fmt.Sprintf(`
case "$1" in
is-active) read v < %s; [ "$v" = 1 ] ;;
enable|start) echo 1 > %s ;;
disable|stop) echo 0 > %s ;;
esac`, state, state, state),
	})
	a := feedApp(t, "")
	a.pkg = "deb" // 非 Alpine 走 systemd 轨（toggle 内 detectOS 会按本机重设，见下）
	// detectOS 按 /etc/os-release 定 pkg；本机/CI 均为非 Alpine 时走 systemctl。
	if a.isAlpine() {
		t.Skip("Alpine 走 OpenRC 轨，本测试只验 systemd 轨")
	}
	if code := a.toggleService("sing-box", "Sing-box"); code != 0 {
		t.Fatalf("start code=%d out:\n%s", code, outStr(a))
	}
	if b, _ := os.ReadFile(state); strings.TrimSpace(string(b)) != "1" {
		t.Errorf("service should be active after start toggle, state=%q", b)
	}
	if code := a.toggleService("sing-box", "Sing-box"); code != 0 {
		t.Fatalf("stop code=%d", code)
	}
	if b, _ := os.ReadFile(state); strings.TrimSpace(string(b)) != "0" {
		t.Errorf("service should be inactive after stop toggle, state=%q", b)
	}
}

func TestDoStatusFake(t *testing.T) {
	fakePATH(t, map[string]string{
		"systemctl": `echo "sing-box.service - active (running)"; exit 0`,
	})
	a := feedApp(t, "")
	writeFile(t, a.binPath, "#!/bin/sh\necho 'sing-box version 1.14.0'\n")
	os.Chmod(a.binPath, 0o755)
	a.pkg = "deb"
	if a.isAlpine() {
		t.Skip("Alpine 状态路径不同")
	}
	a.doStatus()
	out := outStr(a)
	if !strings.Contains(out, "sing-box version 1.14.0") || !strings.Contains(out, "active (running)") {
		t.Errorf("status output:\n%s", out)
	}
	b := feedApp(t, "")
	b.pkg = "deb"
	b.doStatus()
	if !strings.Contains(outStr(b), "二进制无法执行") {
		t.Errorf("missing binary status:\n%s", outStr(b))
	}
}

func TestInstallDepsAndOptimizeFake(t *testing.T) {
	log := filepath.Join(t.TempDir(), "cmds.log")
	fakePATH(t, map[string]string{
		"apt-get": "echo apt-get \"$@\" >> " + log,
		"sysctl":  "echo sysctl \"$@\" >> " + log,
	})
	a := feedApp(t, "")
	a.pkg = "deb"
	a.installDeps()
	a.sysctlConf = filepath.Join(a.configDir, "sysctl.conf")
	writeFile(t, a.sysctlConf, "#net.core.default_qdisc=fq\nnet.ipv4.tcp_fastopen=3\n")
	a.optimizeSystem()
	data, _ := os.ReadFile(a.sysctlConf)
	for _, kv := range sysctlPairs {
		if !strings.Contains(string(data), kv.key+"="+kv.val) {
			t.Errorf("sysctl missing %s=%s:\n%s", kv.key, kv.val, data)
		}
	}
	if _, err := os.Stat(filepath.Join(a.systemdDir, "sing-box.service.d/limits.conf")); err != nil {
		t.Errorf("limits drop-in missing: %v", err)
	}
	state, _ := os.ReadFile(a.installStateFile())
	if !strings.Contains(string(state), "sysctl|net.core.default_qdisc|0|") ||
		!strings.Contains(string(state), "sysctl|net.ipv4.tcp_fastopen|1|3") {
		t.Errorf("install-state records wrong:\n%s", state)
	}
	// 二次运行幂等：不重复追加
	a.optimizeSystem()
	data2, _ := os.ReadFile(a.sysctlConf)
	if strings.Count(string(data2), "\nnet.core.default_qdisc=fq\n") != 1 {
		t.Errorf("optimize not idempotent:\n%s", data2)
	}
	cmds, _ := os.ReadFile(log)
	if !strings.Contains(string(cmds), "apt-get install") {
		t.Errorf("apt-get not invoked:\n%s", cmds)
	}
	// 未知包管理器只警告
	b := feedApp(t, "")
	b.pkg = "tar"
	b.installDeps()
	if !strings.Contains(outStr(b), "未知包管理器") {
		t.Errorf("unknown pkg warning missing:\n%s", outStr(b))
	}
}

func TestDoUninstallCancelAndFull(t *testing.T) {
	requireRoot(t)
	a := installedFixture(t, "n\n")
	if code := a.doUninstall(); code != 0 {
		t.Fatalf("cancel code=%d", code)
	}
	if _, err := os.Stat(a.configDir); err != nil {
		t.Error("cancel must keep configDir")
	}

	rules := overrideFWDirs(t)
	writeFile(t, filepath.Join(rules, "rules.v4"),
		"*filter\n-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\nCOMMIT\n")
	log := filepath.Join(t.TempDir(), "cmds.log")
	fakePATH(t, map[string]string{
		"apt-get":             "echo apt-get \"$@\" >> " + log,
		"systemctl":           "echo systemctl \"$@\" >> " + log + "; [ \"$1\" = is-active ] && exit 1; exit 0",
		"sysctl":              "echo sysctl \"$@\" >> " + log,
		"firewall-cmd":        "echo firewall-cmd \"$@\" >> " + log,
		"iptables":            "echo iptables \"$@\" >> " + log + "; [ \"$1\" = -C ] && exit 1; exit 0",
		"ip6tables":           "echo ip6tables \"$@\" >> " + log + "; [ \"$1\" = -C ] && exit 1; exit 0",
		"ufw":                 "echo ufw \"$@\" >> " + log,
		"journalctl":          "exit 0",
		"rc-service":          "exit 1",
		"rc-update":           "exit 0",
		"systemd-detect-virt": "echo container",
	})
	b := installedFixture(t, "y\n")
	b.sysctlConf = filepath.Join(b.configDir, "sysctl.conf")
	writeFile(t, b.sysctlConf,
		"net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\nfs.file-max=1000000\n")
	// qdisc 原本就有且等于优化值 -> 保留；bbr/file-max 是脚本加的 -> 删
	writeFile(t, b.installStateFile(),
		"sysctl|net.core.default_qdisc|1|fq\nsysctl|net.ipv4.tcp_congestion_control|0|\nsysctl|fs.file-max|1|65535\nfw|iptables|tcp|443|0\nfw|ufw|udp|443|1\n")
	writeFile(t, filepath.Join(b.systemdDir, "sing-box.service"), "[Service]\n")
	os.MkdirAll(filepath.Join(b.systemdDir, "sing-box.service.d"), 0o755)
	writeFile(t, b.binPath, "fakebin")
	// sb 快捷方式指向 configDir 内 agent，卸载应删
	os.Symlink(filepath.Join(b.configDir, "sb-agent"), b.sbPath)
	if code := b.doUninstall(); code != 0 {
		t.Fatalf("uninstall code=%d out:\n%s", code, outStr(b))
	}
	if _, err := os.Stat(b.configDir); !os.IsNotExist(err) {
		t.Error("configDir should be removed")
	}
	if _, err := os.Lstat(b.sbPath); !os.IsNotExist(err) {
		t.Error("sb shortcut should be removed")
	}
	if _, err := os.Stat(filepath.Join(b.systemdDir, "sing-box.service")); !os.IsNotExist(err) {
		t.Error("systemd unit should be removed")
	}
	// sysctlConf 在 configDir 内随目录删除，恢复逻辑已执行（命令日志为证）
	cmds, _ := os.ReadFile(log)
	for _, want := range []string{"sysctl -p", "iptables -D INPUT -p tcp --dport 443", "apt-get purge -y sing-box"} {
		if !strings.Contains(string(cmds), want) {
			t.Errorf("uninstall commands missing %q:\n%s", want, cmds)
		}
	}
	if strings.Contains(string(cmds), "ufw delete") {
		t.Errorf("pre-existing ufw rule must not be deleted:\n%s", cmds)
	}
	// 持久化文件只删自有 443 行，22 行保留（重启不复活自有规则）
	data, _ := os.ReadFile(filepath.Join(rules, "rules.v4"))
	if strings.Contains(string(data), "--dport 443") ||
		!strings.Contains(string(data), "--dport 22") {
		t.Errorf("persisted rules strip wrong:\n%s", data)
	}
}

// deb/rpm 分支也删 binPath 副本；删不掉如实报残留、返回 1，
// 不恒报完全清除。
func TestDoUninstallBinPathAndResidual(t *testing.T) {
	requireRoot(t)
	if _, err := os.Stat("/usr/bin/sing-box"); err == nil {
		t.Skip("本机有包内 /usr/bin/sing-box，残留判定受环境影响")
	}
	overrideFWDirs(t)
	fakePATH(t, map[string]string{
		"apt-get":      "exit 0",
		"dnf":          "exit 0",
		"systemctl":    `[ "$1" = is-active ] && exit 1; exit 0`,
		"sysctl":       "exit 0",
		"firewall-cmd": "exit 0",
		"iptables":     `[ "$1" = -C ] && exit 1; exit 0`,
		"ip6tables":    `[ "$1" = -C ] && exit 1; exit 0`,
		"ufw":          "exit 0",
		"rc-service":   "exit 1",
		"rc-update":    "exit 0",
	})
	setup := func() *app {
		a := installedFixture(t, "y\n")
		a.sysctlConf = filepath.Join(t.TempDir(), "sysctl.conf")
		writeFile(t, a.sysctlConf, "net.core.default_qdisc=fq\n")
		writeFile(t, a.installStateFile(), "sysctl|net.core.default_qdisc|1|fq\n")
		writeFile(t, filepath.Join(a.systemdDir, "sing-box.service"), "[Service]\n")
		os.Symlink(filepath.Join(a.configDir, "sb-agent"), a.sbPath)
		return a
	}
	a := setup()
	a.binPath = filepath.Join(t.TempDir(), "sing-box") // configDir 外的副本
	writeFile(t, a.binPath, "fakebin")
	if code := a.doUninstall(); code != 0 {
		t.Fatalf("uninstall code=%d out:\n%s\n%s", code, outStr(a), a.errOut)
	}
	if _, err := os.Stat(a.binPath); !os.IsNotExist(err) {
		t.Error("binPath copy must be removed in deb/rpm branch too")
	}
	if !strings.Contains(outStr(a), "已卸载并完全清除") {
		t.Errorf("clean uninstall should claim complete:\n%s", outStr(a))
	}
	// binPath 是非空目录删不掉 -> 残留报告 + 返回 1
	b := setup()
	b.binPath = filepath.Join(t.TempDir(), "sing-box")
	writeFile(t, filepath.Join(b.binPath, "keep"), "x")
	if code := b.doUninstall(); code != 1 {
		t.Fatalf("residual uninstall code=%d want 1 out:\n%s\n%s", code, outStr(b), b.errOut)
	}
	all := outStr(b) + b.errOut.(*strings.Builder).String()
	if !strings.Contains(all, "残留") || !strings.Contains(all, b.binPath) ||
		strings.Contains(all, "已卸载并完全清除") {
		t.Errorf("residual must be reported, complete-clear must not be claimed:\n%s", all)
	}
	if _, err := os.Stat(b.configDir); !os.IsNotExist(err) {
		t.Error("configDir should still be removed")
	}
}

// 旧状态记录残留 fw|firewalld 但机器无 firewalld（Alpine LXC
// 实测）：不 reload、不误报残留；配置目录仍在/未运行/reload
// 失败才如实报。
func TestDoUninstallStaleFirewalldRecord(t *testing.T) {
	requireRoot(t)
	overrideFWDirs(t)
	oldDir := fwFirewalldDir
	t.Cleanup(func() { fwFirewalldDir = oldDir })
	base := map[string]string{
		"apt-get":    "exit 0",
		"dnf":        "exit 0",
		"systemctl":  `[ "$1" = is-active ] && exit 1; exit 0`,
		"sysctl":     "exit 0",
		"rc-service": "exit 1",
		"rc-update":  "exit 0",
	}
	setup := func() *app {
		a := installedFixture(t, "y\n")
		a.sysctlConf = filepath.Join(t.TempDir(), "sysctl.conf")
		writeFile(t, a.sysctlConf, "net.core.default_qdisc=fq\n")
		writeFile(t, a.installStateFile(),
			"sysctl|net.core.default_qdisc|1|fq\nfw|firewalld|tcp|443|0\nfw|firewalld|udp|443|0\n")
		os.Symlink(filepath.Join(a.configDir, "sb-agent"), a.sbPath)
		return a
	}
	allOut := func(a *app) string { return outStr(a) + a.errOut.(*strings.Builder).String() }

	// 无 firewall-cmd、无配置目录：完全清除，不误报
	fwFirewalldDir = filepath.Join(t.TempDir(), "no-firewalld")
	fakePATH(t, base)
	a := setup()
	if code := a.doUninstall(); code != 0 || strings.Contains(allOut(a), "firewalld") {
		t.Fatalf("stale firewalld record without backend: code=%d out:\n%s", code, allOut(a))
	}
	// 无二进制但配置目录仍在：如实报永久规则可能残留
	fwFirewalldDir = t.TempDir()
	fakePATH(t, base)
	b := setup()
	if code := b.doUninstall(); code != 1 || !strings.Contains(allOut(b), "配置目录") ||
		strings.Contains(allOut(b), "reload 失败") {
		t.Fatalf("firewalld config dir residue: code=%d out:\n%s", code, allOut(b))
	}
	// 有二进制未运行：报未运行无法核对，不报 reload 失败
	fwFirewalldDir = filepath.Join(t.TempDir(), "no-firewalld")
	offline := map[string]string{"firewall-cmd": `case "$*" in
*--state*) echo "not running"; exit 1 ;;
*) exit 1 ;;
esac`}
	for k, v := range base {
		offline[k] = v
	}
	fakePATH(t, offline)
	c := setup()
	if code := c.doUninstall(); code != 1 || !strings.Contains(allOut(c), "firewalld 未运行") ||
		strings.Contains(allOut(c), "reload 失败") {
		t.Fatalf("firewalld offline residue: code=%d out:\n%s", code, allOut(c))
	}
	// 运行中但 reload 失败：仍报 reload 失败
	running := map[string]string{"firewall-cmd": `case "$*" in
*--state*) echo running ;;
*--reload*) exit 1 ;;
*--query-port*) exit 1 ;;
*) exit 0 ;;
esac`}
	for k, v := range base {
		running[k] = v
	}
	fakePATH(t, running)
	d := setup()
	if code := d.doUninstall(); code != 1 || !strings.Contains(allOut(d), "reload 失败") {
		t.Fatalf("firewalld reload failure residue: code=%d out:\n%s", code, allOut(d))
	}
}

// fakeSingbox 假 sing-box 二进制：version/check/generate reality-keypair。
func fakeSingbox(t *testing.T, dir string, checkOK bool) string {
	t.Helper()
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	priv := base64.RawURLEncoding.EncodeToString(raw)
	check := "exit 0"
	if !checkOK {
		check = "echo 'FATAL bad config'; exit 1"
	}
	bin := filepath.Join(dir, "fake-sing-box")
	writeFile(t, bin, fmt.Sprintf(`#!/bin/sh
case "$1" in
version) echo "sing-box version 1.14.0" ;;
generate) echo "PrivateKey: %s"; echo "PublicKey: x" ;;
check) %s ;;
esac
exit 0
`, priv, check))
	os.Chmod(bin, 0o755)
	return bin
}

func genFixture(t *testing.T, checkOK bool) *app {
	t.Helper()
	a := feedApp(t, "")
	a.protocols = "xtls-reality,hysteria2,anytls-reality,tuic,naive,snell"
	a.argo = triFalse
	a.subscribe, a.subscribeArgo, a.stats = triTrue, triFalse, triTrue
	a.serverIP = "203.0.113.9"
	a.nodeName = "testnode"
	a.binPath = fakeSingbox(t, a.configDir, checkOK)
	a.agentResolved, a.agentMode = true, true
	a.agentBin = filepath.Join(a.configDir, "sb-agent")
	tpl := filepath.Join(a.configDir, "tpl.json")
	writeFile(t, tpl, `{"outbounds":["<OUTBOUND_REPLACE>",{"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>"]},{"type":"direct","tag":"direct"}]}`)
	a.clientTemplate = tpl
	return a
}

// generate-config 全流程（假 sing-box + 本地模板）：产物/凭证/证书落盘。
func TestGenerateConfigFullFlow(t *testing.T) {
	a := genFixture(t, true)
	a.generateConfig()
	cfg, err := os.ReadFile(a.configFile())
	if err != nil {
		t.Fatalf("config missing: %v out:\n%s", err, outStr(a))
	}
	for _, tag := range []string{"xtls-reality", "hysteria2", "anytls-reality", "tuic", "naive", "snell"} {
		if !strings.Contains(string(cfg), `"`+tag+`"`) {
			t.Errorf("config missing inbound %s", tag)
		}
	}
	links, _ := os.ReadFile(a.subTxtFile())
	if !strings.Contains(string(links), "vless://") || !strings.Contains(string(links), "hysteria2://") {
		t.Errorf("links wrong:\n%s", links)
	}
	if !strings.Contains(string(links), "203.0.113.9") {
		t.Errorf("links should carry server IP:\n%s", links)
	}
	client, _ := os.ReadFile(a.clientConfigFile())
	if strings.Contains(string(client), "REPLACE") {
		t.Errorf("client placeholders left:\n%s", client)
	}
	for _, f := range []string{a.subInfoFile(), a.subB64File(), a.lastArgsFile(),
		a.subscribeTokenFile(), a.statsSecretFile(), a.certFile(), a.keyFile(), a.cert200File()} {
		info, err := os.Stat(f)
		if err != nil {
			t.Errorf("missing output %s: %v", f, err)
			continue
		}
		if strings.HasSuffix(f, ".subscribe-token") || strings.HasSuffix(f, ".stats-secret") ||
			strings.HasSuffix(f, "key.pem") {
			if info.Mode().Perm() != 0o600 {
				t.Errorf("%s perm=%o want 600", f, info.Mode().Perm())
			}
		}
	}
	// 二次生成：旧配置备份保留 1 个，凭证沿用（token 不变）
	tok1, _ := os.ReadFile(a.subscribeTokenFile())
	a.generateConfig()
	tok2, _ := os.ReadFile(a.subscribeTokenFile())
	if string(tok1) != string(tok2) || len(tok1) == 0 {
		t.Errorf("token changed across regenerate: %q -> %q", tok1, tok2)
	}
	if baks, _ := filepath.Glob(a.configFile() + ".bak.*"); len(baks) != 1 {
		t.Errorf("backups=%v want exactly 1", baks)
	}
}

// check 失败事务性：旧配置/token 不落盘、不宣称成功，exit 1。
func TestGenerateConfigCheckFailTransactional(t *testing.T) {
	a := genFixture(t, false)
	code := func() (code int) {
		defer func() {
			if r := recover(); r != nil {
				if e, ok := r.(exitError); ok {
					code = e.code
					return
				}
				panic(r)
			}
		}()
		a.generateConfig()
		return 0
	}()
	if code != 1 {
		t.Fatalf("check fail exit=%d want 1", code)
	}
	if _, err := os.Stat(a.configFile()); !os.IsNotExist(err) {
		t.Error("config must not be installed on check failure")
	}
	if _, err := os.Stat(a.subscribeTokenFile()); !os.IsNotExist(err) {
		t.Error("token must not be committed on check failure")
	}
	if a.genTmp != "" {
		if _, err := os.Stat(a.genTmp); !os.IsNotExist(err) {
			t.Error("genTmp with staged credentials must be cleaned on failure")
		}
	}
}

func TestGenerateConfigValidateInputsFatal(t *testing.T) {
	a := genFixture(t, true)
	a.sni = "bad sni!"
	defer func() {
		r := recover()
		e, ok := r.(exitError)
		if !ok || e.code != 1 {
			t.Errorf("invalid SNI should exit 1, got %v", r)
		}
	}()
	a.generateConfig()
	t.Error("invalid SNI should not generate")
}

func TestInstalledVersionFake(t *testing.T) {
	a := feedApp(t, "")
	if a.installedVersion() != "" {
		t.Error("missing binary version should be empty")
	}
	a.binPath = fakeSingbox(t, a.configDir, true)
	if got := a.installedVersion(); got != "1.14.0" {
		t.Errorf("installedVersion=%q", got)
	}
	if got := a.menuInstalledVersion(); got != "1.14.0" {
		t.Errorf("menuInstalledVersion=%q", got)
	}
	// 缓存命中同结果
	if got := a.menuInstalledVersion(); got != "1.14.0" {
		t.Errorf("menuInstalledVersion cached=%q", got)
	}
}

// runCLI 分发：env 指向临时目录，stdin 管道注入。
func TestRunCLIDispatch(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CONFIG_DIR", filepath.Join(dir, "sing-box"))
	t.Setenv("SB_RUN_DIR", filepath.Join(dir, "run"))
	t.Setenv("SB_LOG_FILE", filepath.Join(dir, "install.log"))
	t.Setenv("SB_BIN_PATH", filepath.Join(dir, "no-sing-box"))
	t.Setenv("SB_PATH", filepath.Join(dir, "sb"))
	t.Setenv("SB_SYSTEMD_DIR", filepath.Join(dir, "systemd"))
	t.Setenv("SB_INITD_DIR", filepath.Join(dir, "initd"))
	os.MkdirAll(filepath.Join(dir, "run"), 0o755)
	fakePATH(t, map[string]string{
		"systemctl":  `echo "sing-box.service - inactive"; exit 3`,
		"journalctl": "exit 0",
		"uname":      `echo x86_64`,
	})
	feedStdin := func(input string) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		old := os.Stdin
		os.Stdin = r
		t.Cleanup(func() { os.Stdin = old; r.Close() })
		go func() { w.WriteString(input); w.Close() }()
	}
	if code := runCLI([]string{"bogus-cmd"}); code != 1 {
		t.Errorf("unknown cmd=%d want 1", code)
	}
	if code := runCLI([]string{"-n"}); code != 1 {
		t.Errorf("-n not installed=%d want 1", code)
	}
	if code := runCLI([]string{"-t"}); code != 1 {
		t.Errorf("-t not installed=%d want 1", code)
	}
	if code := runCLI([]string{"-d"}); code != 1 {
		t.Errorf("-d not installed=%d want 1", code)
	}
	if code := runCLI([]string{"--help"}); code != 0 {
		t.Errorf("--help=%d want 0", code)
	}
	if code := runCLI([]string{"--cdn-list"}); code != 0 {
		t.Errorf("--cdn-list=%d want 0", code)
	}
	if code := runCLI([]string{"status"}); code != 0 {
		t.Errorf("status=%d want 0", code)
	}
	feedStdin("0\n")
	if code := runCLI(nil); code != 0 {
		t.Errorf("menu exit=%d want 0", code)
	}
	feedStdin("b\n1\n50000\n\n")
	if code := runCLI([]string{"port-map"}); code != 0 {
		t.Errorf("port-map=%d want 0", code)
	}
}

// sb -d 连改多项：菜单循环、待应用提示、改回原值跳过重生成。
func TestChangeParamsBatch(t *testing.T) {
	a := installedFixture(t, "2\nnew.example.com\n6\nsalamander\n6\ngecko\n2\ngateway.icloud.com\n0\n")
	cfgBefore, _ := os.ReadFile(a.configFile())
	if code := a.changeParams(); code != 0 {
		t.Fatalf("batch change-back code=%d out:\n%s", code, outStr(a))
	}
	out := outStr(a)
	if n := strings.Count(out, "=== 修改参数"); n != 5 {
		t.Errorf("menu shown %d times, want 5 (loop)", n)
	}
	if !strings.Contains(out, "已有未应用变更") || !strings.Contains(out, "未变更") {
		t.Errorf("pending/no-change hint missing:\n%s", out)
	}
	if cfgAfter, _ := os.ReadFile(a.configFile()); string(cfgBefore) != string(cfgAfter) {
		t.Error("change-back to original must not regenerate")
	}
}

// sb -d 连改两项选 0：只统一重生成一次，两项都落盘。
func TestChangeParamsBatchApplyOnce(t *testing.T) {
	requireRoot(t)
	a := genFixture(t, true)
	overrideFWDirs(t)
	fakePATH(t, map[string]string{
		"systemctl": `[ "$1" = is-active ] && case "$3" in argo*) exit 1;; esac; exit 0`,
		"iptables":  "exit 0",
		"ip6tables": "exit 0", "uname": "echo x86_64",
	})
	if !a.generateConfig() {
		t.Fatalf("initial generate failed: %s", a.errOut)
	}
	a.in = bufio.NewReader(strings.NewReader("2\nnew.example.com\n6\nsalamander\n0\n"))
	if code := a.changeParams(); code != 0 {
		t.Fatalf("batch apply code=%d out:\n%s err:\n%s", code, outStr(a), a.errOut)
	}
	if n := strings.Count(outStr(a), "=== 修改参数"); n != 3 {
		t.Errorf("menu shown %d times, want 3", n)
	}
	cfg, _ := os.ReadFile(a.configFile())
	if !strings.Contains(string(cfg), "new.example.com") ||
		!strings.Contains(string(cfg), "salamander") {
		t.Errorf("both changes should persist in config:\n%s", cfg)
	}
}
