package main

// 服务定义与管理：OpenRC init / systemd unit 生成、注册/启停/移除。

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func openrcSvcName(key string) string {
	if key == "sing-box" {
		return "sing-box"
	}
	return "sing-box-" + key
}

func systemdUnitName(key string) string {
	if key == "agent" {
		return "sing-box-agent"
	}
	return key
}

// svcSafeArg 无需引用的参数字符集（路径/flag/逗号命令/IP:port 等）
func svcSafeArg(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9':
		case strings.ContainsRune("_@+=:,./-", c):
		default:
			return false
		}
	}
	return true
}

// svcQuoteArg 把单个 argv 参数引用进 cmd 串：安全字符原样，其余
// shell 单引号包裹（'\” 转义单引号本身）。
func svcQuoteArg(s string) string {
	if svcSafeArg(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// isEscapedQuote cmd[i:] 是否为 '\” 转义序列（一个字面单引号）
func isEscapedQuote(cmd string, i int) bool {
	return i+3 < len(cmd) && cmd[i] == '\'' && cmd[i+1] == '\\' &&
		cmd[i+2] == '\'' && cmd[i+3] == '\''
}

// splitSvcCmd 按空格拆 argv，单引号段（含 '\” 转义）并入当前参数；
// 双引号/反斜杠按字面字符保留（渲染层再转义），不做 shell 求值。
func splitSvcCmd(cmd string) []string {
	var argv []string
	var cur strings.Builder
	inArg := false
	flush := func() {
		if inArg {
			argv = append(argv, cur.String())
			cur.Reset()
			inArg = false
		}
	}
	for i := 0; i < len(cmd); {
		c := cmd[i]
		switch {
		case c == ' ' || c == '\t':
			flush()
			i++
		case isEscapedQuote(cmd, i):
			// '\'' 序列 = 一个字面单引号（svcQuoteArg 转义形）
			inArg = true
			cur.WriteByte('\'')
			i += 4
		case c == '\'':
			inArg = true
			i++
			for i < len(cmd) {
				// 引号段内 '\'' 序列 = 字面单引号，段继续
				if isEscapedQuote(cmd, i) {
					cur.WriteByte('\'')
					i += 4
					continue
				}
				if cmd[i] == '\'' {
					break
				}
				cur.WriteByte(cmd[i])
				i++
			}
			i++ // 跳过闭合引号（或串尾）
		default:
			inArg = true
			cur.WriteByte(c)
			i++
		}
	}
	flush()
	return argv
}

// ensureNoAutoupdate cloudflared 所有模式禁自更新（自更新会绕过
// SHA256 校验链替换二进制）：命令含 cloudflared tunnel 且未带
// --no-autoupdate 时注入，防存量/手写命令漏带。
func ensureNoAutoupdate(cmd string) string {
	if strings.Contains(cmd, "cloudflared") && strings.Contains(cmd, " tunnel ") &&
		!strings.Contains(cmd, "--no-autoupdate") {
		return strings.Replace(cmd, " tunnel ", " tunnel --no-autoupdate ", 1)
	}
	return cmd
}

// openrcDQuoteEscape 转义 OpenRC 脚本双引号赋值内的 shell 特殊字符，
// 防 $()/反引号在 source 服务脚本时求值。
func openrcDQuoteEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`, "`", "\\`").Replace(s)
}

// svcArgv openrc/systemd 共用：注入 --no-autoupdate 后拆 argv
func svcArgv(cmd string) []string {
	return splitSvcCmd(ensureNoAutoupdate(cmd))
}

func openrcDefinitionEnv(key, label, cmd, configDir, envFile string) string {
	svc := openrcSvcName(key)
	argv := svcArgv(cmd)
	bin, args := "", ""
	if len(argv) > 0 {
		bin = argv[0]
		quoted := make([]string, 0, len(argv)-1)
		for _, a := range argv[1:] {
			quoted = append(quoted, svcQuoteArg(a))
		}
		args = strings.Join(quoted, " ")
	}
	if bin != "" && !strings.Contains(bin, "/") {
		if resolved, err := exec.LookPath(bin); err == nil {
			bin = resolved
		}
	}
	envLine := ""
	if envFile != "" {
		envLine = fmt.Sprintf("if [ -r \"%s\" ]; then set -a; . \"%s\"; set +a; fi\n",
			openrcDQuoteEscape(envFile), openrcDQuoteEscape(envFile))
	}
	esc := openrcDQuoteEscape
	return fmt.Sprintf(`#!/sbin/openrc-run
# sing-box-openrc：%s，由安装脚本生成，别手动改（重跑 generate-config 会覆盖）。
name="%s"
description="%s"
command="%s"
command_args="%s"
supervisor="supervise-daemon"
respawn_delay=5
respawn_max=0
pidfile="/run/%s.pid"
directory="%s"
output_log="%s/log/%s.log"
error_log="%s/log/%s.log"
%s
depend() {
    need net
}
`, esc(label), esc(svc), esc(label), esc(bin), esc(args), esc(svc),
		esc(configDir), esc(configDir), esc(key), esc(configDir), esc(key), envLine)
}

// systemdArg 渲染单个参数进 ExecStart：% 是 specifier、$ 是变量
// 展开，两者一律双写转义；含空格/引号/反斜杠/控制字符时双引号
// 包裹（systemd C 风格转义）。
func systemdArg(s string) string {
	needQuote := !svcSafeArg(s)
	var b strings.Builder
	if needQuote {
		b.WriteByte('"')
	}
	for _, c := range s {
		switch c {
		case '%':
			b.WriteString("%%")
		case '$':
			b.WriteString("$$")
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteRune(c)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteRune(c)
		}
	}
	if needQuote {
		b.WriteByte('"')
	}
	return b.String()
}

// systemdDefinitionEnv：描述与加固参数按 key 模板化
func systemdDefinitionEnv(key, cmd, configDir, envFile string) string {
	argv := svcArgv(cmd)
	quoted := make([]string, 0, len(argv))
	for _, a := range argv {
		quoted = append(quoted, systemdArg(a))
	}
	execStart := strings.Join(quoted, " ")
	var desc, after, extra string
	switch key {
	case "sing-box":
		desc = "sing-box service\nDocumentation=https://sing-box.sagernet.org/"
		after = "network.target nss-lookup.target"
		extra = "User=root\nExecReload=/bin/kill -HUP $MAINPID\nRestartSec=3\nLimitNOFILE=1000000\nNoNewPrivileges=true\nProtectSystem=strict\nProtectHome=true\nPrivateTmp=true"
	case "agent":
		desc = "sing-box agent daemon (subscribe/dispatch/watcher/stats, localhost only)"
		after = "network.target sing-box.service"
		extra = "RestartSec=3s\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nReadWritePaths=" + systemdArg(configDir) + "\nCapabilityBoundingSet=\nRestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX"
	default:
		desc = fmt.Sprintf("Cloudflare Tunnel (%s)", key)
		after = "network.target"
		extra = "NoNewPrivileges=yes\nTimeoutStartSec=0\nRestartSec=5s"
	}
	envLine := ""
	if envFile != "" {
		envLine = "EnvironmentFile=" + systemdArg(envFile) + "\n"
	}
	return fmt.Sprintf("[Unit]\nDescription=%s\nAfter=%s\n\n[Service]\nType=simple\nWorkingDirectory=%s\n%sExecStart=%s\nRestart=on-failure\n%s\n\n[Install]\nWantedBy=multi-user.target\n",
		desc, after, systemdArg(configDir), envLine, execStart, extra)
}

// ---------- 服务管理 ----------
func (a *app) hasOpenRC() bool {
	if !lookPath("rc-service") || !lookPath("rc-update") {
		return false
	}
	if st, err := os.Stat("/sbin/openrc-run"); err != nil || st.Mode()&0o111 == 0 {
		return false
	}
	return syscall.Access(a.initdDir, 0x2) == nil // W_OK
}

var openrcListRe = regexp.MustCompile(`(?m)^openrc`)

func (a *app) ensureOpenRC() {
	if !a.isAlpine() {
		return
	}
	if !a.hasOpenRC() {
		a.infof("Alpine 缺 OpenRC，安装 openrc 包...")
		if err := runCmd("apk", "add", "--no-cache", "openrc"); err != nil {
			a.warnf("apk add openrc 失败：%v", err)
		}
	}
	if a.hasOpenRC() && !openrcListRe.MatchString(cmdOut("rc-service", "--list")) {
		a.infof("OpenRC 未启动，强行拉起...")
		cmdOK("rc-update", "add", "openrc", "boot")
		cmdOK("rc-service", "openrc", "start")
	}
	if !a.hasOpenRC() {
		a.errf("Alpine 强制 OpenRC，但 OpenRC 不可用（rc-service/rc-update/openrc-run 缺失或 /etc/init.d 不可写）。请手动 apk add openrc 并确认 OpenRC 已启动后重跑。")
		os.Exit(1)
	}
}
func (a *app) serviceConfigured(name string) bool {
	_, err := os.Stat(filepath.Join(a.initdDir, openrcSvcName(name)))
	return err == nil
}
func (a *app) manualPID(name string) string {
	b, _ := os.ReadFile(filepath.Join(a.runDir, openrcSvcName(name)+".pid"))
	return strings.TrimSpace(string(b))
}
func (a *app) writeOpenRCServiceEnv(name, label, cmd, envFile string) {
	svc := openrcSvcName(name)
	path := filepath.Join(a.initdDir, svc)
	if err := writeFileAtomicSys(path, []byte(openrcDefinitionEnv(name, label, cmd, a.configDir, envFile)), 0o755); err != nil {
		a.errf("OpenRC 服务定义落盘失败 %s：%v", path, err)
		a.fixf("确认 %s 可写且 OpenRC 已安装（apk add openrc），修好后重跑 generate-config", a.initdDir)
		os.Exit(1)
	}
	if !cmdOK("rc-update", "add", svc, "default") {
		a.warnf("rc-update add %s default 失败，开机自启可能未注册（手动：rc-update add %s default）", svc, svc)
	}
	os.Remove(filepath.Join(a.configDir, "run-"+name+".sh"))
}

// waitServiceDead 停服务后验进程已死（最多约 5 秒），仍活着上报 false。
func (a *app) waitServiceDead(name string) bool {
	for i := 0; i < 50; i++ {
		if !a.manualRunning(name) {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return !a.manualRunning(name)
}

func (a *app) openrcRemove(name string) {
	svc := openrcSvcName(name)
	pid := a.manualPID(name)
	cmdOK("rc-service", svc, "stop")
	if !a.waitServiceDead(name) {
		// pidfile 进程仍活：核对 cmdline 属本服务才 SIGKILL，防 pid 复用误杀
		if pid != "" {
			if cmdline, err := os.ReadFile("/proc/" + pid + "/cmdline"); err == nil &&
				(strings.Contains(string(cmdline), a.configDir) || strings.Contains(string(cmdline), svc)) {
				if n, err := strconv.Atoi(pid); err == nil {
					syscall.Kill(n, syscall.SIGKILL)
				}
			}
		}
		if !a.waitServiceDead(name) {
			a.warnf("%s 停止后进程仍存活（pid %s），服务定义仍将移除，请手动确认进程已死再删 %s", svc, pid, a.configDir)
		}
	}
	if !cmdOK("rc-update", "del", svc, "default") {
		a.warnf("rc-update del %s default 失败，开机自启项可能残留", svc)
	}
	for _, f := range []string{filepath.Join(a.initdDir, svc), filepath.Join(a.runDir, svc+".pid"),
		filepath.Join(a.configDir, "run-"+name+".sh"), filepath.Join(a.configDir, name+".pid")} {
		if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
			a.warnf("移除服务文件失败 %s：%v", f, err)
		}
	}
}
func (a *app) registerService(key, label, cmd string) {
	a.registerServiceEnv(key, label, cmd, "")
}

// registerServiceEnv：envFile 非空时以环境文件注入（Argo Token 走
// TUNNEL_TOKEN，不进服务定义文本与进程命令行）。定义落盘失败中止，
// enable/reload 失败上报。
func (a *app) registerServiceEnv(key, label, cmd, envFile string) {
	a.requireAgent()
	if a.isAlpine() {
		a.ensureOpenRC()
		a.writeOpenRCServiceEnv(key, label, cmd, envFile)
		return
	}
	unit := systemdUnitName(key)
	path := filepath.Join(a.systemdDir, unit+".service")
	if err := writeFileAtomicSys(path, []byte(systemdDefinitionEnv(key, cmd, a.configDir, envFile)), 0o644); err != nil {
		a.errf("systemd 服务定义落盘失败 %s：%v", path, err)
		a.fixf("确认 %s 可写，修好后重跑 generate-config", a.systemdDir)
		os.Exit(1)
	}
	if !cmdOK("systemctl", "daemon-reload") {
		a.warnf("systemctl daemon-reload 失败，%s 新定义可能未被 systemd 读到", unit)
	}
	if !cmdOK("systemctl", "enable", unit) {
		a.warnf("systemctl enable %s 失败，开机自启可能未注册（手动：systemctl enable %s）", unit, unit)
	}
}
func (a *app) removeServiceUnit(unit string) {
	cmdOK("systemctl", "stop", unit)
	// 验进程已死再删 unit 文件；仍活着先 SIGKILL 再等
	for i := 0; i < 50 && lookPath("systemctl") && cmdOK("systemctl", "is-active", "--quiet", unit); i++ {
		if i == 20 {
			cmdOK("systemctl", "kill", "-s", "SIGKILL", unit)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if lookPath("systemctl") && cmdOK("systemctl", "is-active", "--quiet", unit) {
		a.warnf("%s 停止后仍在运行，unit 文件仍将移除，请手动 systemctl kill %s 确认进程已死", unit, unit)
	}
	if lookPath("systemctl") {
		cmdOK("systemctl", "disable", unit)
	}
	if err := os.Remove(filepath.Join(a.systemdDir, unit+".service")); err != nil && !os.IsNotExist(err) {
		a.warnf("移除 systemd unit 失败 %s：%v", filepath.Join(a.systemdDir, unit+".service"), err)
	}
	if lookPath("systemctl") && !cmdOK("systemctl", "daemon-reload") {
		a.warnf("systemctl daemon-reload 失败（移除 %s 后）", unit)
	}
}
func (a *app) manualRunning(name string) bool {
	svc := openrcSvcName(name)
	if _, err := os.Stat(filepath.Join(a.initdDir, svc)); err != nil {
		return false
	}
	return cmdOK("rc-service", svc, "status")
}
func (a *app) manualStart(name, label string) bool {
	svc := openrcSvcName(name)
	a.ensureOpenRC()
	if _, err := os.Stat(filepath.Join(a.initdDir, svc)); err != nil {
		a.warnf("%s 的 OpenRC 服务未生成：%s（重跑 install 或 generate-config 会重新生成）", label, filepath.Join(a.initdDir, svc))
		return false
	}
	if a.manualRunning(name) {
		a.printf("%s 已在运行（pid %s）\n", label, a.manualPID(name))
		return true
	}
	os.Remove(filepath.Join(a.configDir, "run-"+name+".sh"))
	if cmdOK("rc-service", svc, "start") {
		time.Sleep(time.Second)
		if a.manualRunning(name) {
			a.printf("%s 已启动（pid %s，日志 %s/log/%s.log）\n", label, a.manualPID(name), a.configDir, name)
			return true
		}
	}
	a.warnf("%s 启动失败，看日志：tail -n 20 %s/log/%s.log", label, a.configDir, name)
	return false
}
func (a *app) manualStop(name, label string) {
	svc := openrcSvcName(name)
	pid := a.manualPID(name)
	if _, err := os.Stat(filepath.Join(a.initdDir, svc)); err == nil && a.manualRunning(name) {
		if !cmdOK("rc-service", svc, "stop") {
			a.warnf("%s 停止命令失败（rc-service %s stop）", label, svc)
		}
		if a.waitServiceDead(name) {
			a.printf("%s 已停止（pid %s）\n", label, pid)
		} else {
			a.warnf("%s 停止后进程仍存活（pid %s），请手动 kill 后再操作", label, pid)
		}
	}
}
func (a *app) manualRestart(name, label string) bool {
	a.manualStop(name, label)
	return a.manualStart(name, label)
}
func (a *app) alpineNote() string {
	return fmt.Sprintf("Alpine + OpenRC：服务已注册为 OpenRC 服务（/etc/init.d/sing-box*）并开机自启，\n日常用 sb -s（sing-box）/ sb -a（Argo+订阅）启停，或 rc-service sing-box start|stop|status，\n日志在 %s/log/*.log。\n", a.configDir)
}
func (a *app) serviceActive(name string) bool {
	if a.isAlpine() {
		switch name {
		case "sing-box", "argo", "argo-ws":
			return a.manualRunning(name)
		}
		return false
	}
	return lookPath("systemctl") && cmdOK("systemctl", "is-active", "--quiet", name)
}
