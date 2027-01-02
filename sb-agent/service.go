package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// 服务定义与管理：OpenRC init / systemd unit 生成、注册/启停/移除。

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
		// ProtectSystem=strict 下须给 ReadWritePaths，否则 WARP
		// cache_file（conf/cache.db）写不进、规则集缓存失效
		extra = "User=root\nExecReload=/bin/kill -HUP $MAINPID\nRestartSec=3\nLimitNOFILE=1000000\nNoNewPrivileges=true\nProtectSystem=strict\nProtectHome=true\nPrivateTmp=true\nReadWritePaths=" + systemdArg(configDir)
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

// 服务层测试缝（var 供测试缩短/指向假文件，生产恒默认值）：
// openrcRunPath 曾硬编码 /sbin/openrc-run，沙盒恒假使 OpenRC
// 注册/移除三函数零覆盖；轮询/启动等待硬编码使套件慢测占大头。
var (
	openrcRunPath   = "/sbin/openrc-run"
	svcPollInterval = 100 * time.Millisecond
	svcStartWait    = time.Second
	svcActiveWait   = 2 * time.Second
)

func (a *app) hasOpenRC() bool {
	if !lookPath("rc-service") || !lookPath("rc-update") {
		return false
	}
	if st, err := os.Stat(openrcRunPath); err != nil || st.Mode()&0o111 == 0 {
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
		a.fatalf("", "Alpine 强制 OpenRC，但 OpenRC 不可用（rc-service/rc-update/openrc-run 缺失或 /etc/init.d 不可写）。请手动 apk add openrc 并确认 OpenRC 已启动后重跑。")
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
func (a *app) writeOpenRCServiceEnv(name, label, cmd, envFile string) bool {
	svc := openrcSvcName(name)
	path := filepath.Join(a.initdDir, svc)
	if err := writeFileAtomicSys(path, []byte(openrcDefinitionEnv(name, label, cmd, a.configDir, envFile)), 0o755); err != nil {
		a.fatalf(fmt.Sprintf("确认 %s 可写且 OpenRC 已安装（apk add openrc），修好后重跑 generate-config", a.initdDir), "OpenRC 服务定义落盘失败 %s：%v", path, err)
	}
	ok := true
	if !cmdOK("rc-update", "add", svc, "default") {
		a.warnf("rc-update add %s default 失败，开机自启可能未注册（手动：rc-update add %s default）", svc, svc)
		ok = false
	}
	os.Remove(a.runScriptFile(name))
	return ok
}

// waitServiceDead 停服务后验进程已死（最多约 5 秒），仍活着上报 false。
func (a *app) waitServiceDead(name string) bool {
	for i := 0; i < 50; i++ {
		if !a.manualRunning(name) {
			return true
		}
		time.Sleep(svcPollInterval)
	}
	return !a.manualRunning(name)
}

func (a *app) openrcRemove(name string) bool {
	svc := openrcSvcName(name)
	ok := true
	pid := a.manualPID(name)
	cmdOK("rc-service", svc, "stop")
	if !a.waitServiceDead(name) {
		// pidfile 进程仍活：核对属本服务才 SIGKILL，防 pid 复用误杀
		// （临时隧道 cloudflared cmdline 不含 configDir，靠 exe 判定）
		if a.pidfileRunning(name) {
			if n, err := strconv.Atoi(pid); err == nil {
				syscall.Kill(n, syscall.SIGKILL)
			}
		}
		if !a.waitServiceDead(name) {
			a.warnf("%s 停止后进程仍存活（pid %s），服务定义仍将移除，请手动确认进程已死再删 %s", svc, pid, a.configDir)
			ok = false
		}
	}
	// 只删确实在 runlevel 的（manualStop 可能已删，不重复报失败）
	if rcInRunlevel(svc, "default") && !cmdOK("rc-update", "del", svc, "default") {
		a.warnf("rc-update del %s default 失败，开机自启项可能残留", svc)
		ok = false
	}
	for _, f := range []string{filepath.Join(a.initdDir, svc), filepath.Join(a.runDir, svc+".pid"),
		a.runScriptFile(name), a.manualPidFile(name)} {
		if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
			a.warnf("移除服务文件失败 %s：%v", f, err)
			ok = false
		}
	}
	return ok
}
func (a *app) registerService(key, label, cmd string) bool {
	return a.registerServiceEnv(key, label, cmd, "")
}

// registerServiceEnv：envFile 非空时以环境文件注入（Argo Token 走
// TUNNEL_TOKEN，不进服务定义文本与进程命令行）。定义落盘失败中止，
// enable/reload 失败上报。
func (a *app) registerServiceEnv(key, label, cmd, envFile string) bool {
	a.requireAgent()
	if a.isAlpine() {
		a.ensureOpenRC()
		return a.writeOpenRCServiceEnv(key, label, cmd, envFile)
	}
	unit := systemdUnitName(key)
	path := filepath.Join(a.systemdDir, unit+".service")
	if err := writeFileAtomicSys(path, []byte(systemdDefinitionEnv(key, cmd, a.configDir, envFile)), 0o644); err != nil {
		a.fatalf(fmt.Sprintf("确认 %s 可写，修好后重跑 generate-config", a.systemdDir), "systemd 服务定义落盘失败 %s：%v", path, err)
	}
	ok := true
	if !cmdOK("systemctl", "daemon-reload") {
		a.warnf("systemctl daemon-reload 失败，%s 新定义可能未被 systemd 读到", unit)
		ok = false
	}
	if !cmdOK("systemctl", "enable", unit) {
		a.warnf("systemctl enable %s 失败，开机自启可能未注册（手动：systemctl enable %s）", unit, unit)
		ok = false
	}
	return ok
}
func (a *app) removeServiceUnit(unit string) bool {
	ok := true
	cmdOK("systemctl", "stop", unit)
	// 验进程已死再删 unit 文件；仍活着先 SIGKILL 再等
	for i := 0; i < 50 && lookPath("systemctl") && cmdOK("systemctl", "is-active", "--quiet", unit); i++ {
		if i == 20 {
			cmdOK("systemctl", "kill", "-s", "SIGKILL", unit)
		}
		time.Sleep(svcPollInterval)
	}
	if lookPath("systemctl") && cmdOK("systemctl", "is-active", "--quiet", unit) {
		a.warnf("%s 停止后仍在运行，unit 文件仍将移除，请手动 systemctl kill %s 确认进程已死", unit, unit)
		ok = false
	}
	if lookPath("systemctl") {
		cmdOK("systemctl", "disable", unit)
	}
	if err := os.Remove(filepath.Join(a.systemdDir, unit+".service")); err != nil && !os.IsNotExist(err) {
		a.warnf("移除 systemd unit 失败 %s：%v", filepath.Join(a.systemdDir, unit+".service"), err)
		ok = false
	}
	if lookPath("systemctl") && !cmdOK("systemctl", "daemon-reload") {
		a.warnf("systemctl daemon-reload 失败（移除 %s 后）", unit)
		ok = false
	}
	return ok
}
func (a *app) manualRunning(name string) bool {
	svc := openrcSvcName(name)
	if _, err := os.Stat(filepath.Join(a.initdDir, svc)); err != nil {
		return false
	}
	return cmdOK("rc-service", svc, "status")
}

// rcInRunlevel 服务是否已注册进指定 runlevel（rc-update show）。
func rcInRunlevel(svc, level string) bool {
	for _, l := range strings.Split(cmdOut("rc-update", "show", level), "\n") {
		if f := strings.Fields(l); len(f) > 0 && f[0] == svc {
			return true
		}
	}
	return false
}

// manualStart 启动并注册开机自启（与 systemd enable --now 同
// 持久语义，已在运行也补注册）；启动命令失败但进程已活以进程
// 为准，注册失败返回 false 不报假成功。
func (a *app) manualStart(name, label string) bool {
	svc := openrcSvcName(name)
	a.ensureOpenRC()
	if _, err := os.Stat(filepath.Join(a.initdDir, svc)); err != nil {
		a.warnf("%s 的 OpenRC 服务未生成：%s（重跑 install 或 generate-config 会重新生成）", label, filepath.Join(a.initdDir, svc))
		return false
	}
	ok := true
	if !rcInRunlevel(svc, "default") && !cmdOK("rc-update", "add", svc, "default") {
		a.warnf("%s 开机自启注册失败（rc-update add %s default），重启后不会自启", label, svc)
		ok = false
	}
	if a.manualRunning(name) {
		a.printf("%s 已在运行（pid %s）\n", label, a.manualPID(name))
		return ok
	}
	os.Remove(a.runScriptFile(name))
	cmdOK("rc-service", svc, "start")
	time.Sleep(svcStartWait)
	if a.manualRunning(name) {
		a.printf("%s 已启动（pid %s，日志 %s/log/%s.log）\n", label, a.manualPID(name), a.configDir, name)
		return ok
	}
	a.warnf("%s 启动失败，看日志：tail -n 20 %s/log/%s.log", label, a.configDir, name)
	return false
}

// manualStop 停止并移除开机自启（与 systemd disable --now 同
// 持久语义，未运行但已注册也移除、重启不复活）；停止命令失败
// 但进程已死以进程为准，仍活不移除自启并返回 false。
func (a *app) manualStop(name, label string) bool {
	svc := openrcSvcName(name)
	if _, err := os.Stat(filepath.Join(a.initdDir, svc)); err != nil {
		return true
	}
	ok := true
	if a.manualRunning(name) {
		pid := a.manualPID(name)
		if !cmdOK("rc-service", svc, "stop") {
			a.warnf("%s 停止命令失败（rc-service %s stop）", label, svc)
		}
		if a.waitServiceDead(name) {
			a.printf("%s 已停止（pid %s）\n", label, pid)
		} else {
			a.warnf("%s 停止后进程仍存活（pid %s），请手动 kill 后再操作", label, pid)
			ok = false
		}
	}
	if ok && rcInRunlevel(svc, "default") && !cmdOK("rc-update", "del", svc, "default") {
		a.warnf("%s 开机自启移除失败（rc-update del %s default），重启后可能自启", label, svc)
		ok = false
	}
	return ok
}

// manualRestart 停净才启动：停止失败不启动、不报成功，避免旧
// 进程跑旧配置却宣称已重启新配置。
func (a *app) manualRestart(name, label string) bool {
	if !a.manualStop(name, label) {
		a.warnf("%s 停止失败，未重启（旧进程仍在运行旧配置）；手动 rc-service %s stop 确认已死后重试", label, openrcSvcName(name))
		return false
	}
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

// Argo 隧道：类型判定、cloudflared 安装、临时域名获取、服务编排与统计展示。

// ---------- Argo ----------
var (
	tunnelIDRe      = regexp.MustCompile(`"TunnelID"\s*:\s*"([^"]*)"`)
	tunnelIDShapeRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)
)

func (a *app) detectArgoType(protocols string) {
	a.argoEnabled, a.argoTunnel, a.subscribeEnabled = false, false, false
	a.argoType, a.argoRuns, a.argoDomainEff = "", "", ""
	if !a.argo.or(false) {
		return
	}
	hasWS := strings.Contains(protocols, "vless-ws-tls")
	if !hasWS && !a.subscribeArgo.or(false) {
		a.warnf("没选 vless-ws-tls 且订阅 Argo 已关闭，Argo 已跳过")
		return
	}
	// 固定域名进 tunnel.yml/链接前字段级校验：带空格/控制字符的
	// last-args 值不得注入 yml 或守护参数。
	if a.argoDomain != "" && !vDomain(a.argoDomain) {
		a.fatalf("sb -d 第 5 项改对 --argo-domain，或清空走临时隧道", "Argo 固定域名非法：%q（须合法域名，如 tunnel.example.com）", a.argoDomain)
	}
	if !vArgoToken(a.argoAuth) {
		os.Remove(a.argoTokenFile())
	}
	switch {
	case a.argoAuth != "" && strings.Contains(a.argoAuth, "TunnelSecret"):
		if a.argoDomain == "" {
			a.fatalf("", "Json 模式 Argo 需要 --argo-domain（固定隧道域名）")
		}
		a.argoType, a.argoDomainEff = "json", a.argoDomain
		var authObj map[string]any
		tunnelID := ""
		if json.Unmarshal([]byte(a.argoAuth), &authObj) == nil {
			tunnelID, _ = authObj["TunnelID"].(string)
		}
		if tunnelID == "" {
			if m := tunnelIDRe.FindStringSubmatch(a.argoAuth); m != nil {
				tunnelID = m[1]
			}
		}
		if tunnelID == "" {
			a.fatalf("", "Argo Json 里找不到 TunnelID，请检查 --argo-auth 的内容")
		}
		if !tunnelIDShapeRe.MatchString(tunnelID) {
			a.fatalf("从 Cloudflare 面板重新复制隧道 Json 凭证后重跑", "Argo Json 里 TunnelID 形态非法：%q（拒绝拼进 tunnel.yml）", tunnelID)
		}
		a.ensureDirs()
		if err := writeFileAtomicSys(a.tunnelJSONFile(), []byte(a.argoAuth), 0o600); err != nil {
			a.fatalf("", "写入 tunnel.json 失败：%v", err)
		}
		if a.subscribeArgo.or(false) {
			a.ensureSubscribeToken()
		}
		yml := fmt.Sprintf("tunnel: %s\ncredentials-file: %s/tunnel.json\ningress:\n  - hostname: %s\n    service: http://127.0.0.1:%d\n  - service: http_status:404\n",
			tunnelID, a.configDir, a.argoDomainEff, agentPort)
		if err := writeFileAtomicSys(a.tunnelYMLFile(), []byte(yml), 0o644); err != nil {
			a.fatalf("", "写入 tunnel.yml 失败：%v", err)
		}
		a.argoRuns = fmt.Sprintf("%s tunnel --no-autoupdate --edge-ip-version auto --protocol http2 --config %s run", svcQuoteArg(a.cloudflaredBin()), svcQuoteArg(a.tunnelYMLFile()))
		a.infof("Argo：Json 模式，隧道域名 %s", a.argoDomainEff)
	case vArgoToken(a.argoAuth):
		if a.argoDomain == "" {
			a.fatalf("", "Token 模式 Argo 需要 --argo-domain（固定隧道域名）")
		}
		a.argoType, a.argoDomainEff = "token", ""
		a.ensureDirs()
		envPath := a.argoTokenFile()
		if err := writeFileAtomicSys(envPath, []byte("TUNNEL_TOKEN='"+strings.ReplaceAll(a.argoAuth, "'", "'\\''")+"'\n"), 0o600); err != nil {
			a.fatalf("", "写入 Argo Token 环境文件失败：%v", err)
		}
		a.argoRuns = fmt.Sprintf("%s tunnel --no-autoupdate --edge-ip-version auto --protocol http2 run", svcQuoteArg(a.cloudflaredBin()))
		a.infof("Argo：Token 模式，订阅走固定域名 %s（面板 ingress 请指向 http://127.0.0.1:%d），ws 走独立临时隧道", a.argoDomain, agentPort)
	case a.argoAuth == "" && a.argoDomain == "":
		a.argoType, a.argoDomainEff = "temp", ""
		a.argoRuns = a.tempTunnelCmd()
		a.infof("Argo：临时隧道模式（域名重启会变，守护自动刷新）")
	case a.argoDomain != "" && a.argoAuth == "":
		a.fatalf("", "给了 --argo-domain 却没给 --argo-auth：固定隧道需要 Json 或 Token 认证；想用临时隧道就别给域名，用 --argo-temp")
	default:
		a.fatalf("", "ARGO_AUTH 无法识别：要么是含 TunnelSecret 的 Json，要么是 120-250 字符的 Token；API 建隧道那套本脚本没做")
	}
	a.argoEnabled = hasWS
	a.subscribeEnabled = a.subscribe.or(true) && a.subscribeArgo.or(false)
	a.argoTunnel = true
}
func (a *app) tempTunnelCmd() string {
	return fmt.Sprintf("%s tunnel --edge-ip-version auto --protocol http2 --no-autoupdate --metrics 127.0.0.1:%d --url http://127.0.0.1:%d", svcQuoteArg(a.cloudflaredBin()), metricsPortWS, agentPort)
}
func (a *app) installCloudflared() bool {
	if !a.argoTunnel {
		return true
	}
	if st, err := os.Stat(a.cloudflaredBin()); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 && implicitCandidateTrusted(st) {
		if strings.Contains(cmdOut(a.cloudflaredBin(), "--version"), "cloudflared") {
			return true
		}
		a.warnf("现有 cloudflared %s 无法执行、标识不符或非 root 属主/可写，重新下载（哈希校验）", a.cloudflaredBin())
	}
	if a.fetchCloudflared() {
		return true
	}
	a.warnf("cloudflared 下载/校验失败，Argo 服务跳过（订阅/ws 隧道暂不可用）")
	a.fixf("检查网络后重跑 generate-config，或 sb -a 重启 Argo")
	return false
}

func (a *app) cfAsset() (string, string) {
	cfArch := map[string]string{"amd64": "amd64", "arm64": "arm64", "armv7": "arm", "armv6": "arm"}[a.arch]
	if cfArch == "" {
		return "", ""
	}
	asset := "cloudflared-linux-" + cfArch
	return asset, githubAssetDigest("cloudflare/cloudflared", "latest", asset)
}

func (a *app) fetchCloudflared() bool {
	asset, digest := a.cfAsset()
	if asset == "" {
		a.warnf("未知架构 %s，装不了 cloudflared，Argo 跳过", a.arch)
		return false
	}
	a.infof("下载 cloudflared（Argo 用）...")
	a.ensureDirs()
	return a.downloadBinarySHA("https://github.com/cloudflare/cloudflared/releases/latest/download/"+asset, a.cloudflaredBin(), verifyExecVersion, digest)
}

// updateCloudflared sb -v 时按 digest 等值判定更新：相同跳过
// 不重启隧道；digest 取不到保留旧版警告。返回 (有变化, 成功)。
func (a *app) updateCloudflared() (bool, bool) {
	if !a.argoTunnel {
		return false, true
	}
	_, digest := a.cfAsset()
	if digest == "" {
		a.warnf("cloudflared 校验和取不到，保留旧版")
		return false, false
	}
	if sha256File(a.cloudflaredBin()) == digest {
		a.logf("cloudflared 已是最新")
		return false, true
	}
	if a.fetchCloudflared() {
		a.logf("cloudflared 已更新")
		return true, true
	}
	return false, false
}

// setupServices Argo+统计/agent 服务聚合（安装/改参/generate/
// update 共用落底）。
func (a *app) setupServices() bool {
	ok := a.setupArgo()
	return a.setupStatsService() && ok
}

func (a *app) setupStatsService() bool {
	// 调用点恒为 setupArgo 后：隧道开时 setupArgo 已 setupAgentService（含
	// ensureStatsSecret），此处不重复注册/重启 agent（其成败已在
	// setupArgo 聚合）
	if a.argoTunnel {
		return true
	}
	a.resolveAgentMode()
	if a.stats.or(false) {
		a.requireAgent()
		a.ensureStatsSecret()
	}
	return a.setupAgentService()
}

// applyTempDomain 刷新订阅/ws 链接里的临时域名；写失败上报并
// 返回 false，不更新 argoDomainEff、不报假成功（守护 watcher
// 下周期见 .argo-domain 仍不一致会自动重试）。
func (a *app) applyTempDomain(domain string) bool {
	if domain == "" {
		return false
	}
	if err := refreshTempDomainFiles(a.paths, domain); err != nil {
		a.warnf("Argo 临时域名 %s 写入订阅文件失败：%v（链接暂仍是旧域名，守护会重试）", domain, err)
		a.fixf("确认 %s/sub 可写后 sb -n 查看；持续失败重跑 generate-config", a.configDir)
		return false
	}
	a.argoDomainEff = domain
	return true
}

// fetchTempDomain 等临时域名并回填链接；超时未拿到/回填失败返回
// false（守护会重试，但本次安装/改参不算完全成功）。
func (a *app) fetchTempDomain() bool {
	domain := ""
	for i := 0; i < 30; i++ {
		domain = fetchTempDomainFrom(metricsPortWS)
		if domain != "" {
			break
		}
		time.Sleep(svcStartWait)
	}
	if domain == "" {
		a.warnf("还没取到 ws 临时隧道域名（Argo 可能还在连 Cloudflare），sb-agent 守护会继续盯，拿到后自动回填")
		a.fixf("稍后 sb -n 查看；持续无域名则 sb -a 重启 Argo 并看隧道日志")
		return false
	}
	if a.applyTempDomain(domain) {
		a.logf("Argo ws 临时隧道域名：%s（重启后会变）", domain)
		return true
	}
	return false
}
func (a *app) startCloudflaredService(name, cmd, label string) bool {
	envFile := ""
	if name == "argo" && a.argoType == "token" {
		envFile = a.argoTokenFile()
	}
	ok := a.registerServiceEnv(name, label, cmd, envFile)
	restarted := a.restartRegisteredService(name, label, name)
	if restarted && !a.isAlpine() {
		a.logf("%s 服务已启动（%s.service）", label, name)
	}
	return ok && restarted
}
func (a *app) stopCloudflaredService(name, label string) bool {
	return a.removeService(name, label, name)
}
func (a *app) setupArgo() bool {
	a.resolveAgentMode()
	if !a.argoTunnel {
		ok := a.stopCloudflaredService("argo", "Argo")
		return a.stopCloudflaredService("argo-ws", "ws 临时隧道") && ok
	}
	a.requireAgent()
	// 不再单独 setupSubscribeService：setupAgentService 已覆盖
	// resolveAgentMode/requireAgent/ensureSubscribeToken 三件套
	// （agentNeeded 在订阅开启时恒真；订阅关时旧调用本就早退，
	// temp/token+ws 时 agentNeeded 亦真、token 照常 ensure）。
	ok := a.setupAgentService()
	if !a.installCloudflared() {
		return false // 失败原因与修复指引 installCloudflared 已报，不重复
	}
	startFetch := func(name, cmd, label string) bool {
		return a.startCloudflaredService(name, cmd, label) && a.fetchTempDomain()
	}
	switch a.argoType {
	case "temp":
		ok = a.stopCloudflaredService("argo-ws", "ws 临时隧道") && ok
		ok = startFetch("argo", a.argoRuns, "Argo") && ok
	case "json":
		ok = a.stopCloudflaredService("argo-ws", "ws 临时隧道") && ok
		ok = a.startCloudflaredService("argo", a.argoRuns, "Argo") && ok
	case "token":
		if a.subscribeEnabled {
			ok = a.startCloudflaredService("argo", a.argoRuns, "Argo 固定隧道（订阅）") && ok
		} else {
			ok = a.stopCloudflaredService("argo", "Argo 固定隧道（订阅）") && ok
		}
		if a.argoEnabled {
			ok = startFetch("argo-ws", a.tempTunnelCmd(), "ws 临时隧道") && ok
		} else {
			ok = a.stopCloudflaredService("argo-ws", "ws 临时隧道") && ok
		}
	}
	return ok
}

// singboxCmd sing-box 服务 argv（路径引用防空格注入额外参数）
func (a *app) singboxCmd() string {
	return fmt.Sprintf("%s run -c %s", svcQuoteArg(a.binPath), svcQuoteArg(a.configFile()))
}

// tryStartSingBox 单次启动尝试：成功打运行日志返回 (true,0)，
// 失败返回 (false, 退出码) 不退出（调用方决定回滚/诊断/退出）。
func (a *app) tryStartSingBox() (bool, int) {
	if a.isAlpine() {
		a.registerService("sing-box", "sing-box", a.singboxCmd())
		if a.manualRestart("sing-box", "sing-box") {
			a.logf("sing-box 运行中 ✅（pid %s）", a.manualPID("sing-box"))
			return true, 0
		}
		return false, 1
	}
	if err := runCmd("systemctl", "restart", "sing-box"); err != nil {
		// 与 bash set -e 一致：restart 失败退出码 5（sandbox 无 systemd 时 exit 非 0）
		return false, 5
	}
	time.Sleep(svcActiveWait)
	if cmdOK("systemctl", "is-active", "--quiet", "sing-box") {
		a.logf("sing-box 运行中 ✅")
		out := cmdOut("systemctl", "status", "sing-box", "--no-pager", "-l")
		lines := strings.Split(out, "\n")
		if len(lines) > 20 {
			lines = lines[:20]
		}
		a.println(strings.Join(lines, "\n"))
		return true, 0
	}
	return false, 1
}

func (a *app) printStartFailure(code int) {
	if code == 5 {
		return // systemctl restart 本身失败，无 journal 可看（与旧行为一致）
	}
	a.errf("sing-box 启动失败（常见：端口被占用/配置错误）")
	if a.isAlpine() {
		a.fixf("看日志 tail -n 50 %s/log/sing-box.log；端口占用则 sb -d 第 1 项换端口，配置问题重跑 generate-config", a.configDir)
		if data, err := os.ReadFile(a.singBoxLogFile()); err == nil {
			lines := strings.Split(string(data), "\n")
			if len(lines) > 50 {
				lines = lines[len(lines)-50:]
			}
			a.println(strings.Join(lines, "\n"))
		}
		return
	}
	a.fixf("看日志 journalctl -u sing-box -n 50 --no-pager；端口占用则 sb -d 第 1 项换端口，配置问题重跑 generate-config")
	a.println(cmdOut("journalctl", "-u", "sing-box", "-n", "50", "--no-pager"))
}

func (a *app) startService() {
	ok, code := a.tryStartSingBox()
	if ok {
		return
	}
	a.printStartFailure(code)
	bak := a.genBackup
	if a.rollbackGenerated() {
		a.warnf("新配置启动失败，已全量回滚到生成前状态（备份 %s）并重试启动；本次生成未生效", bak)
		if ok, _ := a.tryStartSingBox(); ok {
			a.errf("sing-box 已用回滚配置运行；修好参数后重跑 generate-config 再切换新配置")
			exitNow(1)
		}
		a.errf("回滚配置也启动失败，按上面日志排查后重跑 generate-config")
	}
	exitNow(code)
}

// ---------- 流量统计展示 ----------
func fmtBytes(b float64) string {
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	i := 0
	for b >= 1024 && i < 5 {
		b /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d %s", int64(b), units[i])
	}
	return fmt.Sprintf("%.2f %s", b, units[i])
}

type protoRow struct {
	tag      string
	up, down int64
}

// protoRows 按协议行：修复旧状态 "tag\tup\tdown" 键、同 tag 合并、按总量降序
func protoRows(proto map[string]*protoState) []protoRow {
	merged := map[string]*protoRow{}
	for key, v := range proto {
		if v == nil {
			v = &protoState{}
		}
		tag, up, down := normalizeProtoKey(key, v.Up, v.Down)
		r := merged[tag]
		if r == nil {
			r = &protoRow{tag: tag}
			merged[tag] = r
		}
		r.up += up
		r.down += down
	}
	rows := make([]protoRow, 0, len(merged))
	for _, r := range merged {
		rows = append(rows, *r)
	}
	slices.SortStableFunc(rows, func(x, y protoRow) int {
		xt, yt := x.up+x.down, y.up+y.down
		if xt > yt {
			return -1
		}
		if xt < yt {
			return 1
		}
		return 0
	})
	return rows
}

func (a *app) showStats(action string) int {
	if !a.loadLastArgsIfExists() {
		if _, err := os.Stat(a.configFile()); err != nil {
			a.println("sing-box 还没有安装，请先安装。")
			return 1
		}
	}
	// stats 开关以 config 反推为准（与 derive 一致）
	a.deriveStateFromConfig()
	if !a.stats.or(false) {
		a.println("流量统计已关闭（sb -d 第 11 项或 --stats true 可开启，开启后重新生成配置生效）。")
		return 0
	}
	secretB, err := os.ReadFile(a.statsSecretFile())
	if err != nil {
		a.println("流量统计还没生效：当前配置是旧版本生成的，没有统计段。重跑一次 generate-config（或 sb -d 改任意参数）即可开启，凭证不变。")
		return 0
	}
	agentPath := a.agentFile()
	if action == "reset" {
		a.dangerf("重置将清零累计流量与按协议统计，历史用量不可恢复（配置与节点不受影响）")
		if _, err := os.Stat(agentPath); err == nil &&
			cmdOK(agentPath, "--config-dir", a.configDir, "--stats-port", strconv.Itoa(statsPort), "--reset") {
			a.println("流量统计已重置，从现在起重新累计。")
			return 0
		}
		a.println("重置失败（需 sing-box 运行中读当前总量，未清零；或 sb-agent 不可用/需要 root 写 " + a.configDir + "/.stats-state.json，确认后 sudo sb -t reset）。")
		return 1
	}
	if _, err := os.Stat(agentPath); err == nil {
		cmdOK(agentPath, "--config-dir", a.configDir, "--stats-port", strconv.Itoa(statsPort), "--once")
	}
	live, _ := fetchConnections(statsPort, strings.TrimSpace(string(secretB)))
	a.println("==================================================")
	a.println(" 流量统计（本地统计，不上报；上传=客户端→服务器，下载=服务器→客户端）")
	a.println("==================================================")
	if live == nil {
		a.printf("sing-box 未运行或统计 API（127.0.0.1:%d）不可达，下面是采样守护最后记录的累计值。\n修复：sb -s 启动 sing-box 后再 sb -t；仍不可达重跑 generate-config。\n", statsPort)
	}
	stateData, err := os.ReadFile(a.statsStateFile())
	if err != nil {
		a.println("还没有采样数据（采样守护刚启动或 sing-box 还没跑起来），稍后再 sb -t。")
		return 0
	}
	var state statsState
	json.Unmarshal(stateData, &state)
	since := strOr(state.Since, "未知")
	cumUp := state.OffsetUp + state.LastUp
	cumDown := state.OffsetDown + state.LastDown
	a.printf("统计起始：%s（跨 sing-box 重启累计，sb -t reset 重置）\n", since)
	a.printf("累计上传：%s\n", fmtBytes(float64(cumUp)))
	a.printf("累计下载：%s\n", fmtBytes(float64(cumDown)))
	a.printf("累计合计：%s\n", fmtBytes(float64(cumUp+cumDown)))
	activeByTag := map[string]int{}
	if live != nil {
		a.printf("本次启动：上传 %s / 下载 %s\n", fmtBytes(float64(live.UploadTotal)), fmtBytes(float64(live.DownloadTotal)))
		a.printf("当前连接：%d\n", len(live.Connections))
		for _, c := range live.Connections {
			activeByTag[connTag(c.Metadata.Type)]++
		}
	}
	a.println("")
	a.println("按协议累计（采样聚合，连接在采样间隔内关闭会少计最后几秒）：")
	a.printf("  %-16s %14s %14s %8s\n", "协议", "上传", "下载", "连接")
	for _, r := range protoRows(state.Proto) {
		a.printf("  %-16s %14s %14s %8d\n", r.tag, fmtBytes(float64(r.up)), fmtBytes(float64(r.down)), activeByTag[r.tag])
	}
	return 0
}
