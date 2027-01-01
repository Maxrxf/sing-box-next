package main

// 服务定义生成（OpenRC init / systemd unit 文本）。
//
// argv 引用约定：cmd 是空格分隔的 argv 串，含空格/特殊字符的单个
// 参数由构造方用 svcQuoteArg 单引号包裹；本层拆词（认单引号段）后
// 按 init 系统重新引用。last-args 等外部值带空格时只能成为单个
// 参数，无法注入额外守护 flag（systemd 正确分组；OpenRC
// command_args 是字符串拆词，单引号段至少保证不被当新 flag 解析
// 成功——构造方另有字段级校验，见 setupAgentService）。

import (
	"fmt"
	"os/exec"
	"strings"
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
		case c == '\'' && i+3 < len(cmd) && cmd[i+1] == '\\' && cmd[i+2] == '\'' && cmd[i+3] == '\'':
			// '\'' 序列 = 一个字面单引号（svcQuoteArg 转义形）
			inArg = true
			cur.WriteByte('\'')
			i += 4
		case c == '\'':
			inArg = true
			i++
			for i < len(cmd) {
				// 引号段内 '\'' 序列 = 字面单引号，段继续
				if i+3 < len(cmd) && cmd[i] == '\'' && cmd[i+1] == '\\' &&
					cmd[i+2] == '\'' && cmd[i+3] == '\'' {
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

func openrcDefinition(key, label, cmd, configDir string) string {
	return openrcDefinitionEnv(key, label, cmd, configDir, "")
}

func openrcDefinitionEnv(key, label, cmd, configDir, envFile string) string {
	cmd = ensureNoAutoupdate(cmd)
	svc := openrcSvcName(key)
	argv := splitSvcCmd(cmd)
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

// systemdDefinition：描述与加固参数按 key 模板化
func systemdDefinition(key, cmd, configDir string) string {
	return systemdDefinitionEnv(key, cmd, configDir, "")
}

func systemdDefinitionEnv(key, cmd, configDir, envFile string) string {
	cmd = ensureNoAutoupdate(cmd)
	argv := splitSvcCmd(cmd)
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
