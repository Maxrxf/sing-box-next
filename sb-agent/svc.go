package main

// 服务定义生成（OpenRC init / systemd unit 文本），与旧 bash 版逐字等价。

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

// openrcDefinition：命令都是简单 argv，拆首词为 command、余下为 command_args；
// 首词无路径时解析为绝对路径，避免 OpenRC 环境 PATH 差异；args 转义防注入。
func openrcDefinition(key, label, cmd, configDir string) string {
	return openrcDefinitionEnv(key, label, cmd, configDir, "")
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

func openrcDefinitionEnv(key, label, cmd, configDir, envFile string) string {
	cmd = ensureNoAutoupdate(cmd)
	svc := openrcSvcName(key)
	bin, args := cmd, ""
	if i := strings.Index(cmd, " "); i >= 0 {
		bin, args = cmd[:i], cmd[i+1:]
	}
	if !strings.Contains(bin, "/") {
		if resolved, err := exec.LookPath(bin); err == nil {
			bin = resolved
		}
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`, "`", "\\`")
	args = r.Replace(args)
	envLine := ""
	if envFile != "" {
		envLine = fmt.Sprintf("if [ -r \"%s\" ]; then set -a; . \"%s\"; set +a; fi\n", envFile, envFile)
	}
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
`, label, svc, label, bin, args, svc, configDir, configDir, key, configDir, key, envLine)
}

// systemdDefinition：描述与加固参数按 key 模板化
func systemdDefinition(key, cmd, configDir string) string {
	return systemdDefinitionEnv(key, cmd, configDir, "")
}

func systemdDefinitionEnv(key, cmd, configDir, envFile string) string {
	cmd = ensureNoAutoupdate(cmd)
	var desc, after, extra string
	switch key {
	case "sing-box":
		desc = "sing-box service\nDocumentation=https://sing-box.sagernet.org/"
		after = "network.target nss-lookup.target"
		extra = "User=root\nExecReload=/bin/kill -HUP $MAINPID\nRestartSec=3\nLimitNOFILE=1000000\nNoNewPrivileges=true\nProtectSystem=strict\nProtectHome=true\nPrivateTmp=true"
	case "agent":
		desc = "sing-box agent daemon (subscribe/dispatch/watcher/stats, localhost only)"
		after = "network.target sing-box.service"
		extra = "RestartSec=3s\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nReadWritePaths=" + configDir + "\nCapabilityBoundingSet=\nRestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX"
	default:
		desc = fmt.Sprintf("Cloudflare Tunnel (%s)", key)
		after = "network.target"
		extra = "NoNewPrivileges=yes\nTimeoutStartSec=0\nRestartSec=5s"
	}
	envLine := ""
	if envFile != "" {
		envLine = "EnvironmentFile=" + envFile + "\n"
	}
	return fmt.Sprintf("[Unit]\nDescription=%s\nAfter=%s\n\n[Service]\nType=simple\nWorkingDirectory=%s\n%sExecStart=%s\nRestart=on-failure\n%s\n\n[Install]\nWantedBy=multi-user.target\n",
		desc, after, configDir, envLine, cmd, extra)
}
