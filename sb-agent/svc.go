package main

// svc 子命令：服务定义生成（OpenRC init / systemd unit 文本），bash 只落盘+注册。
// 输出与旧 bash write_openrc_service/write_systemd_unit 逐字等价。

import (
	"flag"
	"fmt"
	"os"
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
	return fmt.Sprintf(`#!/sbin/openrc-run
# sing-box-openrc：%s，由安装脚本生成，别手动改（重跑 generate-config 会覆盖）。
name="%s"
description="%s"
command="%s"
command_args="%s"
command_background="yes"
pidfile="/run/%s.pid"
directory="%s"
output_log="%s/log/%s.log"
error_log="%s/log/%s.log"

depend() {
    need net
}
`, label, svc, label, bin, args, svc, configDir, configDir, key, configDir, key)
}

// systemdDefinition：描述与加固参数按 key 模板化
func systemdDefinition(key, cmd, configDir string) string {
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
	var b strings.Builder
	b.WriteString("[Unit]\n")
	fmt.Fprintf(&b, "Description=%s\n", desc)
	fmt.Fprintf(&b, "After=%s\n", after)
	b.WriteString("\n[Service]\nType=simple\n")
	fmt.Fprintf(&b, "WorkingDirectory=%s\n", configDir)
	fmt.Fprintf(&b, "ExecStart=%s\n", cmd)
	b.WriteString("Restart=on-failure\n")
	if extra != "" {
		b.WriteString(extra + "\n")
	}
	b.WriteString("\n[Install]\nWantedBy=multi-user.target\n")
	return b.String()
}

func runSvc(args []string) error {
	fs := flag.NewFlagSet("svc", flag.ContinueOnError)
	initSys := fs.String("init", "", "openrc|systemd")
	key := fs.String("key", "", "sing-box|agent|argo|argo-ws")
	label := fs.String("label", "", "service label (openrc description)")
	cmd := fs.String("cmd", "", "command line")
	configDir := fs.String("config-dir", "/etc/sing-box", "config directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *key == "" || *cmd == "" {
		return fmt.Errorf("svc 需要 --key 与 --cmd")
	}
	switch *initSys {
	case "openrc":
		fmt.Fprint(os.Stdout, openrcDefinition(*key, *label, *cmd, *configDir))
	case "systemd":
		fmt.Fprint(os.Stdout, systemdDefinition(*key, *cmd, *configDir))
	default:
		return fmt.Errorf("svc --init 只支持 openrc|systemd，当前：%s", *initSys)
	}
	return nil
}
