package main

import (
	"strings"
	"testing"
)

func TestSvcDefinitions(t *testing.T) {
	openrc := openrcDefinitionEnv("agent", "sb-agent 守护进程", "/etc/sing-box/sb-agent --config-dir /etc/sing-box --watch=true", "/etc/sing-box", "")
	for _, want := range []string{
		"#!/sbin/openrc-run", `name="sing-box-agent"`, `command="/etc/sing-box/sb-agent"`,
		`command_args="--config-dir /etc/sing-box --watch=true"`,
		`pidfile="/run/sing-box-agent.pid"`, `output_log="/etc/sing-box/log/agent.log"`,
	} {
		if !strings.Contains(openrc, want) {
			t.Errorf("openrc missing %q\n%s", want, openrc)
		}
	}
	// args 转义
	esc := openrcDefinitionEnv("argo", "Argo", `/bin/cloudflared run --token a"b$c`, "/etc/sing-box", "")
	if !strings.Contains(esc, `a\"b\$c`) {
		t.Errorf("openrc escape wrong:\n%s", esc)
	}
	unit := systemdDefinitionEnv("sing-box", "/usr/local/bin/sing-box run -c /etc/sing-box/conf/config.json", "/etc/sing-box", "")
	for _, want := range []string{
		"Description=sing-box service\nDocumentation=https://sing-box.sagernet.org/",
		"ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/conf/config.json",
		"ExecReload=/bin/kill -HUP $MAINPID", "LimitNOFILE=1000000",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit missing %q\n%s", want, unit)
		}
	}
	agent := systemdDefinitionEnv("agent", "/etc/sing-box/sb-agent --watch=true", "/etc/sing-box", "")
	if !strings.Contains(agent, "ReadWritePaths=/etc/sing-box") || !strings.Contains(agent, "After=network.target sing-box.service") {
		t.Errorf("agent unit wrong:\n%s", agent)
	}
	argo := systemdDefinitionEnv("argo-ws", "/bin/cloudflared tunnel run", "/etc/sing-box", "")
	if !strings.Contains(argo, "Description=Cloudflare Tunnel (argo-ws)") {
		t.Errorf("argo unit wrong:\n%s", argo)
	}
}

func TestServiceEnvAndRespawn(t *testing.T) {
	oc := openrcDefinitionEnv("argo", "Argo", "/etc/sing-box/cloudflared tunnel run", "/etc/sing-box", "/etc/sing-box/.argo-token")
	for _, want := range []string{`supervisor="supervise-daemon"`, "respawn_delay=5", ".argo-token", "set -a"} {
		if !strings.Contains(oc, want) {
			t.Errorf("openrc missing %q:\n%s", want, oc)
		}
	}
	if strings.Contains(oc, "--token") {
		t.Error("openrc must not contain token flag")
	}
	unit := systemdDefinitionEnv("argo", "/etc/sing-box/cloudflared tunnel run", "/etc/sing-box", "/etc/sing-box/.argo-token")
	if !strings.Contains(unit, "EnvironmentFile=/etc/sing-box/.argo-token") {
		t.Errorf("systemd missing EnvironmentFile:\n%s", unit)
	}
}

// cloudflared 所有模式 --no-autoupdate（服务定义层注入）
func TestEnsureNoAutoupdate(t *testing.T) {
	for _, cmd := range []string{
		"/etc/sing-box/cloudflared tunnel --edge-ip-version auto run",
		"/etc/sing-box/cloudflared tunnel --config /etc/sing-box/tunnel.yml run",
	} {
		if got := ensureNoAutoupdate(cmd); !strings.Contains(got, "tunnel --no-autoupdate ") {
			t.Errorf("ensureNoAutoupdate(%q) = %q", cmd, got)
		}
		oc := openrcDefinitionEnv("argo", "Argo", cmd, "/etc/sing-box", "")
		if !strings.Contains(oc, "--no-autoupdate") {
			t.Errorf("openrc missing --no-autoupdate:\n%s", oc)
		}
		unit := systemdDefinitionEnv("argo", cmd, "/etc/sing-box", "")
		if !strings.Contains(unit, "--no-autoupdate") {
			t.Errorf("systemd missing --no-autoupdate:\n%s", unit)
		}
	}
	already := "/bin/cloudflared tunnel --no-autoupdate run"
	if got := ensureNoAutoupdate(already); got != already {
		t.Errorf("double inject: %q", got)
	}
	if got := ensureNoAutoupdate("/usr/local/bin/sing-box run -c /x"); strings.Contains(got, "no-autoupdate") {
		t.Errorf("sing-box cmd polluted: %q", got)
	}
}

// svc argv 引用：带空格的值只能成为单个参数，无法注入守护 flag
func TestSvcArgQuotingNoFlagInjection(t *testing.T) {
	cmd := "/etc/sing-box/sb-agent --config-dir /etc/sing-box " +
		svcQuoteArg("--server-ip=1.2.3.4 --auto-update=true") + " --watch=true"
	argv := splitSvcCmd(cmd)
	if len(argv) != 5 || argv[3] != "--server-ip=1.2.3.4 --auto-update=true" {
		t.Fatalf("argv split wrong: %q", argv)
	}
	unit := systemdDefinitionEnv("agent", cmd, "/etc/sing-box", "")
	if !strings.Contains(unit, `ExecStart=/etc/sing-box/sb-agent --config-dir /etc/sing-box "--server-ip=1.2.3.4 --auto-update=true" --watch=true`) {
		t.Errorf("systemd ExecStart not quoted as single arg:\n%s", unit)
	}
	oc := openrcDefinitionEnv("agent", "sb-agent 守护进程", cmd, "/etc/sing-box", "")
	if !strings.Contains(oc, `command_args="--config-dir /etc/sing-box '--server-ip=1.2.3.4 --auto-update=true' --watch=true"`) {
		t.Errorf("openrc command_args not quoted as single arg:\n%s", oc)
	}
	// systemd %/$ 转义（specifier/变量展开不得生效）
	unit = systemdDefinitionEnv("agent", "/bin/agent "+svcQuoteArg("--x=%n$HOME"), "/etc/sing-box", "")
	if !strings.Contains(unit, "--x=%%n$$HOME") {
		t.Errorf("systemd %%/$ not escaped:\n%s", unit)
	}
	// 单引号往返
	if got := splitSvcCmd(svcQuoteArg("a'b c")); len(got) != 1 || got[0] != "a'b c" {
		t.Errorf("quote roundtrip: %q", got)
	}
}
