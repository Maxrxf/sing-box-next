package main

import (
	"strings"
	"testing"
)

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
