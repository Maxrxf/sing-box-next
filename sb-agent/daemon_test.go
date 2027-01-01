package main

import (
	"testing"
)

func TestDaemonInvocation(t *testing.T) {
	if !isDaemonInvocation([]string{"--config-dir", "/etc/sing-box", "--watch=true"}) {
		t.Fatal("daemon args not detected")
	}
	if isDaemonInvocation([]string{"install", "--argo", "false"}) || isDaemonInvocation(nil) ||
		isDaemonInvocation([]string{"-n"}) {
		t.Fatal("CLI args misdetected as daemon")
	}
}

const badDomain = "bad-one.trycloudflare.com"

const goodDomain = "good-one.trycloudflare.com"
