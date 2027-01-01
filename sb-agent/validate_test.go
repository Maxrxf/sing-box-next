package main

import (
	"strings"
	"testing"
)

// 入口校验 helpers
func TestAudit2Validators(t *testing.T) {
	for _, good := range []string{"gateway.icloud.com", "a-b.example.co.uk"} {
		if !validDomainName(good) {
			t.Errorf("domain rejected: %s", good)
		}
	}
	for _, bad := range []string{"", "no-dot", "-bad.example.com", "bad..example.com",
		"exa mple.com", "example.com;rm", "example.123", "under_score.example.com"} {
		if validDomainName(bad) {
			t.Errorf("domain accepted: %q", bad)
		}
	}
	if !validUUID("11111111-2222-3333-4444-555555555555") || validUUID("not-a-uuid") {
		t.Error("uuid validator wrong")
	}
	if !validHostOrIP("2001:db8::1") || !validHostOrIP("cdn.example.com") ||
		validHostOrIP("bad host") || validHostOrIP("1.2.3.4:443") {
		t.Error("hostOrIP validator wrong")
	}
	if !validWsPath("/abc123-vless") || validWsPath("/"+strings.Repeat("a", 200)+"-vless") ||
		validWsPath("abc-vless") || validWsPath("/a b-vless") {
		t.Error("wsPath validator wrong")
	}
}
