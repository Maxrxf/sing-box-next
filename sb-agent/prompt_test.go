package main

import (
	"strings"
	"testing"
)

// isArgoJSONAuth 统一判定：须同时含带引号的 "TunnelSecret" 与 "TunnelID"；
// Token 里恰含 TunnelSecret 子串不再误判为 Json。
func TestRefactorIsArgoJSONAuth(t *testing.T) {
	cases := []struct {
		auth string
		want bool
	}{
		{`{"AccountTag":"x","TunnelSecret":"s","TunnelID":"i"}`, true},
		{"", false},
		{strings.Repeat("A", 60) + "TunnelSecret" + strings.Repeat("B", 60), false}, // Token 含子串
		{`{"TunnelSecret":"s"}`, false},                                             // 缺 TunnelID
		{`{"TunnelID":"i"}`, false},                                                 // 缺 TunnelSecret
		{`TunnelSecret TunnelID`, false},                                            // 无引号
	}
	for _, c := range cases {
		a := &app{argoAuth: c.auth}
		if got := a.isArgoJSONAuth(); got != c.want {
			t.Errorf("isArgoJSONAuth(%q) = %v, want %v", c.auth, got, c.want)
		}
	}
}
