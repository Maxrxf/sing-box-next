package main

import (
	"os"
	"strings"
	"testing"
)

func TestPortsAndLetters(t *testing.T) {
	if !portsListValid("443,443,8443", "xtls-reality,hysteria2,tuic") {
		t.Fatal("valid ports rejected")
	}
	if portsListValid("443,443", "xtls-reality,anytls-reality") {
		t.Fatal("tcp duplicate accepted")
	}
	if portsListValid("18083", "xtls-reality") {
		t.Fatal("reserved port accepted")
	}
	if got, ok := lettersToProtocols("bcd"); !ok || got != "xtls-reality,hysteria2,anytls-reality" {
		t.Fatalf("letters bcd: %s %v", got, ok)
	}
	if _, ok := lettersToProtocols("bb"); ok {
		t.Fatal("duplicate letters accepted")
	}
	// 协议输入只接受字母：全名/别名/逗号分隔/a 混排一律拒绝
	for _, bad := range []string{"xtls-reality", "xtls-reality,hysteria2", "hy2", "xtls", "b,c,d", "ab", "ba", "i", "l", "m", "n", "B", ""} {
		if _, ok := lettersToProtocols(bad); ok {
			t.Fatalf("non-letter protocols accepted: %q", bad)
		}
	}
	if got, ok := lettersToProtocols("bcdf"); !ok || got != "xtls-reality,hysteria2,anytls-reality,naive" {
		t.Fatalf("letters bcdf: %s %v", got, ok)
	}
	if got, ok := lettersToProtocols("a"); !ok || got != defaultProtocols() {
		t.Fatalf("letters a: %s %v", got, ok)
	}
	if protocolsToLetters(defaultProtocols()) != "a" {
		t.Fatal("all letters != a")
	}
	// 输入顺序归一化为协议表顺序（ws 末尾 h）
	if got, ok := lettersToProtocols("hcb"); !ok || got != "xtls-reality,hysteria2,vless-ws-tls" {
		t.Fatalf("letters hcb: %s %v", got, ok)
	}
	if defaultPortsFor(defaultProtocols()) != "443,443,8443,8443,2053,2083,2096" {
		t.Fatalf("default ports: %s", defaultPortsFor(defaultProtocols()))
	}
}

// 协议字母派生后输出逐字不变：hint 全串、全选字母、范围边界。
func TestRefactorProtoLetterDerivation(t *testing.T) {
	wantHint := "a=全选 b=xtls-reality c=hysteria2 d=anytls-reality e=tuic f=naive g=snell h=vless-ws-tls"
	if protoLetterHint != wantHint {
		t.Errorf("protoLetterHint = %q, want %q", protoLetterHint, wantHint)
	}
	if got := protocolsToLetters(defaultProtocols()); got != "a" {
		t.Errorf("protocolsToLetters(全选) = %q, want a", got)
	}
	for _, in := range []string{"b", "h", "bh", "bcdefgh"} {
		if _, ok := lettersToProtocols(in); !ok {
			t.Errorf("lettersToProtocols(%q) 应合法", in)
		}
	}
	for _, in := range []string{"i", "bb", "ab", ""} {
		if _, ok := lettersToProtocols(in); ok {
			t.Errorf("lettersToProtocols(%q) 应非法", in)
		}
	}
}

func TestProtocolsAExpands(t *testing.T) {
	a := &app{out: &strings.Builder{}, errOut: &strings.Builder{}, logFile: os.DevNull}
	a.parseArgs([]string{"install", "--protocols", "a"})
	if a.protocols != defaultProtocols() {
		t.Errorf("protocols = %q, want all", a.protocols)
	}
	a.validateProtocols("a")
	if len(a.protosArr) != 7 {
		t.Errorf("protosArr = %v, want 7", a.protosArr)
	}
}
