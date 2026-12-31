package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testParams() genParams {
	return genParams{
		Protocols: []genProto{
			{Name: "xtls-reality", Port: 443, LinkPort: 59876, ShortID: "aaaa1111", Enabled: true},
			{Name: "hysteria2", Port: 443, LinkPort: 59876, ShortID: "bbbb2222", Enabled: true},
			{Name: "tuic", Port: 8443, LinkPort: 59877, ShortID: "cccc3333", Enabled: true},
			{Name: "vless-ws-tls", Port: 2096, LinkPort: 2096, ShortID: "dddd4444", Enabled: true},
			{Name: "anytls-reality", Port: 8443, LinkPort: 59877, ShortID: "eeee5555", Enabled: true},
			{Name: "naive", Port: 2083, LinkPort: 59878, ShortID: "ffff6666", Enabled: true},
			{Name: "snell", Port: 2053, LinkPort: 59879, ShortID: "1111aaaa", Enabled: true},
		},
		UUID: "11111111-2222-3333-4444-555555555555", SNI: "www.microsoft.com", ServerIP: "1.2.3.4",
		NodeName: "🇺🇸testhost", NodeNameEnc: "%F0%9F%87%BA%F0%9F%87%B8testhost",
		Priv: "PRIVKEY", Pub: "PUBKEY", Cert: "/etc/sing-box/cert/cert.pem",
		Key: "/etc/sing-box/cert/key.pem", Cert200: "/etc/sing-box/cert/cert_200.pem",
		Cert200Content: "-----BEGIN CERTIFICATE-----\nMIIBtest\n-----END CERTIFICATE-----\n",
		PinB64:         "PINB64=", PinHex: "aabbcc", Hy2Obfs: "gecko", Hy2ObfsPassword: "obfspw",
		Hy2Up: 100, Hy2Down: 200, Hy2Hopping: "20000:30000",
		Hy2RealmURL: "https://realm.hy2.io", Hy2RealmToken: "public",
		Hy2RealmSTUN: "stun.l.google.com:19302",
		ArgoEnabled:  true, ArgoType: "temp", CDNPort: 443, VlessDomain: "www.microsoft.com",
	}
}

func runGenParams(t *testing.T, p genParams) string {
	t.Helper()
	dir := t.TempDir()
	b, _ := json.Marshal(p)
	pf := filepath.Join(dir, "params.json")
	if err := os.WriteFile(pf, b, 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	if err := runGen([]string{"--params", pf, "--out", out}); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestGenSevenProtocols(t *testing.T) {
	out := runGenParams(t, testParams())
	for i := 0; i < 7; i++ {
		if _, err := os.Stat(filepath.Join(out, "inbound-"+string(rune('0'+i))+".json")); err != nil {
			t.Errorf("missing inbound-%d: %v", i, err)
		}
	}
	for _, proto := range []string{"xtls-reality", "hysteria2", "tuic", "vless-ws-tls", "anytls-reality", "naive", "snell"} {
		data, err := os.ReadFile(filepath.Join(out, "outbound-"+proto+".json"))
		if err != nil {
			t.Errorf("missing outbound %s", proto)
			continue
		}
		if !json.Valid(data) {
			t.Errorf("outbound %s invalid json", proto)
		}
	}
	links, _ := os.ReadFile(filepath.Join(out, "links.txt"))
	if n := len(strings.Split(strings.TrimSpace(string(links)), "\n")); n != 8 {
		t.Errorf("links = %d lines, want 8 (naive x2)", n)
	}
	for _, want := range []string{"vless://", "hysteria2://", "tuic://", "anytls://", "naive+https://", "naive+quic://", "snell://", "TRY_CLOUDFLARE_WS"} {
		if !strings.Contains(string(links), want) {
			t.Errorf("links missing %s", want)
		}
	}
	// hy2 客户端带宽与服务端互换
	var hy2 map[string]any
	data, _ := os.ReadFile(filepath.Join(out, "outbound-hysteria2.json"))
	json.Unmarshal(data, &hy2)
	if hy2["up_mbps"] != float64(200) || hy2["down_mbps"] != float64(100) {
		t.Errorf("hy2 bw swap wrong: %v", hy2)
	}
}

func TestGenVariants(t *testing.T) {
	p := testParams()
	p.Hy2Obfs = "none"
	p.PinB64, p.PinHex = "", ""
	p.ArgoEnabled = false
	p.CDNHost = "cdn.example.com"
	p.Protocols[3].Enabled = true
	out := runGenParams(t, p)
	links, _ := os.ReadFile(filepath.Join(out, "links.txt"))
	for _, want := range []string{"insecure=1", "allow_insecure=1", "cdn.example.com", "-vless-ws-tls-cdn"} {
		if !strings.Contains(string(links), want) {
			t.Errorf("links missing %s", want)
		}
	}
	if strings.Contains(string(links), "obfs=") {
		t.Error("obfs none but link has obfs")
	}
	// realm
	p.Hy2Realm = true
	out = runGenParams(t, p)
	data, _ := os.ReadFile(filepath.Join(out, "outbound-hysteria2.json"))
	if !strings.Contains(string(data), `"realm"`) || strings.Contains(string(data), `"server"`) {
		t.Errorf("realm outbound wrong: %s", data)
	}
	// disabled ws skipped
	p.Protocols[3].Enabled = false
	out = runGenParams(t, p)
	if _, err := os.Stat(filepath.Join(out, "inbound-3.json")); !os.IsNotExist(err) {
		t.Error("disabled ws should not generate inbound-3")
	}
}
