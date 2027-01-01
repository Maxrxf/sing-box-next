package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateTemplate(t *testing.T) {
	if !validateTemplateData([]byte(embeddedTemplate)) {
		t.Error("embedded template should validate")
	}
	for _, bad := range []string{
		`{}`, `[]`, `{"outbounds":[]}`,
		`{"outbounds":["<OUTBOUND_REPLACE>"]}`,
		`{"outbounds":[{"outbounds":["<NODE_REPLACE>"]}]}`,
		`not json`,
	} {
		if validateTemplateData([]byte(bad)) {
			t.Errorf("should not validate: %s", bad)
		}
	}
}

// 模板原样生成：额外字段不清洗，占位符照常注入
func TestTemplatePreservedVerbatim(t *testing.T) {
	tpl := `{
	  "log": {"level":"warn","output":"/tmp/custom.log"},
	  "ntp": {"enabled":true,"server":"time.example.com"},
	  "inbounds": [
	    {"type":"mixed","tag":"mixed-in","listen":"0.0.0.0","listen_port":7890}
	  ],
	  "outbounds": [
	    "<OUTBOUND_REPLACE>",
	    {"type":"selector","tag":"proxy","outbounds":["<NODE_REPLACE>"]},
	    {"type":"direct","tag":"direct"}
	  ],
	  "experimental": {"clash_api":{"external_controller":"0.0.0.0:9090","secret":"custom"}}
	}`
	params := testParams()
	dir := t.TempDir()
	params.TemplateFile = filepath.Join(dir, "tpl.json")
	if err := os.WriteFile(params.TemplateFile, []byte(tpl), 0o600); err != nil {
		t.Fatal(err)
	}
	out := runGenParams(t, params)
	client, err := os.ReadFile(filepath.Join(out, "sing-box.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"/tmp/custom.log", `"ntp"`, "time.example.com",
		"0.0.0.0:9090", `"secret": "custom"`, `"listen": "0.0.0.0"`} {
		if !strings.Contains(string(client), want) {
			t.Errorf("template field %q not preserved:\n%s", want, client)
		}
	}
	if strings.Contains(string(client), "REPLACE") {
		t.Errorf("placeholder left in sing-box.json:\n%s", client)
	}
}

// 客户端 check 不过只警告、仍分发，服务端正常落盘
func TestAudit2ClientCheckFailStillDistributed(t *testing.T) {
	a := testApp(t)
	a.ensureDirs()
	bin := filepath.Join(a.configDir, "fake-sing-box")
	os.WriteFile(bin, []byte("#!/bin/sh\nif [ \"$1\" = version ]; then exit 0; fi\ngrep -q BADCLIENT \"$3\" && exit 1\nexit 0\n"), 0o755)
	a.binPath = bin
	a.genTmp = t.TempDir()
	os.WriteFile(filepath.Join(a.genTmp, "config.json"), []byte(`{"inbounds":[]}`), 0o600)
	os.WriteFile(filepath.Join(a.genTmp, "links.txt"), []byte("vless://x\n"), 0o600)
	os.WriteFile(filepath.Join(a.genTmp, "subscription.b64"), []byte("eA==\n"), 0o600)
	os.WriteFile(filepath.Join(a.genTmp, "info.txt"), []byte("info\n"), 0o600)
	os.WriteFile(filepath.Join(a.genTmp, "sing-box.json"), []byte(`{"BADCLIENT":true}`), 0o600)
	os.WriteFile(filepath.Join(a.configDir, "sub/sing-box.json"), []byte("OLDCLIENT"), 0o600)
	os.WriteFile(a.configFile(), []byte("OLDCONFIG"), 0o600)
	a.protosArr = []string{"vless-ws-tls"}
	a.effPorts = []int{2096}
	a.wsEnabled = false
	a.subscribe = "true"
	a.writeGeneratedOutputs()
	client, _ := os.ReadFile(filepath.Join(a.configDir, "sub/sing-box.json"))
	if !strings.Contains(string(client), "BADCLIENT") {
		t.Errorf("client not distributed despite check failure: %s", client)
	}
	cfg, _ := os.ReadFile(a.configFile())
	if !strings.Contains(string(cfg), "inbounds") {
		t.Errorf("server config not installed: %s", cfg)
	}
	baks, _ := filepath.Glob(a.configFile() + ".bak.*")
	if len(baks) != 1 {
		t.Errorf("backups=%v want 1", baks)
	}
}

func TestTemplateHTTPBanned(t *testing.T) {
	a := &app{out: &strings.Builder{}, errOut: &strings.Builder{}, logFile: os.DevNull,
		configDir: t.TempDir(), genTmp: t.TempDir(), clientTemplate: "http://example.com/tpl"}
	if a.prepareClientTemplate() {
		t.Error("http template should be rejected")
	}
}
