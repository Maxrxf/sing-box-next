package main

import (
	"encoding/base64"
	"encoding/json"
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

func TestGenExtras(t *testing.T) {
	p := testParams()
	dir := t.TempDir()
	tpl := filepath.Join(dir, "tpl.json")
	os.WriteFile(tpl, []byte(embeddedTemplate), 0o600)
	p.TemplateFile = tpl
	p.StatsEnabled, p.StatsSecret, p.StatsPort = true, "s3cret", 19090
	p.Info = &genInfo{
		ConfigDir: "/etc/sing-box", PortsLabel: "CF443系默认",
		TemplateSource: "内嵌 Maxrxf 模板", ArgoTunnelEnabled: true,
		SubscribeFiles:   true,
		PortMap:          "59876,59876,59877,,59877,59878,59879",
		SubscribeEnabled: true, SubscribeToken: "tok123",
		ArgoFlag: true, SubscribeArgo: true,
		AlpineNote: "Alpine + OpenRC：说明\n",
	}
	out := runGenParams(t, p)

	// sing-box.json：占位符全替换，naive 双出站展开，分组含全部 tag
	data, err := os.ReadFile(filepath.Join(out, "sing-box.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "REPLACE") {
		t.Error("placeholder left in sing-box.json")
	}
	var client struct {
		Outbounds []struct {
			Tag       string   `json:"tag"`
			Outbounds []string `json:"outbounds"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(data, &client); err != nil {
		t.Fatal(err)
	}
	// Maxrxf 模板：8 节点出站 + Direct/Manual/Automatic/5 分组
	if len(client.Outbounds) != 16 {
		t.Errorf("outbounds = %d, want 16", len(client.Outbounds))
	}
	for _, o := range client.Outbounds {
		if o.Tag == "Automatic" && len(o.Outbounds) != 8 {
			t.Errorf("Automatic group = %v, want 8 nodes", o.Outbounds)
		}
		if o.Tag == "Manual" && len(o.Outbounds) != 10 {
			t.Errorf("Manual group = %v, want Direct+Automatic+8", o.Outbounds)
		}
	}

	// config.json：7 inbound + clash_api
	data, _ = os.ReadFile(filepath.Join(out, "config.json"))
	var server struct {
		Inbounds     []json.RawMessage `json:"inbounds"`
		Experimental struct {
			ClashAPI struct {
				Secret string `json:"secret"`
			} `json:"clash_api"`
		} `json:"experimental"`
	}
	if err := json.Unmarshal(data, &server); err != nil {
		t.Fatal(err)
	}
	if len(server.Inbounds) != 7 || server.Experimental.ClashAPI.Secret != "s3cret" {
		t.Errorf("config.json wrong: inbounds=%d secret=%q", len(server.Inbounds), server.Experimental.ClashAPI.Secret)
	}

	// subscription.b64 与 links.txt 对应
	links, _ := os.ReadFile(filepath.Join(out, "links.txt"))
	b64, _ := os.ReadFile(filepath.Join(out, "subscription.b64"))
	dec, err := base64.StdEncoding.DecodeString(string(b64))
	if err != nil || string(dec) != string(links) {
		t.Error("subscription.b64 mismatch")
	}

	// info.txt 全文关键段
	info, _ := os.ReadFile(filepath.Join(out, "info.txt"))
	for _, want := range []string{
		"协议：XTLS + Reality", "节点名：🇺🇸testhost", "端口：CF443系默认",
		"Argo 隧道：开（类型：temp，域名：临时隧道）",
		"https://TRY_CLOUDFLARE_SUB/tok123/sub", "动态订阅：关",
		"端口映射（内网监听", "Alpine + OpenRC：说明", "链接：\nvless://",
	} {
		if !strings.Contains(string(info), want) {
			t.Errorf("info missing %q", want)
		}
	}
}

func TestGenClientErrorNoOutput(t *testing.T) {
	p := testParams()
	dir := t.TempDir()
	tpl := filepath.Join(dir, "tpl.json")
	os.WriteFile(tpl, []byte(`{"outbounds":[]}`), 0o600) // 无占位符：合并后仍有出站？无节点注入
	p.TemplateFile = tpl
	out := runGenParams(t, p)
	// 模板 outbounds 为空：合并后为空判失败，不产 sing-box.json，gen 本身成功
	if _, err := os.Stat(filepath.Join(out, "sing-box.json")); !os.IsNotExist(err) {
		t.Errorf("sing-box.json should not exist on template failure")
	}
	// 模板文件不存在 -> 同上
	p.TemplateFile = filepath.Join(dir, "nope.json")
	out = runGenParams(t, p)
	if _, err := os.Stat(filepath.Join(out, "sing-box.json")); !os.IsNotExist(err) {
		t.Errorf("sing-box.json should not exist on missing template")
	}
	if _, err := os.Stat(filepath.Join(out, "config.json")); err != nil {
		t.Errorf("config.json should still exist: %v", err)
	}
}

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
