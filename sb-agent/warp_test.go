package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const mockWarpResp = `{"id":"dev1","token":"tok1","config":{
 "client_id":"AQID",
 "interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110:abcd::2"}},
 "peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
   "endpoint":{"host":"engage.cloudflareclient.com:2408","v4":"162.159.192.1:2408","v6":"[2606:4700:d0::a29f:c001]:2408"}}]}}`

func TestParseWarpRegResponse(t *testing.T) {
	w, err := parseWarpRegResponse([]byte(mockWarpResp), "priv")
	if err != nil {
		t.Fatal(err)
	}
	if w.AddressV4 != "172.16.0.2" || w.PeerEndpoint != "engage.cloudflareclient.com:2408" {
		t.Fatalf("字段错: %+v", w)
	}
	if len(w.Reserved) != 3 || w.Reserved[0] != 1 || w.Reserved[2] != 3 {
		t.Fatalf("reserved 错: %v", w.Reserved)
	}
	if _, err := parseWarpRegResponse([]byte(`{}`), "p"); err == nil {
		t.Fatal("空响应应报错")
	}
}

func TestEnsureWarpMockRegisterAndReuse(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		calls++
		var body map[string]string
		if json.NewDecoder(r.Body).Decode(&body) != nil || body["key"] == "" {
			t.Error("注册请求缺 key")
		}
		rw.Write([]byte(mockWarpResp))
	}))
	defer srv.Close()
	t.Setenv("SB_WARP_REG_URL", srv.URL)
	dir := t.TempDir()
	a := &app{configDir: dir, warp: "true", out: &strings.Builder{}, errOut: &strings.Builder{}}
	w, err := a.ensureWarp()
	if err != nil || w == nil {
		t.Fatalf("注册失败: %v", err)
	}
	fi, err := os.Stat(filepath.Join(dir, ".warp.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf(".warp.json 权限错: %v %v", fi, err)
	}
	if _, err := a.ensureWarp(); err != nil || calls != 1 {
		t.Fatalf("应复用不重复注册 calls=%d err=%v", calls, err)
	}
	a.warpForce = true
	if _, err := a.ensureWarp(); err != nil || calls != 2 {
		t.Fatalf("强制应重新注册 calls=%d err=%v", calls, err)
	}
	a.warp = "false"
	if w, err := a.ensureWarp(); w != nil || err != nil || calls != 2 {
		t.Fatal("关闭时不应注册")
	}
}

func TestWarpInjectServerConfig(t *testing.T) {
	w, _ := parseWarpRegResponse([]byte(mockWarpResp), "privkey")
	dir := t.TempDir()
	g := &genOut{p: &genParams{Warp: w}, dir: dir}
	if err := g.assembleServerConfig(); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	s := string(data)
	for _, want := range []string{`"endpoints"`, `"type": "wireguard"`, `"tag": "warp"`,
		`"geosite-netflix"`, `"geosite-openai"`, `"final": "direct"`,
		`"http_clients"`, `"tag": "rule-set-direct"`, `"detour": "direct"`,
		`"default_http_client": "rule-set-direct"`,
		`"ntp"`, `"server": "time.apple.com"`, `"interval": "30m0s"`,
		`"url": "https://testingcf.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/{tag}.srs"`,
		`"reserved"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("config 缺 %s:\n%s", want, s)
		}
	}
	if strings.Contains(s, "download_detour") {
		t.Fatalf("download_detour 已弃用不应再生成:\n%s", s)
	}
	// allowed_ips 必须显式双栈：省略默认双栈是 1.15 才有，
	// 1.14 check 报 missing allowed ips for peer 0
	if !strings.Contains(s, `"allowed_ips"`) ||
		!strings.Contains(s, `"0.0.0.0/0"`) || !strings.Contains(s, `"::/0"`) {
		t.Fatalf("allowed_ips 应显式双栈生成:\n%s", s)
	}
	// tag 数组一条定义 8 个规则集，update_interval 省略（默认 1d）
	if strings.Contains(s, "update_interval") || strings.Count(s, `"type": "remote"`) != 1 {
		t.Fatalf("规则集应为 tag 数组单条定义且无 update_interval:\n%s", s)
	}
	// 关：不注入 warp/http_clients，ntp 常驻
	g2 := &genOut{p: &genParams{}, dir: dir}
	if err := g2.assembleServerConfig(); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(filepath.Join(dir, "config.json"))
	if strings.Contains(string(data), "warp") || strings.Contains(string(data), "http_clients") {
		t.Fatal("关闭时不应注入 warp/http_clients")
	}
	if !strings.Contains(string(data), `"server": "time.apple.com"`) {
		t.Fatal("ntp 应常驻服务端 config")
	}
}

func TestWarpLastArgsRoundTrip(t *testing.T) {
	if !validLastArgValue("WARP", "true") || validLastArgValue("WARP", "yes") {
		t.Fatal("WARP 校验错")
	}
}
