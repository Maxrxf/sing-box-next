package main

// VERIFY.md 真机验证清单的沙盒自动化部分：unit 文本生成、
// .argo-token 落盘权限、Token 固定域名与 ws 临时域名分离、
// Realm 配置生成与 hopping 互斥。只测纯生成/本地文件，不触
// systemctl、Cloudflare 与 NAT——那些只能真机验，见 VERIFY.md
// 对应编号（S*=systemd 轨、T*=Token 固定隧道、R*=Realm）。

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func verifyMustContain(t *testing.T, label, s string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(s, want) {
			t.Errorf("%s missing %q\n%s", label, want, s)
		}
	}
}

func verifyMustNotContain(t *testing.T, label, s string, bads ...string) {
	t.Helper()
	for _, bad := range bads {
		if strings.Contains(s, bad) {
			t.Errorf("%s must not contain %q\n%s", label, bad, s)
		}
	}
}

// S1：四类 systemd unit 文本（sing-box/agent/argo/argo-ws）与
// unit 名映射；端口常量与 VERIFY.md 写死的 18080/18081/18083
// 对齐，改端口须同步改清单。
func TestVerifySystemdUnits(t *testing.T) {
	if agentPort != 18080 || argoOriginPort != 18081 || metricsPortWS != 18083 {
		t.Fatalf("端口常量变了（dispatch=%d ws-origin=%d metrics=%d），同步更新 VERIFY.md",
			agentPort, argoOriginPort, metricsPortWS)
	}
	for key, want := range map[string]string{
		"sing-box": "sing-box", "agent": "sing-box-agent",
		"argo": "argo", "argo-ws": "argo-ws",
	} {
		if got := systemdUnitName(key); got != want {
			t.Errorf("systemdUnitName(%q) = %q, want %q", key, got, want)
		}
	}

	const dir = "/etc/sing-box"
	units := map[string]string{
		"sing-box": systemdDefinitionEnv("sing-box",
			"/usr/local/bin/sing-box run -c /etc/sing-box/conf/config.json", dir, ""),
		"agent": systemdDefinitionEnv("agent",
			"/etc/sing-box/sb-agent --config-dir /etc/sing-box --dispatch-port 18080 --ws-origin 127.0.0.1:18081 --metrics-port 18083 --stats-port 19090 --subscribe=true --ws-proxy=true --watch=true --stats=true --argo-restart-cmd=systemctl,restart,argo-ws --server-ip= --dynamic-sub=false --auto-update=false", dir, ""),
		"argo": systemdDefinitionEnv("argo",
			"/etc/sing-box/cloudflared tunnel --edge-ip-version auto --protocol http2 run",
			dir, "/etc/sing-box/.argo-token"),
		"argo-ws": systemdDefinitionEnv("argo-ws",
			"/etc/sing-box/cloudflared tunnel --edge-ip-version auto --protocol http2 --metrics 127.0.0.1:18083 --url http://127.0.0.1:18080",
			dir, ""),
	}
	for name, unit := range units {
		verifyMustContain(t, name+" unit", unit,
			"[Unit]", "[Service]", "[Install]", "Type=simple",
			"WorkingDirectory=/etc/sing-box", "Restart=on-failure",
			"WantedBy=multi-user.target")
	}
	verifyMustContain(t, "sing-box unit", units["sing-box"],
		"ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/conf/config.json",
		"User=root", "ExecReload=/bin/kill -HUP $MAINPID",
		"LimitNOFILE=1000000", "ProtectSystem=strict",
		"ReadWritePaths=/etc/sing-box")
	verifyMustContain(t, "agent unit", units["agent"],
		"After=network.target sing-box.service",
		"--dispatch-port 18080", "--ws-origin 127.0.0.1:18081",
		"ProtectSystem=strict", "ReadWritePaths=/etc/sing-box",
		"CapabilityBoundingSet=\n",
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX")
	// cloudflared 两 unit 都注入 --no-autoupdate；只有固定隧道
	// argo 带 EnvironmentFile，ws 临时隧道不带、源站指 18080。
	verifyMustContain(t, "argo unit", units["argo"],
		"EnvironmentFile=/etc/sing-box/.argo-token",
		"tunnel --no-autoupdate", "TimeoutStartSec=0")
	verifyMustContain(t, "argo-ws unit", units["argo-ws"],
		"tunnel --no-autoupdate",
		"--metrics 127.0.0.1:18083", "--url http://127.0.0.1:18080")
	verifyMustNotContain(t, "argo-ws unit", units["argo-ws"], "EnvironmentFile=")
	verifyMustNotContain(t, "sing-box unit", units["sing-box"], "EnvironmentFile=")
	verifyMustNotContain(t, "agent unit", units["agent"], "EnvironmentFile=")
}

// S3：WARP 开时 cache_file 路径必须落在 sing-box unit 的
// ReadWritePaths 之内（ProtectSystem=strict 下否则写不进）；
// WARP 关时不生成 cache_file，真机不应期待 cache.db。
func TestVerifyWarpCacheUnderReadWritePaths(t *testing.T) {
	w, err := parseWarpRegResponse([]byte(mockWarpResp),
		"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	g := &genOut{p: &genParams{Warp: w,
		Info: &genInfo{ConfigDir: "/etc/sing-box"}}, dir: dir}
	if err := g.assembleServerConfig(); err != nil {
		t.Fatal(err)
	}
	cfg := readJSON(t, filepath.Join(dir, "config.json"))
	exp, _ := cfg["experimental"].(map[string]any)
	cache, _ := exp["cache_file"].(map[string]any)
	cachePath, _ := cache["path"].(string)
	if cachePath != "/etc/sing-box/conf/cache.db" {
		t.Fatalf("cache_file path = %q, want /etc/sing-box/conf/cache.db", cachePath)
	}
	unit := systemdDefinitionEnv("sing-box",
		"/usr/local/bin/sing-box run -c /etc/sing-box/conf/config.json",
		"/etc/sing-box", "")
	rw := ""
	for _, line := range strings.Split(unit, "\n") {
		if strings.HasPrefix(line, "ReadWritePaths=") {
			rw = strings.TrimPrefix(line, "ReadWritePaths=")
		}
	}
	if rw == "" || !strings.HasPrefix(cachePath, rw+"/") {
		t.Errorf("cache.db %q 不在 ReadWritePaths %q 之内，strict 下写不进", cachePath, rw)
	}

	g2 := &genOut{p: &genParams{}, dir: dir}
	if err := g2.assembleServerConfig(); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	if strings.Contains(string(data), "cache_file") {
		t.Errorf("WARP 关不应生成 cache_file:\n%s", data)
	}
}

// S4：卸载清单覆盖现行四个 systemd unit（真机卸载的删除动作
// 本身只能真机验，此处只锁清单不漏名）。
func TestVerifyUninstallCoversUnits(t *testing.T) {
	units := map[string]bool{}
	for _, svc := range uninstallSvcs {
		units[svc.unit] = true
	}
	for _, want := range []string{"sing-box", "sing-box-agent", "argo", "argo-ws"} {
		if !units[want] {
			t.Errorf("uninstallSvcs 缺 unit %q，卸载会残留该服务定义", want)
		}
	}
}

// T2/T4：Token 模式判定与 .argo-token 落盘——权限恒 600（存量
// 宽松权限也被原子写收紧）、Token 只进环境文件不进 unit 文本
// 与命令行、固定隧道命令不带 --url/--config、ws 临时隧道命令
// 源站指 127.0.0.1:18080 且不带 Token。
func TestVerifyTokenFixedTunnel(t *testing.T) {
	a := testApp(t)
	token := strings.Repeat("A", 150) // 假 Token，只验形态与落盘
	// 预置宽松权限的旧文件，验证重写后收紧到 600
	if err := os.WriteFile(a.argoTokenFile(), []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	a.argo, a.subscribe, a.subscribeArgo = triTrue, triTrue, triTrue
	a.argoDomain = "tunnel.example.com"
	a.argoAuth = token
	a.detectArgoType("xtls-reality,hysteria2,vless-ws-tls")

	if a.argoType != "token" || !a.argoTunnel || !a.argoEnabled || !a.subscribeEnabled {
		t.Fatalf("token 模式判定错: type=%q tunnel=%v ws=%v sub=%v",
			a.argoType, a.argoTunnel, a.argoEnabled, a.subscribeEnabled)
	}
	// 固定域名不进 argoDomainEff：ws 链接域名由临时隧道 watcher
	// 回填，与订阅固定域名分离（T3 的生成侧前提）。
	if a.argoDomainEff != "" {
		t.Errorf("argoDomainEff = %q, want 空（ws 走临时域名）", a.argoDomainEff)
	}
	st, err := os.Stat(a.argoTokenFile())
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf(".argo-token 权限 = %o, want 600", st.Mode().Perm())
	}
	data, _ := os.ReadFile(a.argoTokenFile())
	if string(data) != "TUNNEL_TOKEN='"+token+"'\n" {
		t.Errorf(".argo-token 内容形态错（应为 TUNNEL_TOKEN='...' 单行）")
	}

	verifyMustContain(t, "argoRuns", a.argoRuns,
		"tunnel --no-autoupdate", " run")
	verifyMustNotContain(t, "argoRuns", a.argoRuns,
		token, "--token", "--url", "--config")
	wsCmd := a.tempTunnelCmd()
	verifyMustContain(t, "tempTunnelCmd", wsCmd,
		"--no-autoupdate", "--metrics 127.0.0.1:18083",
		"--url http://127.0.0.1:18080")
	verifyMustNotContain(t, "tempTunnelCmd", wsCmd, token, "--token")

	argoUnit := systemdDefinitionEnv("argo", a.argoRuns, a.configDir, a.argoTokenFile())
	verifyMustContain(t, "argo unit", argoUnit,
		"EnvironmentFile="+a.argoTokenFile())
	verifyMustNotContain(t, "argo unit", argoUnit, token, "--token")
	wsUnit := systemdDefinitionEnv("argo-ws", wsCmd, a.configDir, "")
	verifyMustNotContain(t, "argo-ws unit", wsUnit,
		"EnvironmentFile=", token, "--token")
}

// T3：Token 模式产物分离——订阅链接用固定域名、面板 ingress
// 提示指 127.0.0.1:18080、ws 链接仍是临时域名占位符（真机由
// watcher 回填），固定域名不出现在分享链接里。
func TestVerifyTokenSubscriptionFixedDomain(t *testing.T) {
	p := testParams()
	p.ArgoType = "token"
	p.ArgoDomainEff = "" // ws 临时域名未回填时占位符
	p.Info = &genInfo{
		ConfigDir: "/etc/sing-box", ArgoTunnelEnabled: true,
		ArgoDomain: "tunnel.example.com", SubscribeEnabled: true,
		SubscribeToken: "verifytoken", SubscribeFiles: true,
		ArgoFlag: true, SubscribeArgo: true,
	}
	out := runGenParams(t, p)
	info, _ := os.ReadFile(filepath.Join(out, "info.txt"))
	verifyMustContain(t, "info.txt", string(info),
		"https://tunnel.example.com/verifytoken/sub",
		"http://127.0.0.1:18080",
		"ws 临时域名：TRY_CLOUDFLARE_WS")
	links, _ := os.ReadFile(filepath.Join(out, "links.txt"))
	verifyMustContain(t, "links.txt", string(links), "TRY_CLOUDFLARE_WS")
	verifyMustNotContain(t, "links.txt", string(links), "tunnel.example.com")
}

// R2：Realm 配置生成——服务端入站与客户端出站 realm 块一致
// （server_url/token/realm_id/stun_servers）、出站无直连
// server/server_ports/hop_interval、分享链接不带 mport 且
// info 明示普通链接不带 realm（真机须用 sing-box.json 出站）。
func TestVerifyRealmConfigGeneration(t *testing.T) {
	p := testParams()
	p.Hy2Realm = true
	p.Hy2Hopping = ""
	p.Hy2RealmURL = "https://realm.hy2.io"
	p.Hy2RealmToken = "public"
	p.Hy2RealmID = "verify-realm-id"
	p.Hy2RealmSTUN = "turn.cloudflare.com:3478,stun.nextcloud.com:3478"
	out := runGenParams(t, p)

	cfg := readJSON(t, filepath.Join(out, "config.json"))
	var inRealm map[string]any
	for _, iv := range cfg["inbounds"].([]any) {
		in, _ := iv.(map[string]any)
		if in["tag"] == "hysteria2" {
			inRealm, _ = in["realm"].(map[string]any)
		}
	}
	if inRealm == nil {
		t.Fatal("服务端 hysteria2 入站缺 realm 块")
	}
	hy2 := findOutbound(t, out, "hysteria2")
	outRealm, _ := hy2["realm"].(map[string]any)
	if !reflect.DeepEqual(inRealm, outRealm) {
		t.Errorf("入站/出站 realm 不一致:\nin=%v\nout=%v", inRealm, outRealm)
	}
	if inRealm["server_url"] != "https://realm.hy2.io" ||
		inRealm["token"] != "public" ||
		inRealm["realm_id"] != "verify-realm-id" {
		t.Errorf("realm 字段错: %v", inRealm)
	}
	stun, _ := inRealm["stun_servers"].([]any)
	if len(stun) != 2 || stun[0] != "turn.cloudflare.com:3478" ||
		stun[1] != "stun.nextcloud.com:3478" {
		t.Errorf("stun_servers 错: %v", inRealm["stun_servers"])
	}
	for _, bad := range []string{"server", "server_port", "server_ports", "hop_interval"} {
		if _, ok := hy2[bad]; ok {
			t.Errorf("realm 出站不应有 %s: %v", bad, hy2)
		}
	}
	links, _ := os.ReadFile(filepath.Join(out, "links.txt"))
	for _, line := range strings.Split(string(links), "\n") {
		if strings.HasPrefix(line, "hysteria2://") &&
			strings.Contains(line, "mport=") {
			t.Errorf("realm 模式 hy2 链接不应带 mport: %s", line)
		}
	}
	info, _ := os.ReadFile(filepath.Join(out, "info.txt"))
	verifyMustContain(t, "info.txt", string(info),
		"普通 hysteria2:// 分享链接不带 realm", "realm-opts")
}

// R1：Realm 与端口跳跃互斥在生成入口拦截（落盘前 fatal）；
// 单开 Realm 时 realm_id 独立随机生成、不用节点 UUID。
func TestVerifyRealmHoppingMutualExclusion(t *testing.T) {
	mk := func(hopping string) *app {
		a := testApp(t)
		a.protocols = "hysteria2"
		a.serverIP = "1.2.3.4"
		a.uuidOverride = "11111111-2222-3333-4444-555555555555"
		a.sni = defaultSNI
		a.stats = triFalse
		a.hy2Obfs = "gecko"
		a.hy2Realm = triTrue
		a.hy2RealmURL = "https://realm.hy2.io"
		a.hy2RealmToken = "public"
		a.hy2RealmSTUN = "turn.cloudflare.com:3478"
		a.hy2Hopping = hopping
		return a
	}

	ok := mk("")
	if !ok.normalizeGenInputs() {
		t.Error("单开 Realm 的 normalizeGenInputs 应成功")
	}
	if ok.hy2RealmID == "" || ok.hy2RealmID == ok.uuidOverride ||
		!realmIDRe.MatchString(ok.hy2RealmID) {
		t.Errorf("realm_id 应独立随机生成: %q", ok.hy2RealmID)
	}

	bad := mk("20000:30000")
	func() {
		defer func() {
			e, isExit := recover().(exitError)
			if !isExit || e.code != 1 {
				t.Errorf("realm+hopping 应 exitError{1}，实际 panic=%v", e)
			}
		}()
		bad.normalizeGenInputs()
		t.Error("realm+hopping 应被拦截，未 fatal")
	}()
	if errText := bad.errOut.(*strings.Builder).String(); !strings.Contains(errText, "不能同时使用") {
		t.Errorf("互斥报错文案缺失: %q", errText)
	}
}
