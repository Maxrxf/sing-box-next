package main

// 生成编排：等价原 bash generate_config 全流程，核心产物由 gen 逻辑（gen.go/gen2.go）
// 在进程内直接生成（不再组 params.json 调子进程）。

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (a *app) prepareRealityKeys() {
	if !a.protosInclude("xtls-reality") && !a.protosInclude("anytls-reality") {
		return
	}
	if a.realityPriv != "" {
		a.genPriv = a.realityPriv
		a.warnf("使用上次保存的 REALITY_PRIVATE，PublicKey 需自行确认")
		a.genPub = strOr(a.realityPub, "FROM_PRIVATE_KEY")
		return
	}
	out := cmdOut(a.binPath, "generate", "reality-keypair")
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "PrivateKey:" {
			a.genPriv = fields[1]
		}
		if len(fields) >= 2 && fields[0] == "PublicKey:" {
			a.genPub = fields[1]
		}
	}
	if a.genPriv == "" {
		if !cmdOK(a.binPath, "version") {
			a.verifySingboxBin()
			a.errf("无法生成 Reality 密钥：sing-box 二进制跑不起来。先重跑 install 修复二进制，再重跑 generate-config")
			os.Exit(1)
		}
		raw := make([]byte, 32)
		rand.Read(raw)
		a.genPriv = base64.StdEncoding.EncodeToString(raw)
		a.genPub = "NEED_GENERATE"
	}
}

func (a *app) prepareCerts() {
	if a.protosInclude("hysteria2") || a.protosInclude("tuic") || a.protosInclude("vless-ws-tls") || a.protosInclude("naive") {
		a.genCert, a.genKey = a.ensureCert()
		a.pinB64, a.pinHex = certPins(a.genCert)
	}
	if a.protosInclude("naive") {
		a.genCert200 = a.ensureCert200()
	}
}

func (a *app) prepareClientTemplate() bool {
	out := filepath.Join(a.genTmp, "client-template.json")
	fetched := filepath.Join(a.genTmp, "client-template.fetch")
	cache := filepath.Join(a.configDir, "conf/client-template.json")
	cacheSrc := filepath.Join(a.configDir, ".client-template-source")
	for _, d := range []string{"conf", "sub", "cert", "log"} {
		os.MkdirAll(filepath.Join(a.configDir, d), 0o755)
	}
	if a.clientTemplate != "" {
		if strings.HasPrefix(a.clientTemplate, "http://") || strings.HasPrefix(a.clientTemplate, "https://") {
			if !a.httpDownloadRetry(a.clientTemplate, fetched) {
				a.errf("自定义客户端模板拉取失败：%s", a.clientTemplate)
				return false
			}
		} else {
			data, err := os.ReadFile(a.clientTemplate)
			if err != nil {
				a.errf("自定义客户端模板文件不存在：%s", a.clientTemplate)
				return false
			}
			if os.WriteFile(fetched, data, 0o644) != nil {
				a.errf("读取自定义客户端模板失败：%s", a.clientTemplate)
				return false
			}
		}
		data, _ := os.ReadFile(fetched)
		if !validateTemplateData(data) {
			a.errf("自定义客户端模板非法：需为 JSON 对象，outbounds 含 \"<OUTBOUND_REPLACE>\" 且分组含 \"<NODE_REPLACE>\" 占位符（%s）", a.clientTemplate)
			return false
		}
		os.WriteFile(out, data, 0o644)
		a.templateSource = "自定义模板 " + a.clientTemplate
		return true
	}
	if a.httpDownloadRetry(defaultTemplateURL, fetched) {
		if data, _ := os.ReadFile(fetched); validateTemplateData(data) {
			os.WriteFile(out, data, 0o644)
			os.WriteFile(cache, data, 0o644)
			os.Chmod(cache, 0o644)
			os.WriteFile(cacheSrc, []byte(defaultTemplateURL), 0o644)
			os.Chmod(cacheSrc, 0o644)
			a.templateSource = "默认模板 Maxrxf/client_template（已缓存到 client-template.json）"
			return true
		}
	}
	if _, err := os.Stat(cache); err == nil {
		src, _ := os.ReadFile(cacheSrc)
		if string(src) != defaultTemplateURL {
			a.warnf("缓存模板来源与当前默认模板（Maxrxf/client_template）不一致，已作废旧缓存")
			os.Remove(cache)
			os.Remove(cacheSrc)
		}
	}
	if data, err := os.ReadFile(cache); err == nil && validateTemplateData(data) {
		a.warnf("默认客户端模板拉取失败，改用缓存模板 %s", cache)
		os.WriteFile(out, data, 0o644)
		a.templateSource = "缓存模板 client-template.json（默认模板拉取失败）"
		return true
	}
	a.warnf("默认客户端模板拉取失败且无可用缓存，改用脚本内嵌等价模板")
	os.WriteFile(out, []byte(embeddedTemplate), 0o644)
	a.templateSource = "内嵌等价模板（默认模板拉取失败且无缓存）"
	return true
}

func (a *app) httpDownloadRetry(url, dest string) bool {
	for i := 0; i < 3; i++ {
		if i > 0 {
			time.Sleep(time.Second)
		}
		body := a.httpGet(url, 15*time.Second)
		if body != "" {
			return os.WriteFile(dest, []byte(body), 0o644) == nil
		}
	}
	return false
}

func (a *app) rollbackServerConfig() {
	baks, _ := filepath.Glob(a.configFile() + ".bak.*")
	if len(baks) > 0 {
		sort.Slice(baks, func(i, j int) bool {
			si, _ := os.Stat(baks[i])
			sj, _ := os.Stat(baks[j])
			return si.ModTime().After(sj.ModTime())
		})
		latest := baks[0]
		if data, err := os.ReadFile(latest); err == nil {
			os.WriteFile(a.configFile(), data, 0o600)
			a.warnf("已回滚服务端配置到备份 %s，旧服务保持运行，未重启", latest)
			return
		}
	}
	a.warnf("无配置备份可回滚：新配置保留在 %s，旧服务进程未重启（仍按旧配置运行）；修复后重跑 generate-config", a.configFile())
}

func (a *app) validateServerConfig() {
	if !cmdOK(a.binPath, "version") {
		a.verifySingboxBin()
		a.errf("新配置无法验证：sing-box 二进制跑不起来，与配置内容无关。修好二进制后重跑 generate-config 即可（凭证沿用）")
		a.rollbackServerConfig()
		os.RemoveAll(a.genTmp)
		os.Exit(1)
	}
	out, err := exec.Command(a.binPath, "check", "-c", a.configFile()).CombinedOutput()
	if err != nil {
		a.errf("新服务端配置校验失败（%s），sing-box check 输出：", a.configFile())
		if len(out) > 0 {
			fmt.Fprint(a.errOut, string(out))
			if f, e := os.OpenFile(a.logFile, os.O_APPEND|os.O_WRONLY, 0o644); e == nil {
				f.Write(out)
				f.Close()
			}
		}
		a.rollbackServerConfig()
		os.RemoveAll(a.genTmp)
		os.Exit(1)
	}
	a.logf("服务端配置校验通过（sing-box check）")
}
func (a *app) validateClientConfig() {
	clientFile := filepath.Join(a.configDir, "sub/sing-box.json")
	if _, err := os.Stat(clientFile); err != nil {
		return
	}
	out, err := exec.Command(a.binPath, "check", "-c", clientFile).CombinedOutput()
	if err != nil {
		a.warnf("客户端配置校验未通过（%s），服务端不受影响；sing-box check 输出：", clientFile)
		if len(out) > 0 {
			fmt.Fprint(a.errOut, string(out))
		}
		return
	}
	a.logf("客户端配置校验通过（sing-box check）")
}
func (a *app) installClientConfig() bool {
	src := filepath.Join(a.genTmp, "sing-box.json")
	data, err := os.ReadFile(src)
	if err != nil {
		return false
	}
	tmpOut := filepath.Join(a.configDir, fmt.Sprintf(".client.json.tmp.%d", os.Getpid()))
	if os.WriteFile(tmpOut, data, 0o600) != nil {
		return false
	}
	os.Chmod(tmpOut, 0o600)
	if os.Rename(tmpOut, filepath.Join(a.configDir, "sub/sing-box.json")) != nil {
		os.Remove(tmpOut)
		return false
	}
	a.logf("已生成完整客户端配置 %s/sub/sing-box.json（模板来源：%s）", a.configDir, a.templateSource)
	return true
}
func (a *app) writeGeneratedOutputs() {
	data, _ := os.ReadFile(filepath.Join(a.genTmp, "config.json"))
	os.WriteFile(a.configFile(), data, 0o600)
	a.validateServerConfig()
	a.saveLastArgs()
	if a.subscribe != "false" {
		for _, f := range []string{"links.txt", "subscription.b64"} {
			d, _ := os.ReadFile(filepath.Join(a.genTmp, f))
			dst := "sub/subscription.txt"
			if f == "subscription.b64" {
				dst = "sub/subscription.b64"
			}
			os.WriteFile(filepath.Join(a.configDir, dst), d, 0o600)
		}
	}
	if !a.installClientConfig() {
		os.RemoveAll(a.genTmp)
		if a.clientTemplate != "" {
			a.errf("客户端配置生成失败（自定义模板 %s）：服务端配置已生成并通过验证，旧 sing-box.json（如有）保留未动；修好模板后重跑 generate-config 即可", a.clientTemplate)
			os.Exit(1)
		}
		a.warnf("客户端配置生成失败，旧 sing-box.json（如有）保留未动；服务端配置不受影响")
	} else {
		a.validateClientConfig()
	}
	os.RemoveAll(a.genTmp)
	a.logf("已生成 %d 个协议的配置，详情见 %s/sub/subscription-info.txt", len(a.protosArr), a.configDir)
}
func (a *app) truncateLogsOnce() {
	for _, name := range []string{"sing-box.log", "argo.log", "agent.log"} {
		p := filepath.Join(a.configDir, "log", name)
		st, err := os.Stat(p)
		if err != nil || st.Size() <= 5242880 {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		tail := data[len(data)-1048576:]
		if i := strings.IndexByte(string(tail), '\n'); i >= 0 {
			tail = tail[i+1:]
		}
		if f, err := os.OpenFile(p, os.O_WRONLY|os.O_TRUNC, 0o644); err == nil {
			f.Write(tail)
			f.Close()
			a.infof("日志截断：%s %d -> %d 字节", p, st.Size(), len(tail))
		}
	}
}

func (a *app) generateConfig() {
	os.Remove(filepath.Join(a.configDir, ".argo-temp-domain"))
	os.Remove(filepath.Join(a.configDir, ".argo-subscribe-temp-domain"))
	if a.argo == "" {
		a.argo = "true"
	}
	protocolsStr := strOr(a.protocols, defaultProtocols())
	a.genSNI = strOr(a.sni, "www.microsoft.com")
	a.genVlessDom = strOr(a.vlessDomain, a.genSNI)
	a.sni = a.genSNI
	a.cdnHost = ""
	a.parseCDN()
	if a.cdnHost != "" && a.vlessDomain == "" {
		a.warnf("已开 CDN 优选（%s:%s），但没给 VLESS_HOST_DOMAIN：CDN 链接需要一个已在 Cloudflare 开橙色云朵的域名做 SNI/Host，否则连不上；直连链接不受影响", a.cdnHost, a.cdnPort)
	}
	a.genServerIP = a.serverIPOver
	if a.genServerIP == "" {
		a.genServerIP = strings.TrimSpace(a.httpGet("https://ifconfig.me", 5*time.Second))
		if a.genServerIP == "" {
			// bash 原为 http://ifconfig.me（curl -fsSL ifconfig.me）
			a.genServerIP = strings.TrimSpace(a.httpGet("http://ifconfig.me", 5*time.Second))
		}
		if a.genServerIP == "" {
			a.genServerIP = "SERVER_IP"
		}
	}
	a.genUUID = a.uuidOverride
	if a.genUUID == "" {
		a.genUUID = randUUID()
	}
	raw := make([]byte, 18)
	rand.Read(raw)
	a.genObfsPass = strings.NewReplacer("/", "", "+", "", "=", "").Replace(base64.StdEncoding.EncodeToString(raw))
	a.validateProtocols(protocolsStr)
	if !vObfs(a.hy2Obfs) {
		a.errf("HY2_OBFS 只支持 gecko / salamander / none，当前：%s", a.hy2Obfs)
		os.Exit(1)
	}
	if a.hy2Realm == "true" {
		if a.hy2Hopping != "" {
			a.errf("Hy2 Realm 与端口跳跃不能同时使用（二选一）：关掉 --hy2-hopping 或 --hy2-realm false")
			os.Exit(1)
		}
		if a.hy2RealmID == "" {
			a.hy2RealmID = a.genUUID
		}
		if !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`).MatchString(a.hy2RealmID) {
			a.errf("HY2_REALM_ID 格式不对（1-64 字符，字母数字开头，可含 - _）：%s", a.hy2RealmID)
			os.Exit(1)
		}
		a.warnf("Hy2 Realm 已开启：经 %s 会合打洞（realm_id=%s），有公网入口时不建议用", a.hy2RealmURL, a.hy2RealmID)
	}
	if a.hy2Obfs != "none" {
		a.warnf("Hy2 混淆 %s 已开启：流量不再是标准 QUIC/HTTP3，靠混淆沉默抗探测", a.hy2Obfs)
	}
	a.ensureSubscribeToken()
	if a.stats == "true" {
		a.ensureStatsSecret()
		if lookPath("ss") {
			out := cmdOut("ss", "-tlnp")
			for _, line := range strings.Split(out, "\n") {
				if strings.Contains(line, fmt.Sprintf("127.0.0.1:%d ", statsPort)) && !strings.Contains(line, "sing-box") {
					a.warnf("流量统计端口 127.0.0.1:%d 已被其他进程占用，clash_api 可能启动失败；释放该端口后重跑 generate-config，或 --stats false 关闭统计", statsPort)
				}
			}
		}
	}
	a.resolveAgentMode()
	a.truncateLogsOnce()
	a.detectArgoType(strings.Join(a.protosArr, ","))
	a.requireAgent()
	if data, err := os.ReadFile(a.configFile()); err == nil {
		bak := a.configFile() + ".bak." + time.Now().Format("20060102150405")
		os.WriteFile(bak, data, 0o600)
		baks, _ := filepath.Glob(a.configFile() + ".bak.*")
		sort.Slice(baks, func(i, j int) bool {
			si, _ := os.Stat(baks[i])
			sj, _ := os.Stat(baks[j])
			return si.ModTime().After(sj.ModTime())
		})
		for _, old := range baks[1:] {
			os.Remove(old)
		}
		a.warnf("旧配置已备份（只保留最近 1 个）")
	}
	tmp, err := os.MkdirTemp("", "sing-box-gen-*")
	if err != nil {
		a.errf("创建临时目录失败：%v", err)
		os.Exit(1)
	}
	a.genTmp = tmp
	if !a.prepareClientTemplate() {
		os.RemoveAll(a.genTmp)
		a.errf("客户端模板不可用，已中止生成：服务端现有配置未改动，旧 sing-box.json（如有）保留。修好模板来源后重跑，或 --client-template default 恢复默认模板")
		os.Exit(1)
	}
	a.genPriv, a.genPub, a.genCert, a.genKey, a.genCert200 = "", "", "", "", ""
	a.prepareRealityKeys()
	a.prepareCerts()
	a.clearHoppingRedirect()
	a.resolveNodeName()
	a.portsArr = nil
	if a.ports != "" {
		a.portsArr = strings.Split(a.ports, ",")
	}
	a.mapArr = nil
	if a.portMap != "" {
		a.mapArr = strings.Split(a.portMap, ",")
	}
	a.prepareEffectivePorts()
	a.normalizePortMap()
	a.wsEnabled = a.cdnHost != "" || a.argoEnabled
	if a.protosInclude("vless-ws-tls") && !a.wsEnabled {
		if len(a.protosArr) == 1 {
			a.errf("只选了 vless-ws-tls 但没开 CDN/Argo：WS 直连已移除，请加 --cdn/--argo，或改选 xtls-reality/anytls-reality")
			os.Exit(1)
		}
		a.warnf("vless-ws-tls 未开 CDN/Argo，已跳过（直连请用 xtls-reality/anytls-reality）")
	}
	// 组 genParams（进程内调 gen 核心）
	p := &genParams{
		UUID: a.genUUID, SNI: a.genSNI, ServerIP: a.genServerIP,
		NodeName: a.genNodeName, NodeNameEnc: a.genNodeEnc,
		Priv: a.genPriv, Pub: a.genPub, Cert: a.genCert, Key: a.genKey, Cert200: a.genCert200,
		PinB64: a.pinB64, PinHex: a.pinHex,
		Hy2Obfs: a.hy2Obfs, Hy2ObfsPassword: a.genObfsPass,
		Hy2Hopping: a.hy2Hopping, Hy2Realm: a.hy2Realm == "true",
		Hy2RealmURL: a.hy2RealmURL, Hy2RealmToken: a.hy2RealmToken,
		Hy2RealmID: a.hy2RealmID, Hy2RealmSTUN: a.hy2RealmSTUN,
		ArgoEnabled: a.argoEnabled, ArgoType: a.argoType, ArgoDomainEff: a.argoDomainEff,
		CDNHost: a.cdnHost, VlessDomain: a.genVlessDom,
		TemplateFile: filepath.Join(a.genTmp, "client-template.json"),
		StatsEnabled: a.stats == "true", StatsSecret: a.statsSecret, StatsPort: statsPort,
	}
	p.Hy2Up, _ = strconv.Atoi(a.hy2Up)
	p.Hy2Down, _ = strconv.Atoi(a.hy2Down)
	p.CDNPort, _ = strconv.Atoi(strOr(a.cdnPort, "443"))
	if a.genCert200 != "" {
		if data, err := os.ReadFile(a.genCert200); err == nil {
			p.Cert200Content = string(data)
		}
	}
	for i, proto := range a.protosArr {
		port := a.effPorts[i]
		linkPort := port
		if i < len(a.mapArr) && a.mapArr[i] != "" {
			linkPort, _ = strconv.Atoi(a.mapArr[i])
		}
		enabled := !(proto == "vless-ws-tls" && !a.wsEnabled)
		p.Protocols = append(p.Protocols, genProto{
			Name: proto, Port: port, LinkPort: linkPort,
			ShortID: randHex(4), Enabled: enabled,
		})
		if enabled {
			a.openProtocolFirewall(proto, port)
		}
	}
	alpineNote := ""
	if a.isAlpine() {
		alpineNote = a.alpineNote()
	}
	p.Info = &genInfo{
		ConfigDir: a.configDir, PortsLabel: a.portsLabel(), TemplateSource: a.templateSource,
		ArgoTunnelEnabled: a.argoTunnel, ArgoDomain: a.argoDomain,
		StatsEnabled: a.stats == "true", StatsPort: statsPort,
		SubscribeFiles: a.subscribe != "false", PortMap: a.portMap,
		SubscribeEnabled: a.subscribeEnabled, SubscribeToken: a.subscribeToken,
		DynamicSub: a.dynamicSub == "true", ArgoFlag: a.argo == "true",
		SubscribeArgo: a.subscribeArgo == "true", AgentPort: agentPort,
		AlpineNote: alpineNote,
	}
	// params.json 落盘仅为排障兼容（gen 核心进程内直调）
	if data, err := json.Marshal(p); err == nil {
		os.WriteFile(filepath.Join(a.genTmp, "params.json"), data, 0o600)
	}
	g := &genOut{p: p, dir: a.genTmp}
	genErr := func() error {
		for i, pr := range p.Protocols {
			if !pr.Enabled {
				continue
			}
			if err := g.genOne(i, pr); err != nil {
				return err
			}
		}
		return g.writeGenExtras()
	}()
	if genErr != nil {
		a.errf("sb-agent gen 生成失败（agent 版本过旧？更新 sb-agent 后重跑 generate-config）")
		os.RemoveAll(a.genTmp)
		os.Exit(1)
	}
	if data, err := os.ReadFile(filepath.Join(a.genTmp, "info.txt")); err == nil {
		os.WriteFile(filepath.Join(a.configDir, "sub/subscription-info.txt"), data, 0o600)
	}
	a.writeGeneratedOutputs()
}
