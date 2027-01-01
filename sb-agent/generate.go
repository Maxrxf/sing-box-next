package main

// 生成编排：等价原 bash generate_config 全流程，核心产物由 gen 逻辑（gen.go/gen2.go）
// 在进程内直接生成（不再组 params.json 调子进程）。

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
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
		a.genPub = a.realityPub
		if a.genPub == "" {
			raw, err := base64.RawURLEncoding.DecodeString(a.realityPriv)
			if err != nil {
				raw, err = base64.StdEncoding.DecodeString(a.realityPriv)
			}
			if err == nil {
				if priv, e := ecdh.X25519().NewPrivateKey(raw); e == nil {
					a.genPub = base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
				}
			}
		}
		if a.genPub == "" {
			a.errf("保存的 Reality 私钥无法推导公钥，请检查配置或重装生成新密钥")
			os.Exit(1)
		}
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
	if a.genPriv == "" || a.genPub == "" {
		a.verifySingboxBin()
		a.errf("无法生成 Reality 密钥对（sing-box generate reality-keypair 无有效输出）")
		a.fixf("重跑 install 修复 sing-box 二进制，再重跑 generate-config；agent 本身可 sb update-agent 更新")
		os.Exit(1)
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
	cache := filepath.Join(a.configDir, "conf/client-template.json")
	cacheSrc := filepath.Join(a.configDir, ".client-template-source")
	a.ensureDirs()
	if a.clientTemplate != "" {
		var data []byte
		if strings.HasPrefix(a.clientTemplate, "http://") {
			a.errf("自定义客户端模板拒绝 http:// 明文拉取：%s", a.clientTemplate)
			a.fixf("改用 https:// 地址或本地文件路径，或 sb -d 第 9 项恢复默认模板")
			return false
		}
		if strings.HasPrefix(a.clientTemplate, "https://") {
			data = a.httpDownloadRetry(a.clientTemplate)
			if data == nil {
				a.errf("自定义客户端模板拉取失败：%s", a.clientTemplate)
				a.fixf("检查网络与模板 URL，或 sb -d 第 9 项恢复默认模板")
				return false
			}
		} else {
			var err error
			data, err = os.ReadFile(a.clientTemplate)
			if err != nil {
				a.errf("自定义客户端模板文件不存在：%s", a.clientTemplate)
				a.fixf("确认模板文件路径，或 sb -d 第 9 项恢复默认模板")
				return false
			}
		}
		if !validateTemplateData(data) {
			a.errf("自定义客户端模板非法：需为 JSON 对象，outbounds 含 \"<OUTBOUND_REPLACE>\" 且分组含 \"<NODE_REPLACE>\" 占位符（%s）", a.clientTemplate)
			return false
		}
		os.WriteFile(out, data, 0o644)
		a.templateSource = "自定义模板 " + a.clientTemplate
		return true
	}
	if data := a.httpDownloadRetry(defaultTemplateURL); validateTemplateData(data) {
		os.WriteFile(out, data, 0o644)
		os.WriteFile(cache, data, 0o644)
		os.WriteFile(cacheSrc, []byte(defaultTemplateURL), 0o644)
		a.templateSource = "默认模板 Maxrxf/client_template（已缓存到 client-template.json）"
		return true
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

// httpDownloadRetry 拉取 URL（3 次重试，空 body 视为失败），失败返回 nil
func (a *app) httpDownloadRetry(url string) []byte {
	for i := 0; i < 3; i++ {
		if i > 0 {
			time.Sleep(time.Second)
		}
		if body := a.httpGet(url, 15*time.Second); body != "" {
			return []byte(body)
		}
	}
	return nil
}

// sortedBackups 配置备份按修改时间新->旧（Stat 失败排最后，不 panic）
func (a *app) sortedBackups() []string {
	baks, _ := filepath.Glob(a.configFile() + ".bak.*")
	sort.Slice(baks, func(i, j int) bool {
		si, ei := os.Stat(baks[i])
		sj, ej := os.Stat(baks[j])
		if ei != nil || ej != nil {
			return ei == nil
		}
		return si.ModTime().After(sj.ModTime())
	})
	return baks
}

func copyFile600(src, dst string) {
	if data, err := os.ReadFile(src); err == nil {
		os.WriteFile(dst, data, 0o600)
	}
}

func (a *app) rollbackServerConfig() {
	if baks := a.sortedBackups(); len(baks) > 0 {
		copyFile600(baks[0], a.configFile())
		a.warnf("已回滚服务端配置到备份 %s，旧服务保持运行，未重启", baks[0])
		return
	}
	a.warnf("无配置备份可回滚：新配置保留在 %s，旧服务进程未重启（仍按旧配置运行）；修复后重跑 generate-config", a.configFile())
}

// checkConfig 跑 sing-box check，返回输出与是否通过
func (a *app) checkConfig(file string) ([]byte, bool) {
	out, err := exec.Command(a.binPath, "check", "-c", file).CombinedOutput()
	return out, err == nil
}

func (a *app) validateServerConfig() {
	if !cmdOK(a.binPath, "version") {
		a.verifySingboxBin()
		a.errf("新配置无法验证：sing-box 二进制跑不起来，与配置内容无关")
		a.fixf("重跑 install 修复二进制后重跑 generate-config（凭证沿用）；或 sb -v 更新 sing-box")
		a.rollbackServerConfig()
		os.RemoveAll(a.genTmp)
		os.Exit(1)
	}
	if out, ok := a.checkConfig(a.configFile()); !ok {
		a.errf("新服务端配置校验失败（%s），sing-box check 输出：", a.configFile())
		if len(out) > 0 {
			fmt.Fprint(a.errOut, string(out))
			if f, e := os.OpenFile(a.logFile, os.O_APPEND|os.O_WRONLY, 0o600); e == nil {
				f.Write(out)
				f.Close()
			}
		}
		a.fixf("按上面 sing-box check 输出改参数（sb -d 对应项，如端口第 1 项/SNI 第 2 项），或恢复默认后重跑 generate-config；已自动回滚旧配置，服务未中断")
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
	if out, ok := a.checkConfig(clientFile); !ok {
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
	if os.Rename(tmpOut, filepath.Join(a.configDir, "sub/sing-box.json")) != nil {
		os.Remove(tmpOut)
		return false
	}
	a.logf("已生成完整客户端配置 %s/sub/sing-box.json（模板来源：%s）", a.configDir, a.templateSource)
	return true
}
func (a *app) writeGeneratedOutputs() {
	copyFile600(filepath.Join(a.genTmp, "config.json"), a.configFile())
	a.validateServerConfig()
	a.saveLastArgs()
	if a.subscribe != "false" {
		copyFile600(filepath.Join(a.genTmp, "links.txt"), filepath.Join(a.configDir, "sub/subscription.txt"))
		copyFile600(filepath.Join(a.genTmp, "subscription.b64"), filepath.Join(a.configDir, "sub/subscription.b64"))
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
	for _, name := range logRotateFiles {
		rotateLogFile(filepath.Join(a.configDir, name))
	}
}

var realmIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

func (a *app) generateConfig() {
	os.Remove(filepath.Join(a.configDir, ".argo-temp-domain"))
	os.Remove(filepath.Join(a.configDir, ".argo-subscribe-temp-domain"))
	if a.argo == "" {
		a.argo = "true"
	}
	protocolsStr := strOr(a.protocols, defaultProtocols())
	a.genSNI = strOr(a.sni, "gateway.icloud.com")
	a.sni = a.genSNI
	a.parseCDN()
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
		if !realmIDRe.MatchString(a.hy2RealmID) {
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
					a.warnf("流量统计端口 127.0.0.1:%d 已被其他进程占用，clash_api 可能启动失败", statsPort)
					a.fixf("释放该端口后重跑 generate-config，或 sb -d 第 11 项关闭流量统计")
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
		if baks := a.sortedBackups(); len(baks) > 1 {
			for _, old := range baks[1:] {
				os.Remove(old)
			}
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
	a.wsEnabled = a.argoEnabled
	if a.protosInclude("vless-ws-tls") && !a.wsEnabled {
		if len(a.protosArr) == 1 {
			a.errf("只选了 vless-ws-tls 但没开 Argo：ws 只走 Argo 隧道")
			a.fixf("sb -d 第 5 项开启 Argo，或 sb -r 改选 xtls-reality/anytls-reality")
			os.Exit(1)
		}
		a.warnf("vless-ws-tls 未开 Argo，已跳过（ws 只走 Argo 隧道；直连请用 xtls-reality/anytls-reality）")
	}
	// Argo ws 连接地址默认走 CDN 优选（未设置取候选第一个，--cdn 可换，--cdn off 关）
	cdnPreferred := ""
	if a.argoEnabled && a.cdn != "off" {
		cdnPreferred = a.cdnHost
		if cdnPreferred == "" {
			cdnPreferred = cdnDomains[0]
		}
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
		ArgoType: a.argoType, ArgoDomainEff: a.argoDomainEff,
		CDNPreferred: cdnPreferred,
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
		SubscribeFiles: a.subscribe != "false", PortMap: a.portMap,
		SubscribeEnabled: a.subscribeEnabled, SubscribeToken: a.subscribeToken,
		DynamicSub: a.dynamicSub == "true", ArgoFlag: a.argo == "true",
		SubscribeArgo: a.subscribeArgo == "true",
		AlpineNote:    alpineNote,
	}
	genErr := generate(p, a.genTmp)
	if genErr != nil {
		a.errf("配置生成失败：%v", genErr)
		a.fixf("检查参数后重跑 generate-config；agent 过旧可 sb update-agent 更新")
		os.RemoveAll(a.genTmp)
		os.Exit(1)
	}
	copyFile600(filepath.Join(a.genTmp, "info.txt"), filepath.Join(a.configDir, "sub/subscription-info.txt"))
	a.writeGeneratedOutputs()
}
