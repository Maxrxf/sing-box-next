package main

// 已装管理：节点展示、改参数菜单、增删协议、服务启停。

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

func (a *app) isInstalled() bool {
	_, err := os.Stat(a.configFile())
	return err == nil
}
func (a *app) requireInstalled() bool {
	if !a.isInstalled() {
		a.println("sing-box 还没有安装，请先选极速安装或自定义安装。")
		return false
	}
	return true
}

// installSbShortcut：sb 指向 agent 二进制本体（$CONFIG_DIR/sb-agent），
// 不再复制脚本。agent 无参数进菜单，-n/-d 等与旧 sb 一致。
func (a *app) installSbShortcut() {
	a.resolveAgentMode()
	if !a.agentMode {
		a.warnf("sb-agent 不可用，sb 快捷指令未创建")
		return
	}
	a.ensureDirs()
	os.MkdirAll(filepath.Dir(a.sbPath), 0o755)
	os.Remove(a.sbPath)
	if err := os.Symlink(a.agentBin, a.sbPath); err != nil {
		// 软链失败（如跨文件系统限制）退回复制
		data, e := os.ReadFile(a.agentBin)
		if e != nil || os.WriteFile(a.sbPath, data, 0o755) != nil {
			a.warnf("创建 %s 失败，sb 快捷指令未创建", a.sbPath)
			return
		}
	}
	a.logf("创建快捷指令 [ sb ] 成功：sb 菜单 / sb -n 节点 / sb -d 改参数 / sb -r 增删协议 / sb -t 流量统计")
}
func (a *app) removeSbShortcut() {
	os.Remove(a.sbPath)
}

func (a *app) showNodes() int {
	a.refreshTempDomainLive()
	infoFile := filepath.Join(a.configDir, "sub/subscription-info.txt")
	txtFile := filepath.Join(a.configDir, "sub/subscription.txt")
	if _, e1 := os.Stat(infoFile); e1 != nil {
		if _, e2 := os.Stat(txtFile); e2 != nil {
			a.printf("sing-box 还没有安装（找不到 %s），请先安装。\n", infoFile)
			return 1
		}
	}
	a.println("==================================================")
	a.printf(" 节点信息（%s）\n", infoFile)
	a.println("==================================================")
	// 订阅链接置顶：最常用，先于协议链接显示
	if a.loadLastArgsIfExists() {
		a.deriveStateFromConfig()
		a.trimTokenFields()
		if a.argo == "true" && a.subscribeArgo == "true" && a.subscribeToken != "" {
			subDomain := ""
			if a.argoAuth != "" {
				subDomain = a.argoDomain
			} else {
				b, _ := os.ReadFile(filepath.Join(a.configDir, ".argo-domain"))
				subDomain = strings.TrimSpace(string(b))
			}
			if subDomain != "" {
				a.printf("订阅链接：https://%s/%s/sub\n", subDomain, a.subscribeToken)
				a.println("  单链接自动分格式（sing-box 得 JSON，Throne 等得 base64）；手动指定加 ?format=txt|sing-box；含全部凭据，勿外传")
				if a.dynamicSub == "true" {
					a.println("  动态订阅：开（用域名/IPv4/IPv6 访问订阅，直连节点地址换成该 Host，ws 不变）")
				} else {
					a.println("  动态订阅：关（--dynamic-sub true 或 sb -d 第 13 项开启）")
				}
			} else {
				a.printf("订阅链接：临时隧道域名还没拿到（守护会自动回填），稍后 sb -n 再看，或看隧道日志（Alpine: tail %s/log/argo.log）\n", a.configDir)
			}
		} else if a.argo == "true" {
			a.println("订阅链接：已关闭（sb -d 第 10 项可开启）")
		} else {
			a.println("订阅链接：无（Argo 未开启；sb -d 开启 Argo 后自动带上）")
		}
		if a.argo == "true" && a.cdn != "off" {
			a.parseCDN()
			wsDomain := ""
			if a.isArgoJSONAuth() {
				wsDomain = a.argoDomain // Json 固定隧道 ws 域名
			} else {
				b, _ := os.ReadFile(filepath.Join(a.configDir, ".argo-domain"))
				wsDomain = strings.TrimSpace(string(b))
			}
			if wsDomain == "" {
				wsDomain = "（临时隧道域名待守护回填）"
			}
			a.printf("ws 连接地址：%s（CDN 优选，SNI/Host=隧道域名 %s）\n", strOr(a.cdnHost, cdnDomains[0]), wsDomain)
			a.printf("  注：CDN 优选失效时，把 ws 连接地址改回隧道域名 %s 即可（sb -d 第 4 项可换优选地址或关闭优选）\n", wsDomain)
		}
		a.println("")
	}
	if a.nodesFull {
		if data, err := os.ReadFile(infoFile); err == nil {
			fmt.Fprint(a.out, string(data))
		}
		if data, err := os.ReadFile(filepath.Join(a.configDir, "sub/subscription.b64")); err == nil {
			a.println("")
			a.println("订阅 base64（贴给客户端导入）：")
			a.println(string(data))
		}
		if _, err := os.Stat(filepath.Join(a.configDir, "sub/sing-box.json")); err == nil {
			a.println("")
			a.printf("完整客户端配置：%s/sub/sing-box.json（外部模板 + 出站注入，含凭据，勿外传）\n", a.configDir)
		}
		return 0
	}
	// 默认精简：关键参数一行 + 协议链接；参数明细在 subscription-info，sb -n --full 全量显示
	if a.protocols != "" {
		a.printf("协议：%s\n", a.protocols)
	}
	a.printf("端口：%s | SNI：%s | 节点名：%s\n", a.portsLabel(), strOr(a.sni, defaultSNI), strOr(a.nodeName, "自动（国旗+主机名）"))
	a.println("")
	a.println("链接：")
	if data, err := os.ReadFile(txtFile); err == nil {
		fmt.Fprint(a.out, string(data))
		if !strings.HasSuffix(string(data), "\n") {
			a.println("")
		}
	}
	a.println("")
	a.printf("参数明细：%s（sb -n --full 全量显示，含 base64 与伪装说明）\n", infoFile)
	if _, err := os.Stat(filepath.Join(a.configDir, "sub/sing-box.json")); err == nil {
		a.printf("完整客户端配置：%s/sub/sing-box.json（含凭据，勿外传）\n", a.configDir)
	}
	return 0
}

func (a *app) regenerateAndRestart() {
	a.checkRoot()
	a.detectOS()
	a.detectArch()
	a.trimTokenFields()
	a.clearStaleArgoFiles()
	a.generateConfig()
	a.startService()
	a.setupArgo()
	a.setupStatsService()
	a.installSbShortcut()
	a.showNodes()
}

func (a *app) argoGuideSelect() bool {
	def := "3"
	switch {
	case a.argo == "false":
		def = "4"
	case a.argoAuth != "":
		if vArgoJSON(a.argoAuth) {
			def = "1"
		} else {
			def = "2"
		}
	}
	a.println("  1. 固定隧道 Json（推荐：ws+订阅共用固定域名，链接永不变）")
	a.println("     需域名托管 Cloudflare，并准备隧道凭据 Json（含 TunnelID/TunnelSecret，cloudflared tunnel create 生成）")
	a.println("  2. 固定隧道 Token（订阅走固定域名、ws 走临时隧道）")
	a.printf("     需在 Cloudflare 面板把固定域名 ingress 路由指向 http://127.0.0.1:%d（sb-agent 分流口）\n", agentPort)
	a.println("  3. 临时隧道（兜底：零配置，trycloudflare 随机域名，重启会变，守护自动刷新链接）")
	a.println("  4. 关闭 Argo（ws 与订阅无隧道）")
	a.dangerf("选 4 关闭后 vless-ws-tls 节点与订阅链接同时不可达，直连协议不受影响；可 sb -d 第 5 项重新开启")
	validator := func(s string) bool { return s >= "1" && s <= "4" && len(s) == 1 }
	if !a.askInput(fmt.Sprintf("请选择 [%s]: ", def), def, validator) {
		return false
	}
	switch inputVal {
	case "1":
		a.argo = "true"
		a.println("  Json 模式：域名需已托管 Cloudflare，凭据 Json 在 cloudflared tunnel create 后生成（含 AccountTag/TunnelSecret/TunnelID）。")
		if !a.askInput(fmt.Sprintf("固定隧道域名 [%s]: ", a.argoDomain), a.argoDomain, vDomain) {
			return false
		}
		a.argoDomain = inputVal
		defAuth := ""
		if vArgoJSON(a.argoAuth) {
			defAuth = a.argoAuth
		}
		hint := ""
		if defAuth != "" {
			hint = "，回车保留现有"
		}
		if !a.askInput(fmt.Sprintf("凭据 Json（一行粘贴，含 TunnelID/TunnelSecret%s）: ", hint), defAuth, vArgoJSON) {
			return false
		}
		a.argoAuth = inputVal
	case "2":
		a.argo = "true"
		a.printf("  Token 模式：订阅走固定域名，请先在 Cloudflare 面板把该域名 ingress 路由指向 http://127.0.0.1:%d；ws 另起临时隧道。\n", agentPort)
		if !a.askInput(fmt.Sprintf("固定隧道域名 [%s]: ", a.argoDomain), a.argoDomain, vDomain) {
			return false
		}
		a.argoDomain = inputVal
		defToken := ""
		if vArgoToken(a.argoAuth) {
			defToken = a.argoAuth
		}
		hint := ""
		if defToken != "" {
			hint = "，回车保留现有"
		}
		if !a.askInput(fmt.Sprintf("隧道 Token（120-250 字符%s）: ", hint), defToken, vArgoToken) {
			return false
		}
		a.argoAuth = inputVal
	case "3":
		a.setArgoTemp()
	case "4":
		a.argo = "false"
	}
	return true
}

func (a *app) changeParams() int {
	if !a.requireInstalled() {
		return 1
	}
	a.loadLastArgs()
	if a.argo == "" {
		a.argo = "true"
	}
	a.printChangeParamsMenu()
	if !a.askInput("请选择要改的编号: ", "0", func(s string) bool {
		n, err := strconv.Atoi(s)
		return err == nil && n >= 0 && n <= 15
	}) {
		return 0
	}
	switch inputVal {
	case "0":
		return 0
	case "1":
		a.println(" 1. 恢复 " + cf443Label)
		a.println(" 2. 手动指定端口列表（逗号分隔，与协议顺序对齐，空位=默认）")
		if !a.askInput("选择 [1]: ", "1", v12) {
			return 0
		}
		if inputVal == "1" {
			a.ports = ""
		} else {
			protos := strOr(a.protocols, defaultProtocols())
			a.printf("当前协议顺序：%s\n", protos)
			if !a.askInput(fmt.Sprintf("端口列表 [%s]: ", strOr(a.ports, "默认")), a.ports, func(s string) bool {
				return portsListValid(s, protos)
			}) {
				return 0
			}
			a.ports = strings.ReplaceAll(inputVal, " ", "")
			a.cliPortsSet = true
			a.savedProtocols = protos
		}
	case "2":
		if !a.askSNI() {
			return 0
		}
	case "3":
		nodeDef := strOr(a.nodeName, "-")
		if !a.askInput(fmt.Sprintf("节点名主机名部分，国旗固定（输入 - 或 auto 恢复主机名）[%s]: ", nodeDef), nodeDef, vNonempty) {
			return 0
		}
		if inputVal == "-" || inputVal == "auto" {
			a.setNodeName("", false)
		} else {
			a.setNodeName(inputVal, true)
		}
	case "4":
		a.println(" 0. 关闭优选（Argo ws 连接地址回隧道域名）")
		a.println(" 1. 更换优选地址（Argo ws 连接地址，SNI/Host=隧道域名）")
		if !a.askInput("选择: ", "1", vChoice('1')) {
			return 0
		}
		switch inputVal {
		case "0":
			a.cdn, a.cdnHost = "off", ""
		case "1":
			a.listCDN()
			if !a.askCDNChoice() {
				return 0
			}
		}
	case "5":
		if !a.argoGuideSelect() {
			return 0
		}
	case "6":
		if !a.askInput(fmt.Sprintf("Hy2 混淆 gecko/salamander/none [%s]: ", strOr(a.hy2Obfs, "gecko")), strOr(a.hy2Obfs, "gecko"), vObfs) {
			return 0
		}
		a.hy2Obfs = inputVal
	case "7":
		if !a.askInput(fmt.Sprintf("服务器 IP（- = 自动探测）[%s]: ", strOr(a.serverIP, "自动")), strOr(a.serverIP, "-"), vNonempty) {
			return 0
		}
		if inputVal == "-" {
			a.serverIPOver, a.serverIP = "", ""
		} else {
			a.serverIPOver, a.serverIP = inputVal, inputVal
		}
	case "8":
		if !a.askInput(fmt.Sprintf("生成订阅 true/false [%s]: ", strOr(a.subscribe, "true")), strOr(a.subscribe, "true"), func(s string) bool {
			return s == "true" || s == "false"
		}) {
			return 0
		}
		a.subscribe = inputVal
	case "9":
		a.println(" 1. 恢复默认模板（Maxrxf/client_template，拉取失败用缓存/内嵌兜底）")
		a.println(" 2. 自定义模板 URL（需含 <OUTBOUND_REPLACE>/<NODE_REPLACE> 占位符）")
		a.println(" 3. 本地模板文件（需含 <OUTBOUND_REPLACE>/<NODE_REPLACE> 占位符）")
		if !a.askInput("选择 [1]: ", "1", v123) {
			return 0
		}
		switch inputVal {
		case "1":
			a.clientTemplate = ""
		case "2":
			if !a.askInput(fmt.Sprintf("模板 URL [%s]: ", a.clientTemplate), a.clientTemplate, vNonempty) {
				return 0
			}
			a.clientTemplate = inputVal
		case "3":
			if !a.askInput(fmt.Sprintf("模板文件路径 [%s]: ", a.clientTemplate), a.clientTemplate, vNonempty) {
				return 0
			}
			a.clientTemplate = inputVal
		}
	case "10":
		a.println(" 1. 开启订阅 Argo 访问 2. 关闭 3. 重置订阅 token")
		a.dangerf("关闭后订阅链接不可达（本地订阅文件保留）；重置 token 后旧订阅链接立即失效，所有客户端需换新链接")
		if !a.askInput("选择 [1]: ", "1", v123) {
			return 0
		}
		switch inputVal {
		case "1":
			a.subscribeArgo = "true"
		case "2":
			a.subscribeArgo = "false"
		case "3":
			a.subscribeArgo, a.subscribeToken = "true", ""
		}
	case "11":
		a.println(" 1. 开启流量统计 2. 关闭 3. 重置统计基线")
		a.dangerf("关闭后 clash_api 统计段移除、累计不再增长；重置只清累计不清配置，历史用量不可恢复")
		if !a.askInput("选择 [1]: ", "1", v123) {
			return 0
		}
		switch inputVal {
		case "1":
			a.stats = "true"
		case "2":
			a.stats = "false"
		case "3":
			if !a.confirmStatsReset() {
				return 0
			}
			return a.showStats("reset")
		}
	case "12":
		a.println(" 1. 开启 Realm（默认公共 realm.hy2.io） 2. 关闭 3. 自定义 realm server")
		if !a.askInput("选择 [1]: ", "1", v123) {
			return 0
		}
		switch inputVal {
		case "1":
			a.hy2Realm, a.hy2Hopping = "true", ""
		case "2":
			a.hy2Realm = "false"
		case "3":
			a.hy2Realm, a.hy2Hopping = "true", ""
			if !a.askRealmCreds() {
				return 0
			}
			if !a.askInput(fmt.Sprintf("realm_id（回车保留现有，空则独立随机生成，不用 UUID）[%s]: ", a.hy2RealmID), a.hy2RealmID, nil) {
				return 0
			}
			a.hy2RealmID = inputVal
			a.enforceRealmIDNotUUID()
		}
	case "13":
		if !a.askToggle(" 1. 开启动态订阅 2. 关闭", &a.dynamicSub) {
			return 0
		}
	case "14":
		if !a.askToggle(" 1. 开启 agent 自动更新（守护每 24h 检查并自动更新） 2. 关闭", &a.autoUpdate) {
			return 0
		}
	case "15":
		a.println(" 1. 开启 WARP 出站（首次自动注册，流媒体+AI 走 WARP） 2. 关闭 3. 重新注册账号")
		a.dangerf("重新注册会废弃旧 WARP 账号换新出口；关闭后分流规则移除，全部直连")
		if !a.askInput("选择 [1]: ", "1", v123) {
			return 0
		}
		switch inputVal {
		case "1":
			a.warp = "true"
		case "2":
			a.warp = "false"
		case "3":
			a.warp, a.warpForce = "true", true
		}
	default:
		a.noteInputError("无效编号")
		return 1
	}
	a.regenerateAndRestart()
	return 0
}

// printChangeParamsMenu 打印改参数菜单（当前生效值；argoLabel/cdnLabel 在此计算）。
func (a *app) printChangeParamsMenu() {
	argoLabel := "关"
	if a.argo == "true" && a.argoAuth != "" {
		if a.isArgoJSONAuth() {
			argoLabel = "固定隧道 Json " + a.argoDomain
		} else {
			argoLabel = "固定隧道 Token " + a.argoDomain + "（订阅固定、ws 临时）"
		}
	}
	if a.argo == "true" && a.argoAuth == "" {
		argoLabel = "临时隧道（默认）"
	}
	a.println("=== 修改参数（当前生效值，改完重新生成，凭证不变）===")
	nodeLabel := a.nodeName
	if nodeLabel == "" {
		nodeLabel = "sing-box（旧默认，重新生成时自动生成国旗+主机名）"
	}
	a.parseCDN() // 序号归一化为域名显示
	var cdnLabel string
	switch {
	case a.cdn == "off":
		cdnLabel = "关（Argo ws 连接地址=隧道域名）"
	case a.cdn == "":
		cdnLabel = "默认优选 " + cdnDomains[0] + "（Argo ws 连接地址，SNI/Host=隧道域名）"
	default:
		cdnLabel = a.cdn + "（Argo ws 连接地址，SNI/Host=隧道域名）"
	}
	a.println("【协议/端口】")
	a.printf(" 1. 端口            当前: %s\n", a.portsLabel())
	a.printf(" 2. SNI             当前: %s\n", strOr(a.sni, defaultSNI))
	a.printf(" 3. 节点名          当前: %s\n", nodeLabel)
	a.printf(" 6. Hy2 混淆        当前: %s\n", strOr(a.hy2Obfs, "gecko"))
	a.printf(" 7. 服务器 IP       当前: %s（输入 - 恢复自动）\n", strOr(a.serverIP, "自动探测"))
	a.println("【隧道/订阅】")
	a.printf(" 4. CDN 优选        当前: %s\n", cdnLabel)
	a.printf(" 5. Argo 隧道       当前: %s\n", argoLabel)
	a.printf(" 8. 生成订阅文件    当前: %s\n", strOr(a.subscribe, "true"))
	a.printf(" 10. 订阅 Argo 访问 当前: %s（随 Argo 隧道对外，可重置 token）\n", onOff(a.subscribeArgo))
	a.printf(" 13. 动态订阅      当前: %s（按 Host 渲染直连节点地址，适合多 IP/域名）\n", onOff(a.dynamicSub))
	a.printf(" 14. agent 自动更新 当前: %s（守护每 24h 检查仓库新版并自动更新，sb update-agent 手动立即更新）\n", onOff(a.autoUpdate))
	a.println("【高级】")
	a.printf(" 9. 客户端模板      当前: %s\n", strOr(a.clientTemplate, "默认（Maxrxf/client_template）"))
	a.printf(" 11. 流量统计      当前: %s（本地统计，sb -t 查看）\n", onOff(a.stats))
	if a.hy2Realm == "true" {
		a.printf(" 12. Hy2 Realm 打洞 当前: 开（%s）（无公网入口/NAT 机器用，与端口跳跃互斥）\n", a.hy2RealmURL)
	} else {
		a.println(" 12. Hy2 Realm 打洞 当前: 关（无公网入口/NAT 机器用，与端口跳跃互斥）")
	}
	a.printf(" 15. WARP 出站      当前: %s（流媒体+AI 远程规则集分流走 WARP，其余直连；可重新注册）\n", onOff(a.warp))
	a.println(" 0. 返回")
}

// askToggle 开/关二选一（1=开 2=关，默认 1）：落值返回 true，调用方落底
// 重生成；取消/EOF 返回 false，调用方直接 return 0 不重生成。
func (a *app) askToggle(label string, dst *string) bool {
	a.println(label)
	if !a.askInput("选择 [1]: ", "1", v12) {
		return false
	}
	if inputVal == "1" {
		*dst = "true"
	} else {
		*dst = "false"
	}
	return true
}

// printProtoLetters 打印协议字母对照表；withAll 时多一行「a. 全部」。
func (a *app) printProtoLetters(withAll bool) {
	for i, p := range protoNames {
		a.printf("  %s. %s\n", protoLetters[i], p)
	}
	if withAll {
		a.println("  a. 全部")
	}
}

// askProtocols 问协议字母组合（校验同 lettersToProtocols）；
// 返回 false 表示取消/EOF，调用方直接返回不做改动。
func (a *app) askProtocols(prompt, def string) bool {
	return a.askInput(prompt, def, func(s string) bool {
		_, ok := lettersToProtocols(s)
		return ok
	})
}

func (a *app) changeProtocols() int {
	if !a.requireInstalled() {
		return 1
	}
	a.loadLastArgs()
	cur := strOr(a.protocols, defaultProtocols())
	a.println("=== 增加 / 删除协议 ===")
	a.printf("当前协议：%s（字母 %s）\n", cur, protocolsToLetters(cur))
	a.printProtoLetters(true)
	if !a.askProtocols("输入新的字母组合（如 bcd，回车保持不变）: ", protocolsToLetters(cur)) {
		return 0
	}
	newProtos, _ := lettersToProtocols(inputVal)
	if a.argo == "" {
		a.argo = "true"
	}
	if hasProto(newProtos, "vless-ws-tls") && a.argo != "true" {
		if !a.askInput("vless-ws-tls 只走 Argo 隧道，开启 Argo 临时隧道吗 [Y/n]: ", "y", vYN) {
			return 0
		}
		if inputVal == "Y" || inputVal == "y" {
			a.setArgoTemp()
		} else if newProtos == "vless-ws-tls" {
			a.println("只选 vless-ws-tls 又不开 Argo 没法生成，已取消。")
			return 1
		} else {
			a.println("注意：vless-ws-tls 将被跳过（不开 Argo 时不生成）。")
		}
	}
	a.protocols = newProtos
	// portMap 保留：generate 按协议名 remap 到新子集（portMapAligned 记录旧对齐）
	a.regenerateAndRestart()
	return 0
}

// systemctlToggle enable/disable --now，失败退 start/stop
func systemctlToggle(unit string, on bool) {
	if on {
		if !cmdOK("systemctl", "enable", "--now", unit) {
			cmdOK("systemctl", "start", unit)
		}
	} else {
		if !cmdOK("systemctl", "disable", "--now", unit) {
			cmdOK("systemctl", "stop", unit)
		}
	}
}

func (a *app) toggleService(svc, label string) int {
	a.checkRoot()
	a.detectOS()
	if svc == "argo" {
		alpine := a.isAlpine()
		var names []string
		for _, n := range []string{"argo", "argo-ws"} {
			configured := a.serviceConfigured(n)
			if !alpine {
				_, err := os.Stat(filepath.Join(a.systemdDir, n+".service"))
				configured = err == nil
			}
			if configured {
				names = append(names, n)
			}
		}
		if len(names) == 0 {
			msg := "Argo 还没有配置，请先用 sb -d 开启 Argo"
			if alpine {
				msg += "（或重跑 install，默认开临时隧道）"
			}
			a.println(msg + "。")
			return 1
		}
		active := func(n string) bool {
			if alpine {
				return a.manualRunning(n)
			}
			return a.serviceActive(n)
		}
		anyActive := false
		for _, n := range names {
			if active(n) {
				anyActive = true
			}
		}
		if anyActive {
			for _, n := range names {
				if alpine {
					a.manualStop(n, n)
				} else {
					systemctlToggle(n, false)
				}
			}
			a.println("Argo 已停止（sb-agent 保持运行，统计/本地订阅不受影响）")
			a.dangerf("停止期间 vless-ws-tls 与订阅链接不可达，直连协议不受影响；sb -a 可重新启动")
		} else {
			if alpine {
				if a.serviceConfigured("agent") {
					a.manualStart("agent", "sb-agent 守护进程")
				}
			} else if _, err := os.Stat(filepath.Join(a.systemdDir, "sing-box-agent.service")); err == nil {
				systemctlToggle("sing-box-agent", true)
			}
			for _, n := range names {
				if alpine {
					a.manualStart(n, n)
				} else {
					systemctlToggle(n, true)
				}
			}
			a.println("Argo 已启动")
		}
		return 0
	}
	if a.isAlpine() {
		if a.manualRunning("sing-box") {
			a.manualStop("sing-box", label)
		} else {
			if !a.serviceConfigured("sing-box") {
				a.registerService("sing-box", "sing-box", fmt.Sprintf("%s run -c %s", a.binPath, a.configFile()))
			}
			if a.manualStart("sing-box", label) {
				a.printf("%s 已启动（日志 %s/log/sing-box.log）\n", label, a.configDir)
			} else {
				a.printf("%s 启动失败，看日志：tail -n 50 %s/log/sing-box.log\n", label, a.configDir)
				return 1
			}
		}
		return 0
	}
	if a.serviceActive(svc) {
		systemctlToggle(svc, false)
		a.printf("%s 已停止\n", label)
	} else {
		systemctlToggle(svc, true)
		if a.serviceActive(svc) {
			a.printf("%s 已启动\n", label)
		} else {
			a.printf("%s 启动失败，看日志：journalctl -u %s -n 50\n", label, svc)
			return 1
		}
	}
	return 0
}

func (a *app) doStatus() {
	if out := cmdOut(a.binPath, "version"); out != "" {
		fmt.Fprint(a.out, out)
	} else {
		a.printf("sing-box 二进制无法执行：%s\n", a.binPath)
	}
	a.detectOS()
	if a.isAlpine() {
		if a.manualRunning("sing-box") {
			a.printf("sing-box 运行中（pid %s，日志 %s/log/sing-box.log）\n", a.manualPID("sing-box"), a.configDir)
		} else {
			a.printf("sing-box 未运行（sb -s 启动，或 rc-service sing-box start）\n")
		}
		for _, n := range []string{"argo", "argo-ws", "agent"} {
			if a.manualRunning(n) {
				a.printf("%s 运行中（pid %s）\n", n, a.manualPID(n))
			}
		}
		return
	}
	out, err := exec.Command("systemctl", "status", "sing-box", "--no-pager", "-l").CombinedOutput()
	if err != nil && len(out) == 0 {
		a.println("systemd 未运行 sing-box")
		return
	}
	fmt.Fprint(a.out, string(out))
	if err != nil {
		// bash 原版：systemctl status 失败走 || echo
		a.println("systemd 未运行 sing-box")
	}
}

// cliMutatingCmd 该命令是否会改配置/服务（需要 CLI 独占锁）。
// 只读命令（nodes/status/port-map/stats 查看）不锁，可与菜单并行看。
