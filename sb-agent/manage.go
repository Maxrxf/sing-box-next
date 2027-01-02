package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// 已装管理：节点展示、改参数菜单、增删协议、服务启停。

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
func (a *app) installSbShortcut() bool {
	a.resolveAgentMode()
	if !a.agentMode {
		a.warnf("sb-agent 不可用，sb 未创建")
		return false
	}
	a.ensureDirs()
	os.MkdirAll(filepath.Dir(a.sbPath), 0o755)
	// 已有 sb 不是我们的（非指向 agent 的软链、探版不是 sb-agent）
	// 不 clobber 别家工具，警告后跳过。
	if target, err := os.Readlink(a.sbPath); err == nil {
		if target != a.agentBin {
			a.warnf("%s 已存在且指向 %s（非本脚本），sb 未创建", a.sbPath, target)
			return false
		}
	} else if _, err := os.Stat(a.sbPath); err == nil && agentVersionOf(a.sbPath) == "" {
		a.warnf("%s 已存在且不是 sb-agent（别家工具？），sb 未创建", a.sbPath)
		return false
	}
	os.Remove(a.sbPath)
	if err := os.Symlink(a.agentBin, a.sbPath); err != nil {
		// 软链失败（如跨文件系统限制）退回复制
		data, e := os.ReadFile(a.agentBin)
		if e != nil || os.WriteFile(a.sbPath, data, 0o755) != nil {
			a.warnf("创建 %s 失败，sb 未创建", a.sbPath)
			return false
		}
	}
	a.logf("创建快捷指令 [ sb ] 成功")
	return true
}
func (a *app) removeSbShortcut() {
	// 只删自己的：软链指向 configDir 内 agent，或探版是 sb-agent。
	if target, err := os.Readlink(a.sbPath); err == nil {
		if strings.HasPrefix(target, a.configDir+"/") {
			os.Remove(a.sbPath)
		}
		return
	}
	if agentVersionOf(a.sbPath) != "" {
		os.Remove(a.sbPath)
	}
}

func (a *app) showNodes() int {
	infoFile := a.subInfoFile()
	txtFile := a.subTxtFile()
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
		if a.argo.or(false) && a.subscribeArgo.or(false) && a.subscribeToken != "" {
			subDomain := ""
			if a.argoAuth != "" {
				subDomain = a.argoDomain
			} else {
				b, _ := os.ReadFile(a.argoDomainFile())
				subDomain = strings.TrimSpace(string(b))
			}
			if subDomain != "" {
				a.printf("订阅链接：https://%s/%s/sub\n", subDomain, a.subscribeToken)
				a.println("  单链接自动分格式（sing-box 得 JSON，Throne 等得 base64）；手动指定加 ?format=txt|sing-box；含全部凭据，勿外传")
				if a.dynamicSub.or(false) {
					a.println("  动态订阅：开（用域名/IPv4/IPv6 访问订阅，直连节点地址换成该 Host，ws 不变）")
				} else {
					a.println("  动态订阅：关（--dynamic-sub true 或 sb -d 第 13 项开启）")
				}
			} else {
				a.printf("订阅链接：临时隧道域名还没拿到（守护会自动回填），稍后 sb -n 再看，或看隧道日志（Alpine: tail %s/log/argo.log）\n", a.configDir)
			}
		} else if a.argo.or(false) {
			a.println("订阅链接：已关闭（sb -d 第 10 项可开启）")
		} else {
			a.println("订阅链接：无（Argo 未开启；sb -d 开启 Argo 后自动带上）")
		}
		if a.argo.or(false) && a.cdn != "off" {
			a.parseCDN()
			wsDomain := ""
			if a.isArgoJSONAuth() {
				wsDomain = a.argoDomain // Json 固定隧道 ws 域名
			} else {
				b, _ := os.ReadFile(a.argoDomainFile())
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
		data, err := os.ReadFile(infoFile)
		if err != nil {
			a.printf("节点信息文件不可读（%s）：%v，请重跑 generate-config 重新生成。\n", infoFile, err)
			return 1
		}
		fmt.Fprint(a.outW(), string(data))
		if data, err := os.ReadFile(a.subB64File()); err == nil {
			a.println("")
			a.println("订阅 base64（贴给客户端导入）：")
			a.println(string(data))
		}
		if _, err := os.Stat(a.clientConfigFile()); err == nil {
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
	data, err := os.ReadFile(txtFile)
	if err != nil {
		a.printf("链接文件不可读（%s）：%v，请重跑 generate-config 重新生成。\n", txtFile, err)
		return 1
	}
	fmt.Fprint(a.outW(), string(data))
	if !strings.HasSuffix(string(data), "\n") {
		a.println("")
	}
	a.println("")
	a.printf("参数明细：%s（sb -n --full 全量显示，含 base64 与伪装说明）\n", infoFile)
	if _, err := os.Stat(a.clientConfigFile()); err == nil {
		a.printf("完整客户端配置：%s/sub/sing-box.json（含凭据，勿外传）\n", a.configDir)
	}
	return 0
}

// generateAndStart 清旧 Argo 残留 -> 生成 -> 启动 sing-box ->
// Argo/统计服务（+可选 sb 快捷指令），子项返回值聚合。
func (a *app) generateAndStart(shortcut bool) bool {
	ok := a.generateConfig()
	a.startService()
	ok = a.setupServices() && ok
	if shortcut {
		ok = a.installSbShortcut() && ok
	}
	return ok
}

// regenerateAndRestart 改参/改协议落底：各子项返回值聚合，任一
// 失败结尾明说未完全成功并返回 1，不再只警告后报完成退出 0。
func (a *app) regenerateAndRestart() int {
	a.checkRoot()
	a.detectOS()
	a.detectArch()
	a.trimTokenFields()
	ok := a.generateAndStart(true)
	if a.showNodes() != 0 {
		ok = false
	}
	if !ok {
		return a.partialFail("")
	}
	return 0
}

func (a *app) argoGuideSelect() bool {
	def := "3"
	switch {
	case !a.argo.or(true):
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
	choice, ok := a.askInput(fmt.Sprintf("请选择 [%s]: ", def), def, validator)
	if !ok {
		return false
	}
	switch choice {
	case "1":
		a.argo = triTrue
		a.println("  Json 模式：域名需已托管 Cloudflare，凭据 Json 在 cloudflared tunnel create 后生成（含 AccountTag/TunnelSecret/TunnelID）。")
		domain, ok := a.askInput(fmt.Sprintf("固定隧道域名 [%s]: ", a.argoDomain), a.argoDomain, vDomain)
		if !ok {
			return false
		}
		a.argoDomain = domain
		defAuth := ""
		if vArgoJSON(a.argoAuth) {
			defAuth = a.argoAuth
		}
		hint := ""
		if defAuth != "" {
			hint = "，回车保留现有"
		}
		auth, ok := a.askInput(fmt.Sprintf("凭据 Json（一行粘贴，含 TunnelID/TunnelSecret%s）: ", hint), defAuth, vArgoJSON)
		if !ok {
			return false
		}
		a.argoAuth = auth
	case "2":
		a.argo = triTrue
		a.printf("  Token 模式：订阅走固定域名，请先在 Cloudflare 面板把该域名 ingress 路由指向 http://127.0.0.1:%d；ws 另起临时隧道。\n", agentPort)
		domain, ok := a.askInput(fmt.Sprintf("固定隧道域名 [%s]: ", a.argoDomain), a.argoDomain, vDomain)
		if !ok {
			return false
		}
		a.argoDomain = domain
		defToken := ""
		if vArgoToken(a.argoAuth) {
			defToken = a.argoAuth
		}
		hint := ""
		if defToken != "" {
			hint = "，回车保留现有"
		}
		token, ok := a.askInput(fmt.Sprintf("隧道 Token（120-250 字符%s）: ", hint), defToken, vArgoToken)
		if !ok {
			return false
		}
		a.argoAuth = token
	case "3":
		a.setArgoTemp()
	case "4":
		a.argo = triFalse
	}
	return true
}

// paramItem 改参数菜单一项：编号/分组/标签/当前值/动作单表登记，
// 打印（printChangeParamsMenu）与分发（changeParams）都由此派生，
// 新增参数加一行。表序即打印序（分组内编号不连续是历史排版，保留）。
// action 返回 (regen, code)：regen=true 记入待应用队列，选 0 后
// 统一重生成一次；regen=false 为取消（code=0）或即时动作
// （统计重置，code=showStats 结果）。
type paramItem struct {
	num     int
	group   string
	label   string // 编号与「当前:」之间的对齐标签（含尾随空格，逐字保留）
	current func() string
	action  func() (regen bool, code int)
}

func (a *app) paramItems() []paramItem {
	return []paramItem{
		{1, "协议/端口", "端口            ", a.portsLabel, a.changePortsParam},
		{2, "协议/端口", "SNI             ", func() string { return strOr(a.sni, defaultSNI) },
			func() (bool, int) {
				was := a.sni
				if !a.askSNI() {
					return false, 0
				}
				if was == "" && a.sni == defaultSNI {
					a.sni = "" // 空=默认，回车保持原表示
				}
				return true, 0
			}},
		{3, "协议/端口", "节点名          ", func() string {
			if a.nodeName == "" {
				return "sing-box（旧默认，重新生成时自动生成国旗+主机名）"
			}
			return a.nodeName
		}, func() (bool, int) {
			nodeDef := strOr(a.nodeName, "-")
			nodeIn, ok := a.askInput(fmt.Sprintf("节点名主机名部分，国旗固定（输入 - 或 auto 恢复主机名）[%s]: ", nodeDef), nodeDef, vNonempty)
			if !ok {
				return false, 0
			}
			if nodeIn == a.nodeName || ((nodeIn == "-" || nodeIn == "auto") && a.nodeName == "") {
				// 与当前相同：不动 manual/forceAuto 标记
			} else if nodeIn == "-" || nodeIn == "auto" {
				a.setNodeName("", false)
			} else {
				a.setNodeName(nodeIn, true)
			}
			return true, 0
		}},
		{6, "协议/端口", "Hy2 混淆        ", func() string { return strOr(a.hy2Obfs, "gecko") },
			func() (bool, int) {
				obfs, ok := a.askInput(fmt.Sprintf("Hy2 混淆 gecko/salamander/none [%s]: ", strOr(a.hy2Obfs, "gecko")), strOr(a.hy2Obfs, "gecko"), vObfs)
				if !ok {
					return false, 0
				}
				if !(a.hy2Obfs == "" && obfs == "gecko") {
					a.hy2Obfs = obfs
				}
				return true, 0
			}},
		{7, "协议/端口", "服务器 IP       ", func() string { return strOr(a.serverIP, "自动探测") + "（输入 - 恢复自动）" },
			func() (bool, int) {
				ip, ok := a.askInput(fmt.Sprintf("服务器 IP（- = 自动探测）[%s]: ", strOr(a.serverIP, "自动")), strOr(a.serverIP, "-"), vNonempty)
				if !ok {
					return false, 0
				}
				if ip == a.serverIP || (ip == "-" && a.serverIP == "") {
					// 与当前相同：不动 override 表示
				} else if ip == "-" {
					a.serverIPOver, a.serverIP = "", ""
				} else {
					a.serverIPOver, a.serverIP = ip, ip
				}
				return true, 0
			}},
		{4, "隧道/订阅", "CDN 优选        ", func() string {
			switch {
			case a.cdn == "off":
				return "关（Argo ws 连接地址=隧道域名）"
			case a.cdn == "":
				return "默认优选 " + cdnDomains[0] + "（Argo ws 连接地址，SNI/Host=隧道域名）"
			default:
				return a.cdn + "（Argo ws 连接地址，SNI/Host=隧道域名）"
			}
		}, func() (bool, int) {
			a.println(" 0. 关闭优选（Argo ws 连接地址回隧道域名）")
			a.println(" 1. 更换优选地址（Argo ws 连接地址，SNI/Host=隧道域名）")
			def := "1"
			if a.cdn == "off" {
				def = "0"
			}
			choice, ok := a.askInput(fmt.Sprintf("选择 [%s]: ", def), def, vChoice('1'))
			if !ok {
				return false, 0
			}
			switch choice {
			case "0":
				a.cdn, a.cdnHost = "off", ""
			case "1":
				a.listCDN()
				if !a.askCDNChoice() {
					return false, 0
				}
			}
			return true, 0
		}},
		{5, "隧道/订阅", "Argo 隧道       ", func() string {
			switch {
			case a.argo.or(false) && a.argoAuth != "" && a.isArgoJSONAuth():
				return "固定隧道 Json " + a.argoDomain
			case a.argo.or(false) && a.argoAuth != "":
				return "固定隧道 Token " + a.argoDomain + "（订阅固定、ws 临时）"
			case a.argo.or(false):
				return "临时隧道（默认）"
			default:
				return "关"
			}
		}, a.changeArgoParam},
		{8, "隧道/订阅", "生成订阅文件    ", func() string { return a.subscribe.str("true") },
			func() (bool, int) {
				sub, ok := a.askInput(fmt.Sprintf("生成订阅 true/false [%s]: ", a.subscribe.str("true")), a.subscribe.str("true"), func(s string) bool {
					return s == "true" || s == "false"
				})
				if !ok {
					return false, 0
				}
				a.subscribe = triState(sub)
				return true, 0
			}},
		{10, "隧道/订阅", "订阅 Argo 访问 ", func() string { return onOff(a.subscribeArgo) + "（随 Argo 隧道对外，可重置 token）" },
			func() (bool, int) {
				a.println(" 1. 开启订阅 Argo 访问 2. 关闭 3. 重置订阅 token")
				a.dangerf("关闭后订阅链接不可达（本地订阅文件保留）；重置 token 后旧订阅链接立即失效，所有客户端需换新链接")
				choice, ok := a.ask123(onOffChoice(a.subscribeArgo))
				if !ok {
					return false, 0
				}
				switch choice {
				case "1":
					a.subscribeArgo = triTrue
				case "2":
					a.subscribeArgo = triFalse
				case "3":
					a.subscribeArgo, a.subscribeToken = triTrue, ""
				}
				return true, 0
			}},
		{13, "隧道/订阅", "动态订阅      ", func() string {
			return onOff(a.dynamicSub) + "（按 Host 渲染直连节点地址，适合多 IP/域名）"
		},
			func() (bool, int) { return a.askToggle(" 1. 开启动态订阅 2. 关闭", &a.dynamicSub), 0 }},
		{14, "隧道/订阅", "agent 自动更新 ", func() string {
			return onOff(a.autoUpdate) + "（守护每 24h 检查仓库新版并自动更新，sb update-agent 手动立即更新）"
		}, func() (bool, int) {
			return a.askToggle(" 1. 开启 agent 自动更新（守护每 24h 检查并自动更新） 2. 关闭", &a.autoUpdate), 0
		}},
		{9, "高级", "客户端模板      ", func() string { return strOr(a.clientTemplate, "默认（Maxrxf/client_template）") },
			func() (bool, int) {
				a.println(" 1. 恢复默认模板（Maxrxf/client_template，拉取失败用缓存/内嵌兜底）")
				a.println(" 2. 自定义模板 URL（需含 <OUTBOUND_REPLACE>/<NODE_REPLACE> 占位符）")
				a.println(" 3. 本地模板文件（需含 <OUTBOUND_REPLACE>/<NODE_REPLACE> 占位符）")
				def := "1"
				if strings.HasPrefix(a.clientTemplate, "https://") {
					def = "2"
				} else if a.clientTemplate != "" {
					def = "3"
				}
				choice, ok := a.ask123(def)
				if !ok {
					return false, 0
				}
				switch choice {
				case "1":
					a.clientTemplate = ""
				case "2":
					tpl, ok := a.askInput(fmt.Sprintf("模板 URL [%s]: ", a.clientTemplate), a.clientTemplate, vNonempty)
					if !ok {
						return false, 0
					}
					a.clientTemplate = tpl
				case "3":
					tpl, ok := a.askInput(fmt.Sprintf("模板文件路径 [%s]: ", a.clientTemplate), a.clientTemplate, vNonempty)
					if !ok {
						return false, 0
					}
					a.clientTemplate = tpl
				}
				return true, 0
			}},
		{11, "高级", "流量统计      ", func() string { return onOff(a.stats) + "（本地统计，sb -t 查看）" },
			func() (bool, int) {
				a.println(" 1. 开启流量统计 2. 关闭 3. 重置统计基线")
				a.dangerf("关闭后 clash_api 统计段移除、累计不再增长；重置只清累计不清配置，历史用量不可恢复")
				choice, ok := a.ask123(onOffChoice(a.stats))
				if !ok {
					return false, 0
				}
				switch choice {
				case "1":
					a.stats = triTrue
				case "2":
					a.stats = triFalse
				case "3":
					if !a.confirmStatsReset() {
						return false, 0
					}
					return false, a.showStats("reset")
				}
				return true, 0
			}},
		{12, "高级", "Hy2 Realm 打洞 ", func() string {
			if a.hy2Realm.or(false) {
				return "开（" + a.hy2RealmURL + "）（无公网入口/NAT 机器用，与端口跳跃互斥）"
			}
			return "关（无公网入口/NAT 机器用，与端口跳跃互斥）"
		}, func() (bool, int) {
			a.println(" 1. 开启 Realm（默认公共 realm.hy2.io） 2. 关闭 3. 自定义 realm server")
			choice, ok := a.ask123(onOffChoice(a.hy2Realm))
			if !ok {
				return false, 0
			}
			switch choice {
			case "1":
				a.hy2Realm, a.hy2Hopping = triTrue, ""
			case "2":
				a.hy2Realm = triFalse
			case "3":
				a.hy2Realm, a.hy2Hopping = triTrue, ""
				if !a.askRealmCreds() {
					return false, 0
				}
				realmID, ok := a.askInput(fmt.Sprintf("realm_id（回车保留现有，空则独立随机生成，不用 UUID）[%s]: ", a.hy2RealmID), a.hy2RealmID, nil)
				if !ok {
					return false, 0
				}
				a.hy2RealmID = realmID
				a.enforceRealmIDNotUUID()
			}
			return true, 0
		}},
		{15, "高级", "WARP 出站      ", func() string {
			return onOff(a.warp) + "（流媒体+AI 远程规则集分流走 WARP，其余直连；可重新注册）"
		}, a.changeWarpParam},
	}
}

// changePortsParam 菜单 1（特殊项保留函数）：恢复 CF443 默认或手动端口列表。
func (a *app) changePortsParam() (bool, int) {
	a.println(" 1. 恢复 " + cf443Label)
	a.println(" 2. 手动指定端口列表（逗号分隔，与协议顺序对齐，空位=默认）")
	def := "1"
	if a.ports != "" {
		def = "2"
	}
	choice, ok := a.ask12(def)
	if !ok {
		return false, 0
	}
	if choice == "1" {
		a.ports = ""
	} else {
		protos := strOr(a.protocols, defaultProtocols())
		a.printf("当前协议顺序：%s\n", protos)
		portsIn, ok := a.askInput(fmt.Sprintf("端口列表 [%s]: ", strOr(a.ports, "默认")), a.ports, func(s string) bool {
			return portsListValid(s, protos)
		})
		if !ok {
			return false, 0
		}
		if portsIn = strings.ReplaceAll(portsIn, " ", ""); portsIn != a.ports {
			a.ports = portsIn
			a.cliPortsSet = true
			a.savedProtocols = protos
		}
	}
	return true, 0
}

// changeArgoParam 菜单 5（特殊项保留函数）：Argo 模式引导选择。
func (a *app) changeArgoParam() (bool, int) { return a.argoGuideSelect(), 0 }

// changeWarpParam 菜单 15（特殊项保留函数）：WARP 开/关/重新注册。
func (a *app) changeWarpParam() (bool, int) {
	a.println(" 1. 开启 WARP 出站（首次自动注册，流媒体+AI 走 WARP） 2. 关闭 3. 重新注册账号")
	a.dangerf("重新注册会废弃旧 WARP 账号换新出口；关闭后分流规则移除，全部直连")
	choice, ok := a.ask123(onOffChoice(a.warp))
	if !ok {
		return false, 0
	}
	switch choice {
	case "1":
		a.warp = triTrue
	case "2":
		a.warp, a.warpForce = triFalse, false
	case "3":
		a.warp, a.warpForce = triTrue, true
	}
	return true, 0
}

// changeParams sb -d：可连改多项，选 0（或 EOF）后只统一
// 重新生成+重启一次（少重启、临时隧道域名少抖动）；全程回车/
// 改回原值无变更跳过。统计重置是即时动作，不进待应用队列。
func (a *app) changeParams() int {
	if !a.requireInstalled() {
		return 1
	}
	a.loadLastArgs()
	if a.argo == triUnset {
		a.argo = triTrue
	}
	items := a.paramItems()
	a.printChangeParamsMenu(items)
	// 快照在首次打印后：打印的 parseCDN 归一化不算用户变更
	before, beforeTok := a.settings, a.subscribeToken
	changed, lastCode := false, 0
	for {
		maxNum := 0
		for _, it := range items {
			if it.num > maxNum {
				maxNum = it.num
			}
		}
		num, ok := a.askInput("请选择要改的编号（0 完成）: ", "0", func(s string) bool {
			n, err := strconv.Atoi(s)
			return err == nil && n >= 0 && n <= maxNum
		})
		if !ok || num == "0" {
			break
		}
		found := false
		for _, it := range items {
			if strconv.Itoa(it.num) == num {
				found = true
				pre, preTok, preSecret := a.settings, a.subscribeToken, a.statsSecret
				regen, code := it.action()
				if regen {
					changed = true
				} else {
					// 取消的部分落值回滚；统计重置的 showStats
					// reload 也不得冲掉已攒的 pending 变更
					a.settings, a.subscribeToken, a.statsSecret = pre, preTok, preSecret
					if code != 0 {
						lastCode = code
					}
				}
				break
			}
		}
		if !found {
			a.noteInputError("无效编号")
		}
		items = a.paramItems()
		a.printChangeParamsMenu(items)
		if changed && !a.paramsUnchanged(before, beforeTok) {
			a.println("（已有未应用变更，选 0 统一重新生成生效）")
		}
	}
	// 连改中改回默认值与空=默认等价，归一后判无变更不重生成
	if before.sni == "" && a.sni == defaultSNI {
		a.sni = ""
	}
	if before.hy2Obfs == "" && a.hy2Obfs == "gecko" {
		a.hy2Obfs = ""
	}
	if !changed || a.paramsUnchanged(before, beforeTok) {
		if changed {
			a.println("未变更（与当前值相同），跳过重新生成与重启。")
		}
		return lastCode
	}
	if code := a.regenerateAndRestart(); code != 0 {
		return code
	}
	return lastCode
}

// printChangeParamsMenu 按 paramItems 表序打印改参数菜单（当前生效值）。
func (a *app) printChangeParamsMenu(items []paramItem) {
	a.println("=== 修改参数（当前生效值，可连改多项，选 0 统一重新生成，凭证不变）===")
	a.parseCDN() // 序号归一化为域名显示（警告/退出位置与旧版一致：标题后、分组前）
	group := ""
	for _, it := range items {
		if it.group != group {
			group = it.group
			a.printf("【%s】\n", group)
		}
		a.printf(" %d. %s当前: %s\n", it.num, it.label, it.current())
	}
	a.println(" 0. 完成（统一应用变更）")
}

// onOffChoice 开/关菜单默认值：与当前值一致，回车不改配置
// （曾恒默认 1，当前为关时回车即被打开）。
func onOffChoice(v triState) string {
	if v.or(false) {
		return "1"
	}
	return "2"
}

// paramsUnchanged sb -d 动作后是否无实际变更：load 后各字段均为
// 明确值，动作点对等价写法保原表示（SNI/CDN 空=默认等），故可
// 直接比 settings；订阅 token 在 genCtx 不在 settings，单独比
// （重置 token、或 subscribeArgo 开但 token 待铸，都须重生成）。
func (a *app) paramsUnchanged(before settings, beforeTok string) bool {
	return before == a.settings && beforeTok == a.subscribeToken &&
		!(a.subscribeArgo.or(false) && a.subscribeToken == "")
}

// ask123/ask12 带当前值默认的编号选择（回车保持当前）。
func (a *app) ask123(def string) (string, bool) {
	return a.askInput(fmt.Sprintf("选择 [%s]: ", def), def, v123)
}
func (a *app) ask12(def string) (string, bool) {
	return a.askInput(fmt.Sprintf("选择 [%s]: ", def), def, v12)
}

// askToggle 开/关二选一（1=开 2=关，默认=当前值）：落值返回 true，
// 调用方落底重生成；取消/EOF 返回 false，调用方直接 return 0 不重生成。
func (a *app) askToggle(label string, dst *triState) bool {
	a.println(label)
	v, ok := a.ask12(onOffChoice(*dst))
	if !ok {
		return false
	}
	if v == "1" {
		*dst = triTrue
	} else {
		*dst = triFalse
	}
	return true
}

// printProtoLetters 打印协议字母对照表；withAll 时多一行「a. 全部」。
func (a *app) printProtoLetters(withAll bool) {
	for _, d := range protoDefs {
		a.printf("  %s. %s\n", d.letter, d.name)
	}
	if withAll {
		a.println("  a. 全部")
	}
}

// askProtocols 问协议字母组合（校验同 lettersToProtocols）；
// 返回 (字母组合, true)，取消/EOF 返回 ("", false)，调用方直接返回不做改动。
func (a *app) askProtocols(prompt, def string) (string, bool) {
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
	letters, ok := a.askProtocols("输入新的字母组合（如 bcd，回车保持不变）: ", protocolsToLetters(cur))
	if !ok {
		return 0
	}
	newProtos, _ := lettersToProtocols(letters)
	if newProtos == cur {
		a.println("未变更（与当前协议相同），跳过重新生成与重启。")
		return 0
	}
	if a.argo == triUnset {
		a.argo = triTrue
	}
	if hasProto(newProtos, "vless-ws-tls") && !a.argo.or(false) {
		yn, ok := a.askInput("vless-ws-tls 只走 Argo 隧道，开启 Argo 临时隧道吗 [Y/n]: ", "y", vYN)
		if !ok {
			return 0
		}
		if yn == "Y" || yn == "y" {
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
	return a.regenerateAndRestart()
}

// systemctlToggle enable/disable --now（持久语义）；失败退
// start/stop 只改当前状态，返回 false 不静默丢持久。
func systemctlToggle(unit string, on bool) bool {
	verb, fallback := "disable", "stop"
	if on {
		verb, fallback = "enable", "start"
	}
	if cmdOK("systemctl", verb, "--now", unit) {
		return true
	}
	cmdOK("systemctl", fallback, unit)
	return false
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
			persistOK := true
			for _, n := range names {
				if alpine {
					persistOK = a.manualStop(n, n) && persistOK
				} else {
					persistOK = systemctlToggle(n, false) && persistOK
				}
			}
			for _, n := range names {
				if active(n) {
					a.printf("Argo 停止失败（%s 仍在运行），看日志排查后重试。\n", n)
					return 1
				}
			}
			if !persistOK {
				a.println("Argo 已停止，但自启状态未同步（重启后可能复活），检查服务注册后重试。")
				return 1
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
			persistOK := true
			for _, n := range names {
				if alpine {
					persistOK = a.manualStart(n, n) && persistOK
				} else {
					persistOK = systemctlToggle(n, true) && persistOK
				}
			}
			for _, n := range names {
				if !active(n) {
					a.printf("Argo 启动失败（%s 未运行），看隧道日志排查。\n", n)
					return 1
				}
			}
			if !persistOK {
				a.println("Argo 已启动，但自启注册失败（重启后不会自动拉起），检查服务注册后重试。")
				return 1
			}
			a.println("Argo 已启动")
		}
		return 0
	}
	if a.isAlpine() {
		if a.manualRunning("sing-box") {
			if !a.manualStop("sing-box", label) {
				a.printf("%s 停止未完全成功（仍运行或自启未删），看日志排查后重试。\n", label)
				return 1
			}
			a.printf("%s 已停止\n", label)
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
		persistOK := systemctlToggle(svc, false)
		if a.serviceActive(svc) {
			a.printf("%s 停止失败（仍在运行），看日志：journalctl -u %s -n 50\n", label, svc)
			return 1
		}
		if !persistOK {
			a.printf("%s 已停止，但自启未禁用（重启后可能复活）。\n", label)
			return 1
		}
		a.printf("%s 已停止\n", label)
	} else {
		persistOK := systemctlToggle(svc, true)
		if a.serviceActive(svc) && persistOK {
			a.printf("%s 已启动\n", label)
		} else if a.serviceActive(svc) {
			a.printf("%s 已启动，但自启注册失败（重启后不会自动拉起）。\n", label)
			return 1
		} else {
			a.printf("%s 启动失败，看日志：journalctl -u %s -n 50\n", label, svc)
			return 1
		}
	}
	return 0
}

func (a *app) doStatus() {
	if out := cmdOut(a.binPath, "version"); out != "" {
		fmt.Fprint(a.outW(), out)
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
	out, err := cmdCombined(15*time.Second, "systemctl", "status", "sing-box", "--no-pager", "-l")
	if err != nil && len(out) == 0 {
		a.println("systemd 未运行 sing-box")
		return
	}
	fmt.Fprint(a.outW(), string(out))
	if err != nil {
		// bash 原版：systemctl status 失败走 || echo
		a.println("systemd 未运行 sing-box")
	}
}

// cliMutatingCmd 该命令是否会改配置/服务（需要 CLI 独占锁）。
// 只读命令（nodes/status/port-map/stats 查看）不锁，可与菜单并行看。
