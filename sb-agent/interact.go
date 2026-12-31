package main

// 交互与管理：主菜单/极速/自定义向导/sb 快捷指令/改参数/增删协议/启停/
// 安装/更新/卸载/状态/port-map 工具/参数解析/入口。文案与 v6.42 bash 一致。

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func (a *app) printUsage() {
	fmt.Fprintf(a.out, `sing-box 安装脚本 %s（7 协议，交互参考 fscarmen/sing-box）
用法：
  bash %s                 主菜单
  bash %s -l              极速安装（全选 + CF443系端口 + Argo 默认临时隧道）
  bash %s setup           自定义安装（分步向导）
  bash %s install [参数]  非交互安装，如 --protocols b,c,d --ports 443,443,8443（空位=默认 CF 端口）
  sb                      主菜单（安装后可用）
  sb -n 节点  sb -d 改参数  sb -r 增删协议  sb -s 启停 sing-box
  sb -a 启停 Argo  sb -t 流量统计（sb -t reset 重置）  sb -v 更新 sing-box（尝试最新版含预发布，失败回退稳定版）  sb -u 卸载  sb -l 极速安装
  bash %s generate-config | port-map | update | uninstall | status | --cdn-list
节点名默认自动生成「IP 国旗 emoji + 主机名」，手动指定加 --node-name <名字>
完整客户端配置生成到 %s/sub/sing-box.json（外部模板+出站注入），换模板加 --client-template <URL|本地路径>
Argo 隧道默认开启临时隧道（所有安装路径，ws 与订阅随之可用）；--argo false / --no-argo 关，sb -a 停，sb -d 可改固定隧道/关。已配固定隧道或明确关过的机器重跑沿用原设置
订阅经 Argo 隧道对外访问（默认随 Argo 开，--subscribe-argo false 可关，sb -d 可重置 token）；按 Host 动态订阅默认关，--dynamic-sub true 或 sb -d 第 13 项开启
Alpine：强制 OpenRC（缺包自动 apk 安装、未启动强行拉起），服务注册 /etc/init.d/sing-box* 并开机自启；sb -s / sb -a 启停，日志在 %s/log/*.log
Hy2 Realm 打洞默认关（无公网入口/NAT 机器用，--hy2-realm true 开，默认公共 realm.hy2.io，sb -d 第 12 项可开关；与端口跳跃互斥）
流量统计默认开（本地 clash_api + 采样守护，跨重启累计，纯本地不上报；--stats false 可关，sb -t 查看）
守护进程 sb-agent（Go，订阅/分流/watcher/统计/隧道自愈单进程，服务压到 sing-box+cloudflared+sb-agent 三个；临时域名 NXDOMAIN 自动重启隧道换域名）：
  二进制放脚本同目录（sb-agent 或 sb-agent-linux-amd64/arm64）、--agent-bin <路径> 或 --agent-url <URL，{arch} 占位符>；
  无二进制时订阅/统计/Argo 分流报错退出（必需组件）。临时隧道 ws 与订阅共用同一域名
二进制下载（sing-box/cloudflared/sb-agent）GitHub 直连失败自动试镜像前缀（默认 https://gh-proxy.com/，SB_GH_MIRROR 可覆盖、设空/none/off 禁用）
协议字母：a=全选 b=xtls-reality c=hysteria2 d=tuic e=vless-ws-tls f=anytls-reality g=naive h=snell
`, scriptVersion, a.prog, a.prog, a.prog, a.prog, a.prog, a.configDir, a.configDir)
}

// parseArgs 返回 (cmd, statsAction)
func (a *app) parseArgs(args []string) (string, string) {
	a.protocols = defaultProtocols()
	if len(args) > 0 && args[0] == "--cdn-list" {
		a.listCDN()
		os.Exit(0)
	}
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
		a.printUsage()
		os.Exit(0)
	}
	cmd := "menu"
	rest := args
	if len(args) > 0 {
		cmd = args[0]
		rest = args[1:]
	}
	switch cmd {
	case "-l":
		cmd = "fast"
	case "-n":
		cmd = "nodes"
	case "-d":
		cmd = "change"
	case "-r":
		cmd = "protocols"
	case "-s":
		cmd = "toggle-singbox"
	case "-a":
		cmd = "toggle-argo"
	case "-t":
		cmd = "stats"
	case "-v":
		cmd = "update"
	case "-u":
		cmd = "uninstall"
	}
	statsAction := ""
	if cmd == "stats" && len(rest) > 0 && rest[0] == "reset" {
		statsAction = "reset"
		rest = rest[1:]
	}
	if cmd == "install" || cmd == "generate-config" || cmd == "fast" {
		fresh := false
		for _, x := range rest {
			if x == "--fresh" {
				fresh = true
			}
		}
		if fresh {
			a.ports, a.nodeName = "", ""
			a.nodeManual, a.nodeForceAuto, a.nodeLegacy = false, true, false
			a.clientTemplate, a.agentURL, a.subscribeToken = "", "", ""
			a.subscribeArgo, a.dynamicSub, a.stats, a.statsSecret = "true", "false", "true", ""
			a.hy2Realm, a.hy2RealmID = "false", ""
			a.argo, a.argoDomain, a.argoAuth = "true", "", ""
		} else {
			a.loadLastArgs()
		}
	}
	need := func(i int) string {
		if i+1 < len(rest) {
			return rest[i+1]
		}
		return ""
	}
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		switch {
		case arg == "--port" || strings.HasPrefix(arg, "--port=") ||
			arg == "--dual-443" || strings.HasPrefix(arg, "--dual-443=") ||
			arg == "--port-layout" || strings.HasPrefix(arg, "--port-layout="):
			a.errf("旧端口参数 %s 已移除：端口默认 CF443系，手动指定请用 --ports（与协议顺序对齐，空位=默认）", arg)
			os.Exit(1)
		case arg == "--ports":
			a.ports, a.cliPortsSet = need(i), true
			i++
		case arg == "--protocol" || arg == "--protocols":
			a.protocols, a.cliProtosSet = need(i), true
			i++
		case arg == "--non-interactive":
			a.nonInteractive = true
		case arg == "--sni":
			a.sni = need(i)
			i++
		case arg == "--vless-domain":
			a.vlessDomain = need(i)
			i++
		case arg == "--server-ip":
			a.serverIPOver, a.serverIP = need(i), need(i)
			i++
		case arg == "--hy2-hopping":
			a.hy2Hopping = need(i)
			i++
		case arg == "--fresh":
		case arg == "--port-map":
			a.portMap = need(i)
			i++
		case arg == "--hy2-obfs":
			a.hy2Obfs = need(i)
			i++
		case arg == "--hy2-up":
			a.hy2Up = need(i)
			i++
		case arg == "--hy2-down":
			a.hy2Down = need(i)
			i++
		case arg == "--hy2-realm":
			v := need(i)
			switch {
			case v == "true" || v == "false":
				a.hy2Realm = v
			case strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://"):
				a.hy2Realm, a.hy2RealmURL = "true", v
			default:
				a.errf("--hy2-realm 只支持 true|false 或 realm server URL，当前：%s", v)
				os.Exit(1)
			}
			i++
		case arg == "--hy2-realm-url":
			a.hy2RealmURL = need(i)
			i++
		case arg == "--hy2-realm-token":
			a.hy2RealmToken = need(i)
			i++
		case arg == "--hy2-realm-id":
			a.hy2RealmID = need(i)
			i++
		case arg == "--hy2-realm-stun":
			a.hy2RealmSTUN = need(i)
			i++
		case arg == "--cdn":
			a.cdn = need(i)
			i++
		case arg == "--cdn-port":
			a.cdnPort = need(i)
			i++
		case arg == "--cdn-list":
			a.listCDN()
			os.Exit(0)
		case arg == "--argo":
			if v := need(i); v == "true" || v == "false" {
				a.argo = v
				i++
			} else {
				a.argo = "true"
			}
		case arg == "--argo=true" || arg == "--argo=false":
			a.argo = strings.TrimPrefix(arg, "--argo=")
		case arg == "--no-argo":
			a.argo = "false"
		case arg == "--argo-temp":
			a.argo, a.argoDomain, a.argoAuth = "true", "", ""
		case arg == "--argo-domain":
			a.argoDomain = need(i)
			i++
		case arg == "--argo-auth":
			a.argoAuth = need(i)
			i++
		case arg == "--uuid":
			a.uuidOverride = need(i)
			i++
		case arg == "--subscribe":
			a.subscribe = need(i)
			i++
		case arg == "--stats":
			v := need(i)
			if v != "true" && v != "false" {
				a.errf("--stats 只支持 true|false，当前：%s", v)
				os.Exit(1)
			}
			a.stats = v
			i++
		case arg == "--subscribe-argo":
			v := need(i)
			if v != "true" && v != "false" {
				a.errf("--subscribe-argo 只支持 true|false，当前：%s", v)
				os.Exit(1)
			}
			a.subscribeArgo = v
			i++
		case arg == "--dynamic-sub":
			v := need(i)
			if v != "true" && v != "false" {
				a.errf("--dynamic-sub 只支持 true|false，当前：%s", v)
				os.Exit(1)
			}
			a.dynamicSub = v
			i++
		case arg == "--agent-bin":
			a.agentBinFlag = need(i)
			i++
		case arg == "--agent-url":
			if need(i) == "-" {
				a.agentURL = ""
			} else {
				a.agentURL = need(i)
			}
			i++
		case arg == "--client-template":
			if v := need(i); v == "-" || v == "default" {
				a.clientTemplate = ""
			} else {
				a.clientTemplate = v
			}
			i++
		case arg == "--node-name":
			if v := need(i); v == "-" || v == "auto" {
				a.nodeName, a.nodeManual, a.nodeForceAuto, a.nodeLegacy = "", false, true, false
			} else {
				a.nodeName, a.nodeManual, a.nodeForceAuto, a.nodeLegacy = v, true, false, false
			}
			i++
		case arg == "--force-config":
			a.forceConfig = true
		case arg == "-f" || arg == "--config-file":
			a.errf("-f 配置文件安装方式已移除，请用主菜单、setup 向导或命令行参数")
			os.Exit(1)
		case arg == "-h" || arg == "--help":
			a.printUsage()
			os.Exit(0)
		default:
			a.warnf("未知参数：%s", arg)
		}
	}
	return cmd, statsAction
}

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
	for _, d := range []string{"conf", "sub", "cert", "log"} {
		os.MkdirAll(filepath.Join(a.configDir, d), 0o755)
	}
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
	os.Remove(filepath.Join(a.configDir, "sb.sh"))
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
	lastArgs := filepath.Join(a.configDir, "conf/last-args.conf")
	if _, err := os.Stat(lastArgs); err == nil {
		save := a.loadMigrate
		a.loadMigrate = false
		a.loadLastArgsFile(lastArgs)
		a.loadMigrate = save
		a.deriveStateFromConfig()
		a.println("")
		if a.argo == "true" && a.subscribeArgo == "true" && a.subscribeToken != "" {
			subDomain := ""
			if strings.Contains(a.argoAuth, "TunnelSecret") {
				subDomain = a.argoDomain
			} else if vArgoToken(a.argoAuth) {
				// Token 模式订阅固定域名（v6.33 起）；bash 旧版此处读 .argo-domain，
				// 现按订阅固定语义取 ARGO_DOMAIN
				subDomain = a.argoDomain
			} else {
				b, _ := os.ReadFile(filepath.Join(a.configDir, ".argo-domain"))
				subDomain = strings.TrimSpace(string(b))
			}
			if subDomain != "" {
				a.println("订阅链接（经 Argo 隧道，含全部凭据，勿外传）：")
				a.printf("  订阅（单链接自动分格式：sing-box 客户端得 JSON，Throne 等得 base64）：https://%s/%s/sub\n", subDomain, a.subscribeToken)
				a.println("  手动指定格式（兜底）：在上面链接后加 ?format=txt|sing-box（txt=明文，sing-box=完整 JSON 配置）")
				if a.dynamicSub == "true" {
					a.println("  动态订阅：开（用域名/IPv4/IPv6 访问订阅，直连节点地址换成该 Host，ws 不变）")
				} else {
					a.println("  动态订阅：关（--dynamic-sub true 或 sb -d 第 13 项开启）")
				}
			} else {
				a.printf("订阅链接：临时隧道域名还没拿到（守护会自动回填 client-info），稍后 sb -n 再看，或看隧道日志（Alpine: tail %s/log/argo.log）\n", a.configDir)
			}
		} else if a.argo == "true" {
			a.println("订阅链接：已关闭（sb -d 第 10 项可开启）")
		} else {
			a.println("订阅链接：无（Argo 未开启；sb -d 开启 Argo 后自动带上）")
		}
	}
	return 0
}

func (a *app) regenerateAndRestart() {
	a.checkRoot()
	a.detectOS()
	a.detectArch()
	a.generateConfig()
	a.startService()
	a.setupArgo()
	a.setupStatsService()
	a.installSbShortcut()
	a.showNodes()
}

var argoGuideCDN bool

func (a *app) argoGuideSelect(allowCDN bool) bool {
	def := "3"
	argoGuideCDN = false
	switch {
	case a.argo == "false" && a.cdn == "":
		def = "4"
	case a.cdn != "" && allowCDN:
		def = "5"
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
	if allowCDN {
		a.println("  5. CDN 优选（要自己的 CF 域名 + Origin Rule，不用 Argo）")
	}
	validator := func(s string) bool { return s >= "1" && s <= "4" && len(s) == 1 }
	if allowCDN {
		validator = func(s string) bool { return s >= "1" && s <= "5" && len(s) == 1 }
	}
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
		a.argo, a.argoDomain, a.argoAuth = "true", "", ""
	case "4":
		a.argo = "false"
	case "5":
		argoGuideCDN = true
	}
	return true
}

func (a *app) changeParams() int {
	if !a.requireInstalled() {
		return 1
	}
	if _, e1 := os.Stat(filepath.Join(a.configDir, "conf/last-args.conf")); e1 != nil {
		if _, e2 := os.Stat(a.configFile()); e2 != nil {
			a.printf("找不到现有安装（%s），无法改参数；请重跑 install。\n", a.configFile())
			return 1
		}
	}
	a.loadLastArgs()
	if a.argo == "" {
		a.argo = "true"
	}
	argoLabel := "关"
	if a.argo == "true" && a.argoAuth != "" {
		if strings.Contains(a.argoAuth, `"TunnelSecret"`) {
			argoLabel = "固定隧道 Json " + a.argoDomain
		} else {
			argoLabel = "固定隧道 Token " + a.argoDomain + "（订阅固定、ws 临时）"
		}
	}
	if a.argo == "true" && a.argoAuth == "" {
		argoLabel = "临时隧道（默认）"
	}
	a.println("=== 修改参数（当前生效值，改完重新生成，凭证不变）===")
	a.printf(" 1. 端口            当前: %s\n", a.portsLabel())
	a.printf(" 2. SNI             当前: %s\n", strOr(a.sni, "www.microsoft.com"))
	nodeLabel := a.nodeName
	if nodeLabel == "" {
		nodeLabel = "sing-box（旧默认，重新生成时自动生成国旗+主机名）"
	}
	a.printf(" 3. 节点名          当前: %s\n", nodeLabel)
	cdnLabel := strOr(a.cdn, "关")
	if a.vlessDomain != "" {
		cdnLabel += "（域名 " + a.vlessDomain + "）"
	}
	a.printf(" 4. CDN 优选        当前: %s\n", cdnLabel)
	a.printf(" 5. Argo 隧道       当前: %s\n", argoLabel)
	a.printf(" 6. Hy2 混淆        当前: %s\n", strOr(a.hy2Obfs, "gecko"))
	a.printf(" 7. 服务器 IP       当前: %s（输入 - 恢复自动）\n", strOr(a.serverIP, "自动探测"))
	a.printf(" 8. 生成订阅文件    当前: %s\n", strOr(a.subscribe, "true"))
	a.printf(" 9. 客户端模板      当前: %s\n", strOr(a.clientTemplate, "默认（Maxrxf/client_template）"))
	subArgoLabel := "关"
	if a.subscribeArgo == "true" {
		subArgoLabel = "开"
	}
	a.printf(" 10. 订阅 Argo 访问 当前: %s（随 Argo 隧道对外，可重置 token）\n", subArgoLabel)
	if a.hy2Realm == "true" {
		a.printf(" 12. Hy2 Realm 打洞 当前: 开（%s）（无公网入口/NAT 机器用，与端口跳跃互斥）\n", a.hy2RealmURL)
	} else {
		a.println(" 12. Hy2 Realm 打洞 当前: 关（无公网入口/NAT 机器用，与端口跳跃互斥）")
	}
	statsLabel := "关"
	if a.stats == "true" {
		statsLabel = "开"
	}
	a.printf(" 11. 流量统计      当前: %s（本地统计，sb -t 查看）\n", statsLabel)
	dynLabel := "关"
	if a.dynamicSub == "true" {
		dynLabel = "开"
	}
	a.printf(" 13. 动态订阅      当前: %s（按 Host 渲染直连节点地址，适合多 IP/域名）\n", dynLabel)
	a.println(" 0. 返回")
	if !a.askInput("请选择要改的编号: ", "0", nil) {
		return 0
	}
	switch inputVal {
	case "0":
		return 0
	case "1":
		a.println(" 1. 恢复 CF443系默认（xtls/hy2 443、tuic/anytls 8443、ws 2096、naive 2083、snell 2053）")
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
		if !a.askInput(fmt.Sprintf("SNI [%s]: ", strOr(a.sni, "www.microsoft.com")), strOr(a.sni, "www.microsoft.com"), vNonempty) {
			return 0
		}
		a.sni = inputVal
	case "3":
		nodeDef := strOr(a.nodeName, "-")
		if !a.askInput(fmt.Sprintf("节点名主机名部分，国旗固定（输入 - 或 auto 恢复主机名）[%s]: ", nodeDef), nodeDef, vNonempty) {
			return 0
		}
		if inputVal == "-" || inputVal == "auto" {
			a.nodeName, a.nodeManual, a.nodeForceAuto, a.nodeLegacy = "", false, true, false
		} else {
			a.nodeName, a.nodeManual, a.nodeForceAuto, a.nodeLegacy = inputVal, true, false, false
		}
	case "4":
		a.println(" 0. 关闭 CDN  1. 开启/更换优选")
		if !a.askInput("选择: ", "1", v01) {
			return 0
		}
		if inputVal == "0" {
			a.cdn, a.cdnHost = "", ""
		} else {
			a.listCDN()
			if !a.askInput(fmt.Sprintf("优选序号 1-%d 或域名/IP[:端口] [%s]: ", len(cdnDomains), strOr(a.cdn, "1")), strOr(a.cdn, "1"), vNonempty) {
				return 0
			}
			a.cdn = inputVal
			if !a.askInput(fmt.Sprintf("你的 Cloudflare 域名（必填）[%s]: ", a.vlessDomain), a.vlessDomain, vDomain) {
				return 0
			}
			a.vlessDomain = inputVal
		}
	case "5":
		if !a.argoGuideSelect(false) {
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
		if !a.askInput(fmt.Sprintf("生成订阅 true/false [%s]: ", strOr(a.subscribe, "true")), strOr(a.subscribe, "true"), vNonempty) {
			return 0
		}
		if inputVal != "true" && inputVal != "false" {
			a.println("只能填 true 或 false")
			return 1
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
			if !a.askInput(fmt.Sprintf("realm server URL [%s]: ", a.hy2RealmURL), a.hy2RealmURL, vNonempty) {
				return 0
			}
			a.hy2RealmURL = inputVal
			if !a.askInput(fmt.Sprintf("realm token [%s]: ", a.hy2RealmToken), a.hy2RealmToken, vNonempty) {
				return 0
			}
			a.hy2RealmToken = inputVal
			if !a.askInput(fmt.Sprintf("realm_id（回车用 UUID）[%s]: ", a.hy2RealmID), a.hy2RealmID, nil) {
				return 0
			}
			a.hy2RealmID = inputVal
		}
	case "11":
		a.println(" 1. 开启流量统计 2. 关闭 3. 重置统计基线（不清配置，只清累计）")
		if !a.askInput("选择 [1]: ", "1", v123) {
			return 0
		}
		switch inputVal {
		case "1":
			a.stats = "true"
		case "2":
			a.stats = "false"
		case "3":
			return a.showStats("reset")
		}
	case "13":
		a.println(" 1. 开启动态订阅 2. 关闭")
		if !a.askInput("选择 [1]: ", "1", v12) {
			return 0
		}
		if inputVal == "1" {
			a.dynamicSub = "true"
		} else {
			a.dynamicSub = "false"
		}
	case "10":
		a.println(" 1. 开启订阅 Argo 访问 2. 关闭 3. 重置订阅 token（旧链接立即失效）")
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
	default:
		a.println("无效编号")
		return 1
	}
	a.regenerateAndRestart()
	return 0
}

func (a *app) changeProtocols() int {
	if !a.requireInstalled() {
		return 1
	}
	if _, e1 := os.Stat(filepath.Join(a.configDir, "conf/last-args.conf")); e1 != nil {
		if _, e2 := os.Stat(a.configFile()); e2 != nil {
			a.printf("找不到现有安装（%s），无法增删协议；请重跑 install。\n", a.configFile())
			return 1
		}
	}
	a.loadLastArgs()
	cur := strOr(a.protocols, defaultProtocols())
	a.println("=== 增加 / 删除协议 ===")
	a.printf("当前协议：%s（字母 %s）\n", cur, protocolsToLetters(cur))
	for i, p := range protoNames {
		a.printf("  %s. %s\n", protoLetters[i], p)
	}
	a.println("  a. 全部")
	if !a.askInput("输入新的字母组合（如 bcd，回车保持不变）: ", protocolsToLetters(cur), func(s string) bool {
		_, ok := lettersToProtocols(s)
		return ok
	}) {
		return 0
	}
	newProtos, _ := lettersToProtocols(inputVal)
	if a.argo == "" {
		a.argo = "true"
	}
	if strings.Contains(","+newProtos+",", ",vless-ws-tls,") && a.cdn == "" && a.argo != "true" {
		if !a.askInput("vless-ws-tls 需要 CDN 或 Argo 才能用，开启 Argo 临时隧道吗 [Y/n]: ", "y", vYN) {
			return 0
		}
		if inputVal == "Y" || inputVal == "y" {
			a.argo, a.argoDomain, a.argoAuth = "true", "", ""
		} else if newProtos == "vless-ws-tls" {
			a.println("只选 vless-ws-tls 又不开 CDN/Argo 没法生成，已取消。")
			return 1
		} else {
			a.println("注意：vless-ws-tls 将被跳过（不开 CDN/Argo 时不生成）。")
		}
	}
	a.protocols = newProtos
	if a.portMap != "" {
		a.warnf("协议子集变了，原 --port-map 对齐失效，已清除（NAT 映射请重跑 port-map 工具）")
		a.portMap = ""
	}
	a.regenerateAndRestart()
	return 0
}

func (a *app) toggleService(svc, label string) int {
	a.checkRoot()
	a.detectOS()
	if svc == "argo" {
		if a.isAlpine() {
			var names []string
			for _, n := range []string{"argo", "argo-ws"} {
				if a.serviceConfigured(n) {
					names = append(names, n)
				}
			}
			if len(names) == 0 {
				a.println("Argo 还没有配置，请先用 sb -d 开启 Argo（或重跑 install，默认开临时隧道）。")
				return 1
			}
			anyActive := false
			for _, n := range names {
				if a.manualRunning(n) {
					anyActive = true
				}
			}
			if anyActive {
				for _, n := range names {
					a.manualStop(n, n)
				}
				a.println("Argo 已停止（sb-agent 保持运行，统计/本地订阅不受影响）")
			} else {
				if a.serviceConfigured("agent") {
					a.manualStart("agent", "sb-agent 守护进程")
				}
				for _, n := range names {
					a.manualStart(n, n)
				}
				a.println("Argo 已启动")
			}
			return 0
		}
		var units []string
		for _, u := range []string{"argo", "argo-ws"} {
			if _, err := os.Stat(filepath.Join(a.systemdDir, u+".service")); err == nil {
				units = append(units, u)
			}
		}
		if len(units) == 0 {
			a.println("Argo 还没有配置，请先用 sb -d 开启 Argo。")
			return 1
		}
		anyActive := false
		for _, u := range units {
			if a.serviceActive(u) {
				anyActive = true
			}
		}
		if anyActive {
			for _, u := range units {
				if !cmdOK("systemctl", "disable", "--now", u) {
					cmdOK("systemctl", "stop", u)
				}
			}
			a.println("Argo 已停止（sb-agent 保持运行，统计/本地订阅不受影响）")
		} else {
			if _, err := os.Stat(filepath.Join(a.systemdDir, "sing-box-agent.service")); err == nil {
				if !cmdOK("systemctl", "enable", "--now", "sing-box-agent") {
					cmdOK("systemctl", "start", "sing-box-agent")
				}
			}
			for _, u := range units {
				if !cmdOK("systemctl", "enable", "--now", u) {
					cmdOK("systemctl", "start", u)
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
		if !cmdOK("systemctl", "disable", "--now", svc) {
			cmdOK("systemctl", "stop", svc)
		}
		a.printf("%s 已停止\n", label)
	} else {
		if !cmdOK("systemctl", "enable", "--now", svc) {
			cmdOK("systemctl", "start", svc)
		}
		if a.serviceActive(svc) {
			a.printf("%s 已启动\n", label)
		} else {
			a.printf("%s 启动失败，看日志：journalctl -u %s -n 50\n", label, svc)
			return 1
		}
	}
	return 0
}

func (a *app) fastInstall() {
	if _, err := os.Stat(filepath.Join(a.configDir, "conf/last-args.conf")); err == nil {
		a.loadLastArgs()
	}
	a.println("极速安装：全选 7 协议 + CF443系端口 + Argo（默认临时隧道，WS 靠它连通），其余全用默认值。")
	a.protocols = defaultProtocols()
	a.ports, a.portMap = "", ""
	a.cdn, a.cdnHost = "", ""
	if a.argo == "false" {
		a.println("参数记忆里 Argo 是关的，极速安装沿用关闭（ws 将被跳过；想开用 sb -d 或重跑 install --argo true）。")
	} else if a.argoAuth != "" {
		a.argo = "true"
		a.printf("沿用已配置的 Argo 固定隧道（%s），不换临时隧道。\n", a.argoDomain)
	} else {
		a.argo, a.argoDomain, a.argoAuth = "true", "", ""
	}
	a.subscribe, a.subscribeArgo, a.dynamicSub, a.stats, a.hy2Realm = "true", "true", "false", "true", "false"
	a.nodeName, a.nodeManual, a.nodeForceAuto, a.nodeLegacy = "", false, true, false
	a.doInstall()
}

func (a *app) customInstall() {
	if _, err := os.Stat(filepath.Join(a.configDir, "conf/last-args.conf")); err == nil {
		a.loadLastArgs()
	}
	step := 0
	a.println("=== 自定义安装（回车用默认值，输入错误可重试）===")
	step++
	a.println("")
	a.printf("[步骤 %d] 选择协议（字母多选，如 bcd；a=全选）\n", step)
	for i, p := range protoNames {
		a.printf("  %s. %s\n", protoLetters[i], p)
	}
	defLetters := protocolsToLetters(strOr(a.protocols, defaultProtocols()))
	if !a.askInput(fmt.Sprintf("请选择 [%s]: ", defLetters), defLetters, func(s string) bool {
		_, ok := lettersToProtocols(s)
		return ok
	}) {
		return
	}
	a.protocols, _ = lettersToProtocols(inputVal)
	hasWS := strings.Contains(","+a.protocols+",", ",vless-ws-tls,")
	step++
	a.println("")
	a.printf("[步骤 %d] 端口\n", step)
	a.println("  1. CF443系默认（xtls/hy2 443、tuic/anytls 8443、ws 2096、naive 2083、snell 2053）")
	a.println("  2. 手动指定（逗号分隔，与协议顺序对齐，空位=默认）")
	defChoice, curPorts := "1", ""
	if a.ports != "" {
		defChoice = "2"
		if a.savedProtocols != "" && a.savedProtocols != a.protocols {
			curPorts = remapPortsFor(a.savedProtocols, a.ports, a.protocols)
		} else {
			curPorts = a.ports
		}
	}
	if !a.askInput(fmt.Sprintf("请选择 [%s]: ", defChoice), defChoice, v12) {
		return
	}
	if inputVal == "1" {
		a.ports = ""
	} else {
		a.printf("协议顺序：%s\n", a.protocols)
		hint := ""
		if curPorts != "" {
			hint = " [" + curPorts + "]"
		}
		protos := a.protocols
		if !a.askInput(fmt.Sprintf("端口列表（如 443,443,8443，空位=默认）%s: ", hint), curPorts, func(s string) bool {
			return portsListValid(s, protos)
		}) {
			return
		}
		a.ports = strings.ReplaceAll(inputVal, " ", "")
		a.cliPortsSet = true
		a.savedProtocols = a.protocols
	}
	step++
	a.println("")
	a.printf("[步骤 %d] Argo 隧道（ws 回源 + 订阅对外访问；有域名建议固定隧道）\n", step)
	for {
		if hasWS {
			if !a.argoGuideSelect(true) {
				return
			}
		} else {
			a.println("（未选 vless-ws-tls，Argo 只给订阅对外访问用）")
			if !a.argoGuideSelect(false) {
				return
			}
		}
		if argoGuideCDN {
			a.argo = "false"
			if !a.askInput("你的 Cloudflare 域名（必填，橙色云朵 + SSL Full）: ", a.vlessDomain, vDomain) {
				return
			}
			a.vlessDomain = inputVal
			a.listCDN()
			if !a.askInput(fmt.Sprintf("优选序号 1-%d 或域名/IP[:端口] [%s]: ", len(cdnDomains), strOr(a.cdn, "1")), strOr(a.cdn, "1"), vNonempty) {
				return
			}
			a.cdn = inputVal
			break
		}
		a.cdn = ""
		if a.argo != "true" && a.protocols == "vless-ws-tls" {
			a.println("只选了 vless-ws-tls，关闭 Argo 没法装，请重新选。")
			continue
		}
		break
	}
	step++
	a.println("")
	a.printf("[步骤 %d] NAT/LXC 端口映射（普通 VPS 回车跳过）\n", step)
	defNat := "n"
	if a.portMap != "" {
		defNat = "y"
	}
	if !a.askInput("宿主机是端口映射的吗 [y/N]: ", defNat, vYN) {
		return
	}
	if inputVal == "y" || inputVal == "Y" {
		if !a.askInput("外网映射起始端口: ", "", vPort) {
			return
		}
		extBase, _ := strconv.Atoi(inputVal)
		seq := 0
		seen := map[int]string{}
		var maps []string
		for _, proto := range strings.Split(a.protocols, ",") {
			if proto == "vless-ws-tls" {
				maps = append(maps, "")
			} else if v, ok := seen[protoCFPorts[protoIndex(proto)]]; ok {
				maps = append(maps, v)
			} else {
				ext := strconv.Itoa(extBase + seq)
				seq++
				seen[protoCFPorts[protoIndex(proto)]] = ext
				maps = append(maps, ext)
			}
		}
		a.portMap = strings.Join(maps, ",")
		a.printf("映射列表：%s（与协议顺序对齐，共用内网端口共用外网端口、ws 不占位；逐项微调可用 port-map 工具）\n", a.portMap)
	} else {
		a.portMap = ""
	}
	if strings.Contains(","+a.protocols+",", ",hysteria2,") {
		step++
		a.println("")
		a.printf("[步骤 %d] Hy2 Realm 打洞（无公网入口/NAT 机器用，有公网入口回车跳过）\n", step)
		defRealm := "n"
		if a.hy2Realm == "true" {
			defRealm = "y"
		}
		if !a.askInput("启用 Realm 吗 [y/N]: ", defRealm, vYN) {
			return
		}
		if inputVal == "y" || inputVal == "Y" {
			a.hy2Realm, a.hy2Hopping = "true", ""
			if !a.askInput(fmt.Sprintf("realm server URL [%s]: ", a.hy2RealmURL), a.hy2RealmURL, vNonempty) {
				return
			}
			a.hy2RealmURL = inputVal
			if !a.askInput(fmt.Sprintf("realm token [%s]: ", a.hy2RealmToken), a.hy2RealmToken, vNonempty) {
				return
			}
			a.hy2RealmToken = inputVal
		} else {
			a.hy2Realm = "false"
		}
	}
	step++
	a.println("")
	a.printf("[步骤 %d] 节点名与 SNI\n", step)
	nodeDef := a.nodeName
	if nodeDef == "" {
		nodeDef = a.autoNodeName()
	}
	if !a.askInput(fmt.Sprintf("节点名主机名部分，国旗固定（回车用主机名）[%s]: ", nodeDef), nodeDef, vNonempty) {
		return
	}
	a.nodeName, a.nodeManual, a.nodeForceAuto, a.nodeLegacy = inputVal, true, false, false
	if !a.askInput(fmt.Sprintf("SNI [%s]: ", strOr(a.sni, "www.microsoft.com")), strOr(a.sni, "www.microsoft.com"), vNonempty) {
		return
	}
	a.sni = inputVal
	a.println("")
	a.println("=== 汇总确认 ===")
	a.printf("协议：%s\n", a.protocols)
	a.printf("端口：%s\n", a.portsLabel())
	a.validateProtocols(a.protocols)
	a.portsArr = nil
	if a.ports != "" {
		a.portsArr = strings.Split(a.ports, ",")
	}
	a.prepareEffectivePorts()
	var mapArr2 []string
	if a.portMap != "" {
		mapArr2 = strings.Split(a.portMap, ",")
	}
	for j, p2 := range strings.Split(a.protocols, ",") {
		lp := a.effPorts[j]
		if j < len(mapArr2) && mapArr2[j] != "" {
			a.printf("  %s 内网 %d -> 外网 %s\n", p2, lp, mapArr2[j])
		} else {
			a.printf("  %s 端口 %d\n", p2, lp)
		}
	}
	if a.argo == "true" && a.argoAuth == "" {
		a.println("Argo：临时隧道（默认开启）")
	}
	if a.argo == "true" && a.argoAuth != "" {
		if strings.Contains(a.argoAuth, `"TunnelSecret"`) {
			a.printf("Argo：固定隧道 Json %s（ws+订阅共用固定域名）\n", a.argoDomain)
		} else {
			a.printf("Argo：固定隧道 Token %s（订阅固定、ws 临时；面板 ingress 需指 127.0.0.1:%d）\n", a.argoDomain, agentPort)
		}
	}
	if a.argo != "true" {
		a.println("Argo：关（ws 与订阅无隧道，sb -d 可开启）")
	}
	if a.cdn != "" {
		a.printf("CDN 优选：%s（域名 %s，需 Origin Rule 回源到 WS 端口）\n", a.cdn, a.vlessDomain)
	}
	if a.argo == "true" && a.subscribeArgo == "true" {
		a.println("订阅：经 Argo 隧道对外（独立 token 链接，装完在节点信息里看）")
	} else {
		a.println("订阅：无外部链接（Argo 未开或订阅 Argo 已关，本地文件仍生成）")
	}
	if a.hy2Realm == "true" {
		a.printf("Hy2 Realm：开（%s，与端口跳跃互斥）\n", a.hy2RealmURL)
	}
	a.printf("节点名：%s，SNI：%s\n", a.nodeName, a.sni)
	if !a.askInput("确认安装吗 [Y/n]: ", "y", vYN) {
		return
	}
	if inputVal != "y" && inputVal != "Y" {
		a.println("已取消，未做任何改动。")
		return
	}
	a.doInstall()
}

func (a *app) portMapWizard() int {
	a.println("=== 端口映射设置（NAT/LXC 主机用）===")
	a.printf("可选协议：%s\n", strings.Join(protoNames, ", "))
	protoInput, ok := a.readLine("要装哪些协议（逗号分隔，回车=全选 7 个）: ")
	if !ok {
		return 1
	}
	var protos []string
	if protoInput == "" {
		protos = append(protos, protoNames...)
	} else {
		for _, raw := range strings.Split(protoInput, ",") {
			norm := normalizeProtocol(strings.ReplaceAll(raw, " ", ""))
			if !isSupported(norm) {
				a.errf("不支持的协议：%s（只留：xtls-reality / hysteria2 / tuic / vless-ws-tls / anytls-reality / naive / snell）", raw)
				return 1
			}
			for _, p := range protos {
				if p == norm {
					a.errf("协议重复：%s", norm)
					return 1
				}
			}
			protos = append(protos, norm)
		}
	}
	a.println("内网监听端口：1. CF443系默认（xtls/hy2 443、tuic/anytls 8443、ws 2096、naive 2083、snell 2053）")
	a.println("              2. 手动指定（逗号分隔，与协议顺序对齐，空位=默认）")
	layoutInput, _ := a.readLine("请选择 [1]: ")
	if layoutInput == "" {
		layoutInput = "1"
	}
	manualPorts := ""
	switch layoutInput {
	case "1":
	case "2":
		protoStr := strings.Join(protos, ",")
		if !a.askInput("端口列表（如 443,443,8443，空位=默认）: ", "", func(s string) bool {
			return portsListValid(s, protoStr)
		}) {
			return 1
		}
		manualPorts = strings.ReplaceAll(inputVal, " ", "")
	default:
		a.errf("只能选 1（CF443系默认）或 2（手动指定）")
		return 1
	}
	var manualArr []string
	if manualPorts != "" {
		manualArr = strings.Split(manualPorts, ",")
	}
	var internals []string
	for i, proto := range protos {
		if i < len(manualArr) && manualArr[i] != "" {
			internals = append(internals, manualArr[i])
		} else {
			internals = append(internals, strconv.Itoa(protoCFPorts[protoIndex(proto)]))
		}
	}
	extBase, _ := a.readLine("外网映射起始端口（宿主机分给你的起始端口，直接回车=逐项填写）: ")
	var maps []string
	seen := map[string]string{}
	seq := 0
	for idx, proto := range protos {
		internal := internals[idx]
		if proto == "vless-ws-tls" {
			a.printf("%s 走 CDN/Argo，不占 NAT 映射位（空位）\n", proto)
			maps = append(maps, "")
		} else if v, ok := seen[internal]; ok {
			a.printf("%s 内网 %s 与前面协议共用，外网端口同为 %s\n", proto, internal, strOr(v, "同号"))
			maps = append(maps, v)
		} else {
			var external string
			if extBase != "" {
				base, _ := strconv.Atoi(extBase)
				external = strconv.Itoa(base + seq)
				seq++
				ans, _ := a.readLine(fmt.Sprintf("%s 内网 %s -> 外网 [%s]（回车确认，输入数字改，输入 - 跳过映射）: ", proto, internal, external))
				if ans == "-" {
					external = ""
				} else if ans != "" {
					external = ans
				}
			} else {
				external, _ = a.readLine(fmt.Sprintf("%s 内网 %s -> 外网端口（回车=同号）: ", proto, internal))
			}
			seen[internal] = external
			maps = append(maps, external)
		}
	}
	mapStr := strings.Join(maps, ",")
	protoStr := strings.Join(protos, ",")
	layoutFlag := ""
	if manualPorts != "" {
		layoutFlag = " --ports " + manualPorts
	}
	a.println("")
	a.println("生成配置命令：")
	a.printf("  bash %s generate-config --protocols %s%s --port-map %s\n", a.prog, protoStr, layoutFlag, mapStr)
	a.println("安装命令：")
	a.printf("  bash %s install --protocols %s%s --port-map %s\n", a.prog, protoStr, layoutFlag, mapStr)
	a.println("说明：内网监听端口不变，订阅链接使用外网端口；CDN/Argo 链接不受映射影响。")
	a.println("注意：--port-map 按上面的协议顺序对齐，共用内网端口的协议共用外网端口；之后改协议子集要重跑本工具，别直接套用旧映射。")
	return 0
}

func isTTY(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func (a *app) mainMenu() {
	for {
		if isTTY(os.Stdout) {
			fmt.Fprint(a.out, "\033[H\033[2J")
		}
		osPretty := strings.TrimSpace(cmdOut("uname", "-s"))
		if data, err := os.ReadFile("/etc/os-release"); err == nil {
			if m := regexp.MustCompile(`(?m)^PRETTY_NAME="([^"]+)"`).FindSubmatch(data); m != nil {
				osPretty = string(m[1])
			}
		}
		sbVer := a.installedVersion()
		sbState := "未安装"
		if a.isInstalled() {
			if a.serviceActive("sing-box") {
				sbState = "运行中"
			} else {
				sbState = "已安装，未运行"
			}
		}
		argoState := "未配置"
		if a.serviceActive("argo") || a.serviceActive("argo-ws") {
			argoState = "运行中"
		} else if _, err := os.Stat(filepath.Join(a.systemdDir, "argo.service")); err == nil || a.serviceConfigured("argo") || a.serviceConfigured("argo-ws") {
			argoState = "已配置，未运行"
		}
		virt := strings.TrimSpace(cmdOut("systemd-detect-virt"))
		if virt == "" {
			virt = "未知"
		}
		a.println("======================================================================================================================")
		a.println("")
		a.printf(" 版本: %s（基于 fscarmen/sing-box %s 修改，只保留七协议）\n", scriptVersion, fscarmenBase)
		a.println(" 系统信息:")
		a.printf("\t 操作系统: %s\n", osPretty)
		a.printf("\t 内核: %s\n", strings.TrimSpace(cmdOut("uname", "-r")))
		a.printf("\t 处理器架构: %s\n", strings.TrimSpace(cmdOut("uname", "-m")))
		a.printf("\t 虚拟化: %s\n", virt)
		verSuffix := ""
		if sbVer != "" {
			verSuffix = "（v" + sbVer + "）"
		}
		a.printf("\t Sing-box: %s%s\n", sbState, verSuffix)
		a.printf("\t Argo: %s\n", argoState)
		a.println("")
		a.println("======================================================================================================================")
		a.println("")
		a.hint(" 1. 极速安装（全选七协议 + CF443系端口 + Argo 临时隧道）(sb -l) ")
		a.hint(" 2. 自定义安装（分步向导） ")
		a.hint(" 3. 查看节点信息 (sb -n) ")
		a.hint(" 4. 修改参数 (sb -d) ")
		a.hint(" 5. 增加 / 删除协议 (sb -r) ")
		a.hint(" 6. 停止 / 启动 Sing-box (sb -s) ")
		a.hint(" 7. 停止 / 启动 Argo (sb -a) ")
		a.hint(" 8. 更新 Sing-box（尝试最新版含预发布，失败回退稳定版）(sb -v) ")
		a.hint(" 9. 流量统计 (sb -t) ")
		a.hint(" 10. 卸载 (sb -u) ")
		a.hint(" 0. 退出 ")
		choice, ok := a.readLine("\n 请选择: ")
		if !ok {
			a.println("")
			return
		}
		switch choice {
		case "1":
			a.fastInstall()
		case "2":
			a.customInstall()
		case "3":
			a.showNodes()
		case "4":
			a.changeParams()
		case "5":
			a.changeProtocols()
		case "6":
			if a.requireInstalled() {
				a.toggleService("sing-box", "Sing-box")
			}
		case "7":
			a.toggleService("argo", "Argo")
		case "8":
			a.doUpdate()
		case "9":
			a.showStats("")
		case "10":
			a.doUninstall()
		case "0":
			return
		default:
			a.println("请输入正确数字 [0-10]")
		}
		a.println("")
		if isTTY(os.Stdin) {
			if _, ok := a.readLine("按回车返回菜单..."); !ok {
				return
			}
		}
	}
}

func (a *app) doInstall() {
	a.checkRoot()
	if a.argo == "" {
		a.argo = "true"
	}
	a.detectOS()
	a.detectArch()
	a.installDeps()
	version := a.getLatestStable()
	a.infof("安装 sing-box 最新稳定版 v%s", version)
	if !a.installSingbox(version) {
		a.errf("sing-box v%s 安装失败，已中止（现有配置未改动）", version)
		os.Exit(1)
	}
	a.setupSystemd()
	a.optimizeSystem()
	needGen := false
	if _, err := os.Stat(a.configFile()); err != nil {
		needGen = true
	}
	if a.forceConfig || a.argo == "true" || a.nodeLegacy || a.nodeManual || a.nodeForceAuto {
		needGen = true
	}
	if a.stats == "true" {
		if data, err := os.ReadFile(a.configFile()); err != nil || !strings.Contains(string(data), `"clash_api"`) {
			needGen = true
		}
	}
	if needGen {
		a.generateConfig()
	} else {
		a.infof("已保留现有配置 %s（想重建可用 generate-config）", a.configFile())
		if err := runCmd(a.binPath, "check", "-c", a.configFile()); err != nil {
			os.Exit(1)
		}
		a.ensureSubscribeToken()
		a.resolveAgentMode()
		a.detectArgoType(strOr(a.protocols, defaultProtocols()))
	}
	a.startService()
	a.setupArgo()
	a.setupStatsService()
	a.installSbShortcut()
	a.logf("完成！客户端信息：%s/sub/subscription-info.txt（之后用 sb 进菜单，sb -n 看节点与订阅链接）", a.configDir)
	if a.argo == "true" && a.argoAuth == "" {
		a.println("Argo 临时隧道已默认开启（ws 与订阅靠它对外，域名重启会变、自动刷新）；不想开：重跑 install --argo false，或 sb -a 停、sb -d 关。")
	} else if a.argo != "true" {
		a.println("Argo 已关闭（沿用你的设置）；想开：sb -d 选 Argo，或重跑 install --argo true。")
	}
	if a.isAlpine() {
		fmt.Fprint(a.out, a.alpineNote())
	}
	a.showNodes()
}

func (a *app) doUpdate() int {
	a.checkRoot()
	a.detectOS()
	a.detectArch()
	stable := a.getLatestStable()
	latest := a.getLatestAny()
	if latest == "" {
		latest = stable
	}
	installed := a.installedVersion()
	if installed != "" && installed == latest {
		a.logf("sing-box 已是最新版 v%s，无需更新", installed)
	} else if installed != "" && versionCompare(installed, latest) >= 0 {
		a.logf("当前 sing-box v%s 不低于最新版 v%s，无需更新", installed, latest)
	} else {
		var bak string
		if data, err := os.ReadFile(a.binPath); err == nil {
			if f, err := os.CreateTemp("", "sing-box-bak-*"); err == nil {
				f.Write(data)
				f.Close()
				bak = f.Name()
			}
		}
		kind := "稳定版"
		if strings.Contains(latest, "-") {
			kind = "预发布版"
		}
		a.infof("尝试更新 sing-box 到最新%s v%s（当前 %s，最新稳定版 v%s）", kind, latest, strOr(installed, "未安装"), stable)
		if a.installSingbox(latest) {
			a.logf("sing-box 已更新到 v%s", a.installedVersion())
		} else if latest != stable {
			a.warnf("更新到 v%s 失败（下载/安装/验证任一步），自动回退最新稳定版 v%s", latest, stable)
			if a.installSingbox(stable) {
				a.logf("已回退到 sing-box 稳定版 v%s", a.installedVersion())
			} else {
				if bak != "" {
					if data, err := os.ReadFile(bak); err == nil && len(data) > 0 {
						os.WriteFile(a.binPath, data, 0o755)
						a.warnf("回退稳定版也失败，已恢复更新前的二进制 v%s", strOr(installed, "未知"))
					}
				}
				if bak != "" {
					os.Remove(bak)
				}
				a.errf("sing-box 更新失败且回退失败，请检查网络后重跑 sb -v")
				return 1
			}
		} else {
			if bak != "" {
				if data, err := os.ReadFile(bak); err == nil && len(data) > 0 {
					os.WriteFile(a.binPath, data, 0o755)
					a.warnf("已恢复更新前的二进制 v%s", strOr(installed, "未知"))
				}
			}
			if bak != "" {
				os.Remove(bak)
			}
			a.errf("sing-box 更新到 v%s 失败，请检查网络后重跑 sb -v", latest)
			return 1
		}
		if bak != "" {
			os.Remove(bak)
		}
	}
	cmdOK("systemctl", "daemon-reload")
	a.startService()
	if _, err := os.Stat(filepath.Join(a.configDir, "conf/last-args.conf")); err == nil {
		a.loadLastArgs()
		a.ensureSubscribeToken()
		a.resolveAgentMode()
		a.detectArgoType(strOr(a.protocols, defaultProtocols()))
		a.setupArgo()
		a.setupStatsService()
		if a.stats == "true" {
			if data, err := os.ReadFile(a.configFile()); err != nil || !strings.Contains(string(data), `"clash_api"`) {
				a.warnf("当前配置还没有流量统计段，重跑一次 generate-config 即可开启（凭证不变）")
			}
		}
	}
	a.installSbShortcut()
	return 0
}

func (a *app) doUninstall() {
	a.checkRoot()
	a.detectOS()
	ans, _ := a.readLine("确认卸载 sing-box？将完全清除配置、凭证和参数 [y/N] ")
	if ans != "y" && ans != "Y" {
		a.infof("已取消")
		os.Exit(0)
	}
	a.clearHoppingRedirect()
	if a.isAlpine() {
		for _, n := range []string{"argo-ws-temp-watch", "argo-sub-temp-watch", "argo", "argo-ws", "argo-subscribe", "subscribe", "stats", "agent", "sing-box"} {
			a.manualStop(n, n)
			a.openrcRemove(n)
		}
	}
	for _, u := range []string{"sing-box", "argo", "argo-temp-watch", "argo-ws-temp-watch", "argo-sub-temp-watch", "argo-ws", "argo-subscribe", "sing-box-subscribe", "sing-box-stats", "sing-box-agent"} {
		cmdOK("systemctl", "stop", u)
		cmdOK("systemctl", "disable", u)
	}
	switch a.pkg {
	case "deb":
		exec.Command("apt-get", "remove", "-y", "sing-box").Run()
	case "rpm":
		if exec.Command("dnf", "remove", "-y", "sing-box").Run() != nil {
			exec.Command("yum", "remove", "-y", "sing-box").Run()
		}
	default:
		os.Remove(a.binPath)
	}
	for _, u := range []string{"sing-box", "argo", "argo-temp-watch", "argo-ws-temp-watch", "argo-sub-temp-watch", "argo-ws", "argo-subscribe", "sing-box-subscribe", "sing-box-stats", "sing-box-agent"} {
		os.Remove(filepath.Join(a.systemdDir, u+".service"))
	}
	// 完全清除在下方 rm -rf configDir 一并完成（含旧清单文件）
	if data, err := os.ReadFile("/etc/local.d/sing-box.start"); err == nil && strings.Contains(string(data), "sing-box-manual-autostart") {
		os.Remove("/etc/local.d/sing-box.start")
	}
	a.removeSbShortcut()
	cmdOK("systemctl", "daemon-reload")
	os.RemoveAll(filepath.Join(a.systemdDir, "sing-box.service.d"))
	stateF := a.installStateFile()
	if data, err := os.ReadFile(stateF); err == nil {
		sysctlContent, _ := os.ReadFile(a.sysctlConf)
		lines := strings.Split(string(sysctlContent), "\n")
		changed := false
		for _, line := range strings.Split(string(data), "\n") {
			parts := strings.Split(line, "|")
			if len(parts) < 4 {
				continue
			}
			switch parts[0] {
			case "sysctl":
				key, existed, orig := parts[1], parts[2], parts[3]
				optVal := ""
				for i, k := range sysctlKeys {
					if k == key {
						optVal = sysctlVals[i]
					}
				}
				if existed == "1" && orig == optVal {
					continue
				}
				if optVal != "" {
					re := regexp.MustCompile(`^\s*` + regexp.QuoteMeta(key) + `=` + regexp.QuoteMeta(optVal) + `$`)
					var kept []string
					for _, l := range lines {
						if re.MatchString(l) {
							changed = true
							continue
						}
						kept = append(kept, l)
					}
					lines = kept
				}
			case "fw":
				if len(parts) < 5 || parts[4] == "1" {
					continue
				}
				backend, proto, port := parts[1], parts[2], parts[3]
				switch backend {
				case "iptables", "ip6tables":
					cmdOK(backend, "-D", "INPUT", "-p", proto, "--dport", port, "-j", "ACCEPT")
				case "ufw":
					cmdOK("ufw", "delete", "allow", port+"/"+proto)
				case "firewalld":
					cmdOK("firewall-cmd", "--permanent", "--remove-port="+port+"/"+proto)
				}
			}
		}
		if changed {
			os.WriteFile(a.sysctlConf, []byte(strings.Join(lines, "\n")), 0o644)
		}
		cmdOK("sysctl", "-p")
		cmdOK("firewall-cmd", "--reload")
	} else {
		a.warnf("无安装状态记录（旧版本安装）：为避免误伤，未删除 sysctl 优化项与防火墙放行，请手动核对 /etc/sysctl.conf 与防火墙规则")
	}
	os.RemoveAll(a.configDir)
	a.logf("已卸载并完全清除 %s，sysctl 与防火墙放行已恢复（重装为全新凭证和参数）", a.configDir)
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
	_ = time.Now
}

// runCLI 入口分发，返回退出码
func runCLI(args []string) int {
	a := newApp()
	a.ensureLayout()
	cmd, statsAction := a.parseArgs(args)
	switch cmd {
	case "menu":
		a.mainMenu()
	case "fast":
		a.fastInstall()
	case "nodes":
		return a.showNodes()
	case "stats":
		return a.showStats(statsAction)
	case "change":
		return a.changeParams()
	case "protocols":
		return a.changeProtocols()
	case "toggle-singbox":
		if a.requireInstalled() {
			return a.toggleService("sing-box", "Sing-box")
		}
		return 1
	case "toggle-argo":
		return a.toggleService("argo", "Argo")
	case "install":
		a.doInstall()
	case "update":
		return a.doUpdate()
	case "uninstall":
		a.doUninstall()
	case "status":
		a.doStatus()
	case "port-map":
		return a.portMapWizard()
	case "setup":
		a.customInstall()
	case "generate-config":
		a.checkRoot()
		a.detectOS()
		a.detectArch()
		a.generateConfig()
		a.startService()
		a.setupArgo()
		a.setupStatsService()
	default:
		a.errf("未知指令：%s，用法：无参数=菜单 | -l 极速 | setup 自定义 | install | generate-config | port-map | update | uninstall | status | -t 流量统计", cmd)
		return 1
	}
	return 0
}
