package main

// 交互与管理：主菜单/极速/自定义向导/sb 快捷指令/改参数/增删协议/启停/
// 安装/更新/卸载/状态/port-map 工具/参数解析/入口。文案与 v6.42 bash 一致。

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func (a *app) printUsage() {
	fmt.Fprintf(a.out, `sing-box 安装脚本 %s（7 协议）
用法：
  bash %s                 主菜单
  bash %s -l              极速安装（全选 + CF443系端口 + Argo 默认临时隧道）
  bash %s setup           自定义安装（分步向导）
  bash %s install [参数]  非交互安装，如 --protocols bcd --ports 443,443,8443（协议只接受字母，空位=默认 CF 端口）
  sb                      主菜单（安装后可用）
  sb -d 改参数  sb -r 增删协议  sb -s 启停 sing-box
  sb -n 节点（--full 明细）  sb -a 启停 Argo  sb -t 流量统计（sb -t reset 重置）  sb -v 更新 sing-box  sb update-agent 更新 agent  sb -u 卸载  sb -l 极速安装
  bash %s generate-config | port-map | update | update-agent | uninstall | status | --cdn-list
节点名默认自动生成「IP 国旗 emoji + 主机名」，手动指定加 --node-name <名字>
完整客户端配置生成到 %s/sub/sing-box.json（外部模板+出站注入），换模板加 --client-template <URL|本地路径>
Argo 隧道默认开启临时隧道（所有安装路径，ws 与订阅随之可用）；--argo false / --no-argo 关，sb -a 停，sb -d 可改固定隧道/关。已配固定隧道或明确关过的机器重跑沿用原设置
订阅经 Argo 隧道对外访问（默认随 Argo 开，--subscribe-argo false 可关，sb -d 可重置 token）；按 Host 动态订阅默认关，--dynamic-sub true 或 sb -d 第 13 项开启
Alpine：强制 OpenRC（缺包自动 apk 安装、未启动强行拉起），服务注册 /etc/init.d/sing-box* 并开机自启；sb -s / sb -a 启停，日志在 %s/log/*.log
Hy2 Realm 打洞默认关（无公网入口/NAT 机器用，--hy2-realm true 开，默认公共 realm.hy2.io，sb -d 第 12 项可开关；与端口跳跃互斥）
流量统计默认开（本地 clash_api + 采样守护，跨重启累计，纯本地不上报；--stats false 可关，sb -t 查看）
WARP 出站默认关（--warp true 或 sb -d 第 15 项开启；agent 内置注册，流媒体+AI 远程规则集分流走 WARP，其余直连）
守护进程 sb-agent（Go，订阅/分流/watcher/统计/隧道自愈单进程，服务压到 sing-box+cloudflared+sb-agent 三个；临时域名 NXDOMAIN 自动重启隧道换域名）：
  二进制放脚本同目录（sb-agent 或 sb-agent-linux-amd64/arm64）、--agent-bin <路径> 或 --agent-url <URL，{arch} 占位符>；
  无二进制时订阅/统计/Argo 分流报错退出（必需组件）。临时隧道 ws 与订阅共用同一域名
二进制下载（sing-box/cloudflared/sb-agent）GitHub 直连失败自动试镜像前缀（默认 https://gh-proxy.com/，SB_GH_MIRROR 可覆盖、设空/none/off 禁用）
协议字母：a=全选 b=xtls-reality c=hysteria2 d=anytls-reality e=tuic f=naive g=snell h=vless-ws-tls
`, scriptVersion, a.prog, a.prog, a.prog, a.prog, a.prog, a.configDir, a.configDir)
}

func (a *app) setArgoTemp() { a.argo, a.argoDomain, a.argoAuth = "true", "", "" }

// trimTokenFields token 尾随换行一致性：守护 readStateFile 是 TrimSpace 后
// 比对，CLI 从文件反推时若带上尾随换行，sb -n 拼出的订阅链接会带换行、
// 写回文件也越滚越长。凡 CLI 读过 token/secret 后统一 trim。
func (a *app) trimTokenFields() {
	a.subscribeToken = strings.TrimSpace(a.subscribeToken)
	a.statsSecret = strings.TrimSpace(a.statsSecret)
}

// clearStaleArgoFiles 切 Argo 模式时清旧模式残留文件（interact 侧，
// 在重新生成/安装真正落地前调用；向导中途取消不误删）：
//   - 关 Argo：.argo-domain、tunnel.json、tunnel.yml 全清
//   - Json 固定：.argo-domain 是旧临时域名，清（tunnel.json 由
//     system 侧 detectArgoType 重写）
//   - Token 固定 / 临时：tunnel.json、tunnel.yml 是旧 Json 凭据，清；
//     .argo-domain 临时模式下由 watcher 刷新替换旧域名，保留作替换源，
//     Token 模式 ws 临时域名同理保留。
//
// a.argo 未表态（""）时不动文件。
func (a *app) clearStaleArgoFiles() {
	remove := func(names ...string) {
		for _, name := range names {
			os.Remove(filepath.Join(a.configDir, name))
		}
	}
	switch {
	case a.argo == "":
		// 未表态：不猜模式，不删
	case a.argo != "true":
		remove(".argo-domain", "tunnel.json", "tunnel.yml")
	case a.isArgoJSONAuth():
		remove(".argo-domain")
	default: // Token 固定或临时隧道
		remove("tunnel.json", "tunnel.yml")
	}
}

// resetAppAfterUninstall 菜单内卸载后重置内存状态（B2）：旧协议/token/
// Argo 字段不带进下一次安装，菜单保留。路径与 IO 句柄保留
// （含带缓冲的 stdin reader，换掉会丢已缓冲输入）。
func (a *app) resetAppAfterUninstall() {
	fresh := newApp()
	fresh.configDir, fresh.sysctlConf, fresh.binPath = a.configDir, a.sysctlConf, a.binPath
	fresh.logFile, fresh.sbPath, fresh.systemdDir = a.logFile, a.sbPath, a.systemdDir
	fresh.initdDir, fresh.runDir, fresh.prog = a.initdDir, a.runDir, a.prog
	fresh.in, fresh.out, fresh.errOut = a.in, a.out, a.errOut
	*a = *fresh
}

// confirmStatsReset sb -t reset / sb -d 重置统计前的确认（低危）：
// 历史用量不可恢复，误敲不直接清零。EOF/非 y 一律取消。
func (a *app) confirmStatsReset() bool {
	ans, ok := a.readLine("确认重置流量统计？累计与按协议统计清零，历史用量不可恢复 [y/N] ")
	if !ok || (ans != "y" && ans != "Y") {
		a.infof("已取消，统计未重置")
		return false
	}
	return true
}
func (a *app) setNodeName(v string, manual bool) {
	a.nodeName, a.nodeManual, a.nodeForceAuto = v, manual, !manual
}
func onOff(v string) string {
	if v == "true" {
		return "开"
	}
	return "关"
}
func (a *app) askSNI() bool {
	def := strOr(a.sni, defaultSNI)
	if !a.askInput(fmt.Sprintf("SNI [%s]: ", def), def, vNonempty) {
		return false
	}
	a.sni = inputVal
	return true
}
func (a *app) askCDNChoice() bool {
	def := a.cdn
	if def == "" || def == "off" {
		def = "1"
	}
	if !a.askInput(fmt.Sprintf("优选序号 1-%d 或域名/IP[:端口] [%s]: ", len(cdnDomains), def), def, vNonempty) {
		return false
	}
	a.cdn = inputVal
	return true
}
func (a *app) askRealmCreds() bool {
	if !a.askInput(fmt.Sprintf("realm server URL [%s]: ", a.hy2RealmURL), a.hy2RealmURL, vNonempty) {
		return false
	}
	a.hy2RealmURL = inputVal
	if !a.askInput(fmt.Sprintf("realm token [%s]: ", a.hy2RealmToken), a.hy2RealmToken, vNonempty) {
		return false
	}
	a.hy2RealmToken = inputVal
	return true
}

// strFlags 简单字符串 flag 表（值原样赋值）。
func (a *app) strFlags() map[string]*string {
	return map[string]*string{
		"--sni": &a.sni, "--hy2-hopping": &a.hy2Hopping,
		"--port-map": &a.portMap, "--hy2-obfs": &a.hy2Obfs, "--hy2-up": &a.hy2Up, "--hy2-down": &a.hy2Down,
		"--hy2-realm-url": &a.hy2RealmURL, "--hy2-realm-token": &a.hy2RealmToken,
		"--hy2-realm-id": &a.hy2RealmID, "--hy2-realm-stun": &a.hy2RealmSTUN,
		"--cdn": &a.cdn, "--cdn-port": &a.cdnPort, "--argo-domain": &a.argoDomain,
		"--argo-auth": &a.argoAuth, "--uuid": &a.uuidOverride, "--subscribe": &a.subscribe,
		"--agent-bin": &a.agentBinFlag,
	}
}

// boolFlags bool flag 表（只收 true|false）。
func (a *app) boolFlags() map[string]*string {
	return map[string]*string{
		"--stats": &a.stats, "--subscribe-argo": &a.subscribeArgo, "--dynamic-sub": &a.dynamicSub, "--auto-update": &a.autoUpdate, "--warp": &a.warp,
	}
}

// specialFlags parseArgs 的 switch 单独处理的 flag（可选值/特殊赋值/无值开关）。
var specialFlags = []string{
	"--ports", "--protocol", "--protocols", "--fresh", "--server-ip", "--hy2-realm",
	"--cdn-list", "--argo", "--argo=true", "--argo=false", "--no-argo", "--argo-temp",
	"--agent-url", "--client-template", "--node-name", "--force-config", "--full",
	"-h", "--help",
}

// knownFlags 参数解析认得的全部 flag：判断某个 flag 后面是不是缺值时，
// 紧跟已知 flag 即视为缺值（--uuid --sni x 里的 --sni 不是 uuid 的值）。
// 由 strFlags/boolFlags/specialFlags 三表派生，不再单独维护清单。
var knownFlags = func() map[string]bool {
	m := map[string]bool{}
	a := &app{}
	for k := range a.strFlags() {
		m[k] = true
	}
	for k := range a.boolFlags() {
		m[k] = true
	}
	for _, k := range specialFlags {
		m[k] = true
	}
	return m
}()

// flagValue 取 rest[i] 这个 flag 的值；缺值返回 ok=false。
func flagValue(rest []string, i int) (string, bool) {
	if i+1 >= len(rest) || knownFlags[rest[i+1]] {
		return "", false
	}
	return rest[i+1], true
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
	cmd, statsAction := peekCLICommand(args)
	var rest []string
	if len(args) > 0 {
		rest = args[1:]
	}
	if cmd == "nodes" {
		for _, x := range rest {
			if x == "--full" {
				a.nodesFull = true
			}
		}
	}
	if cmd == "stats" && statsAction == "reset" {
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
			a.nodeManual, a.nodeForceAuto = false, true
			a.clientTemplate, a.agentURL, a.subscribeToken = "", "", ""
			a.subscribeArgo, a.dynamicSub, a.autoUpdate, a.stats, a.statsSecret = "true", "false", "false", "true", ""
			a.warp = "false"
			a.hy2Realm, a.hy2RealmID = "false", ""
			a.setArgoTemp()
		} else {
			a.loadLastArgs()
		}
	}
	// need 取 flag 的值：缺值（后面没参数、或紧跟另一个已知 flag）直接报错退出，
	// 不再静默赋空串把已保存的 uuid/SNI/域名等清零。值本身以 - 开头但不是
	// 已知 flag 时照常接受（如 --node-name -、--client-template -）。
	// --argo 是唯一可选值 flag（无值=开），不走 need。
	need := func(arg string, i int) string {
		v, ok := flagValue(rest, i)
		if !ok {
			a.errf("%s 缺少值（后面没有参数或紧跟另一个参数），已中止，未改动任何配置", arg)
			a.fixf("给 %s 补上值后重跑；sb --help 看用法", arg)
			os.Exit(1)
		}
		return v
	}
	strFlags := a.strFlags()
	boolFlags := a.boolFlags()
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		if p, ok := strFlags[arg]; ok {
			*p = need(arg, i)
			i++
			continue
		}
		if p, ok := boolFlags[arg]; ok {
			v := need(arg, i)
			if v != "true" && v != "false" {
				a.errf("%s 只支持 true|false，当前：%s", arg, v)
				os.Exit(1)
			}
			*p = v
			i++
			continue
		}
		switch {
		case arg == "--ports":
			a.ports, a.cliPortsSet = need(arg, i), true
			i++
		case arg == "--protocol" || arg == "--protocols":
			raw := need(arg, i)
			protos, ok := lettersToProtocols(raw)
			if !ok {
				a.errf("--protocols 只接受字母（a=全选，b-h 组合如 bcdf），当前：%s", raw)
				a.fixf("字母对照：%s", protoLetterHint)
				os.Exit(1)
			}
			a.protocols = protos
			i++
		case arg == "--fresh":
			// 已在上方处理
		case arg == "--server-ip":
			a.serverIPOver, a.serverIP = need(arg, i), need(arg, i)
			i++
		case arg == "--hy2-realm":
			v := need(arg, i)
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
		case arg == "--cdn-list":
			a.listCDN()
			os.Exit(0)
		case arg == "--argo":
			// 可选值：紧跟 true|false 才消费，否则无值=开（不报错）
			if i+1 < len(rest) && (rest[i+1] == "true" || rest[i+1] == "false") {
				a.argo = rest[i+1]
				i++
			} else {
				a.argo = "true"
			}
		case arg == "--argo=true" || arg == "--argo=false":
			a.argo = strings.TrimPrefix(arg, "--argo=")
		case arg == "--no-argo":
			a.argo = "false"
		case arg == "--argo-temp":
			a.setArgoTemp()
		case arg == "--agent-url":
			if v := need(arg, i); v == "-" {
				a.agentURL = ""
			} else {
				a.agentURL = v
			}
			i++
		case arg == "--client-template":
			if v := need(arg, i); v == "-" || v == "default" {
				a.clientTemplate = ""
			} else {
				a.clientTemplate = v
			}
			i++
		case arg == "--node-name":
			if v := need(arg, i); v == "-" || v == "auto" {
				a.setNodeName("", false)
			} else {
				a.setNodeName(v, true)
			}
			i++
		case arg == "--force-config":
			a.forceConfig = true
		case arg == "--full":
			a.nodesFull = true
		case arg == "-h" || arg == "--help":
			a.printUsage()
			os.Exit(0)
		default:
			if cmd == "install" || cmd == "generate-config" || cmd == "fast" {
				a.errf("未知参数：%s（参数打错字不会静默用默认值，已中止）", arg)
				a.fixf("核对参数拼写后重跑；sb --help 看用法")
				os.Exit(1)
			}
			a.warnf("未知参数：%s", arg)
		}
	}
	a.enforceRealmIDNotUUID() // --hy2-realm-id 与 --uuid/存量 UUID 等值也轮换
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

func (a *app) fastInstall(preloaded bool) {
	if !preloaded {
		a.loadLastArgs() // 菜单安装恒 load/derive：清菜单残留、以 config 为准（无 last-args 也 derive）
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
		a.setArgoTemp()
	}
	a.subscribe, a.subscribeArgo, a.dynamicSub, a.stats, a.hy2Realm = "true", "true", "false", "true", "false"
	a.setNodeName("", false)
	a.doInstall()
}

func (a *app) customInstall() {
	a.loadLastArgs() // 恒 load/derive，同 fastInstall
	step := 0
	a.println("=== 自定义安装（回车用默认值，输入错误可重试）===")
	step++
	a.println("")
	a.printf("[步骤 %d] 选择协议（字母多选，如 bcd；a=全选）\n", step)
	a.printProtoLetters(false)
	defLetters := protocolsToLetters(strOr(a.protocols, defaultProtocols()))
	if !a.askProtocols(fmt.Sprintf("请选择 [%s]: ", defLetters), defLetters) {
		return
	}
	a.protocols, _ = lettersToProtocols(inputVal)
	hasWS := hasProto(a.protocols, "vless-ws-tls")
	hasHy2 := hasProto(a.protocols, "hysteria2")
	// SNI 只被 reality 类/hy2/tuic/naive 用；只选 ws/snell 时跳过 SNI 问题
	needSNI := hasProto(a.protocols, "xtls-reality") || hasProto(a.protocols, "anytls-reality") ||
		hasHy2 || hasProto(a.protocols, "tuic") || hasProto(a.protocols, "naive")
	// 直连协议才占公网端口；只选 ws 时端口/NAT 映射都无关
	hasDirect := a.protocols != "vless-ws-tls"
	if !hasHy2 {
		a.hy2Realm = "false"
	}
	if hasDirect {
		step++
		a.println("")
		a.printf("[步骤 %d] 端口\n", step)
		a.println("  1. " + cf443Label)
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
	} else {
		a.ports = ""
	}
	// 没选 ws 且订阅关/订阅不走 Argo：隧道无用途，跳过引导细节
	needArgo := hasWS || (a.subscribe != "false" && a.subscribeArgo != "false")
	if needArgo {
		step++
		a.println("")
		a.printf("[步骤 %d] Argo 隧道（ws 回源 + 订阅对外访问；有域名建议固定隧道）\n", step)
	}
	for needArgo {
		if !hasWS {
			a.println("（未选 vless-ws-tls，Argo 只给订阅对外访问用）")
		}
		if !a.argoGuideSelect() {
			return
		}
		if a.argo != "true" && a.protocols == "vless-ws-tls" {
			a.println("只选了 vless-ws-tls，关闭 Argo 没法装，请重新选。")
			continue
		}
		break
	}
	if !needArgo {
		a.argo = "false"
	}
	if hasDirect {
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
	} else {
		a.portMap = ""
	}
	if hasHy2 {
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
			if !a.askRealmCreds() {
				return
			}
		} else {
			a.hy2Realm = "false"
		}
	}
	step++
	a.println("")
	if needSNI {
		a.printf("[步骤 %d] 节点名与 SNI\n", step)
	} else {
		a.printf("[步骤 %d] 节点名（所选协议不用 SNI，跳过）\n", step)
	}
	nodeDef := a.nodeName
	if nodeDef == "" {
		nodeDef = a.autoNodeName()
	}
	if !a.askInput(fmt.Sprintf("节点名主机名部分，国旗固定（回车用主机名）[%s]: ", nodeDef), nodeDef, vNonempty) {
		return
	}
	a.setNodeName(inputVal, true)
	if needSNI && !a.askSNI() {
		return
	}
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
		if p2 == "vless-ws-tls" {
			a.printf("  %s Argo 回环（不占公网端口）\n", p2)
		} else if j < len(mapArr2) && mapArr2[j] != "" {
			a.printf("  %s 内网 %d -> 外网 %s\n", p2, lp, mapArr2[j])
		} else {
			a.printf("  %s 端口 %d\n", p2, lp)
		}
	}
	if a.argo == "true" && a.argoAuth == "" {
		a.println("Argo：临时隧道（默认开启）")
	}
	if a.argo == "true" && a.argoAuth != "" {
		if a.isArgoJSONAuth() {
			a.printf("Argo：固定隧道 Json %s（ws+订阅共用固定域名）\n", a.argoDomain)
		} else {
			a.printf("Argo：固定隧道 Token %s（订阅固定、ws 临时；面板 ingress 需指 127.0.0.1:%d）\n", a.argoDomain, agentPort)
		}
	}
	if a.argo != "true" {
		a.println("Argo：关（ws 与订阅无隧道，sb -d 可开启）")
	}
	switch {
	case a.cdn == "off":
		a.println("CDN 优选：关（Argo ws 连接地址=隧道域名）")
	case a.argo == "true":
		a.printf("CDN 优选：%s（Argo ws 连接地址，SNI/Host=隧道域名）\n", strOr(a.cdn, "默认 "+cdnDomains[0]))
	}
	if a.argo == "true" && a.subscribeArgo == "true" {
		a.println("订阅：经 Argo 隧道对外（独立 token 链接，装完在节点信息里看）")
	} else {
		a.println("订阅：无外部链接（Argo 未开或订阅 Argo 已关，本地文件仍生成）")
	}
	if a.hy2Realm == "true" {
		a.printf("Hy2 Realm：开（%s，与端口跳跃互斥）\n", a.hy2RealmURL)
	}
	if needSNI {
		a.printf("节点名：%s，SNI：%s\n", a.nodeName, a.sni)
	} else {
		a.printf("节点名：%s\n", a.nodeName)
	}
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
	a.printf("可选协议（字母对照）：%s\n", protoLetterHint)
	var protos []string
	if !a.askInput("要装哪些协议（字母组合如 bcd，a=全选，回车=全选 7 个）: ", "", func(s string) bool {
		if s == "" {
			return true
		}
		_, ok := lettersToProtocols(s)
		return ok
	}) {
		return 1
	}
	if inputVal == "" {
		protos = append(protos, protoNames...)
	} else {
		joined, _ := lettersToProtocols(inputVal)
		protos = strings.Split(joined, ",")
	}
	a.println("内网监听端口：1. " + cf443Label)
	a.println("              2. 手动指定（逗号分隔，与协议顺序对齐，空位=默认）")
	if !a.askInput("请选择 [1]: ", "1", v12) {
		return 1
	}
	layoutInput := inputVal
	manualPorts := ""
	if layoutInput == "2" {
		protoStr := strings.Join(protos, ",")
		if !a.askInput("端口列表（如 443,443,8443，空位=默认）: ", "", func(s string) bool {
			return portsListValid(s, protoStr)
		}) {
			return 1
		}
		manualPorts = strings.ReplaceAll(inputVal, " ", "")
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
	if !a.askInput("外网映射起始端口（宿主机分给你的起始端口，直接回车=逐项填写）: ", "", func(s string) bool {
		return s == "" || vPort(s)
	}) {
		return 1
	}
	extBase := inputVal
	var maps []string
	seen := map[string]string{}
	seq := 0
	for idx, proto := range protos {
		internal := internals[idx]
		if proto == "vless-ws-tls" {
			a.printf("%s 走 Argo，不占 NAT 映射位（空位）\n", proto)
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
				if !a.askInput(fmt.Sprintf("%s 内网 %s -> 外网 [%s]（回车确认，输入数字改，输入 - 跳过映射）: ", proto, internal, external), "", func(s string) bool {
					return s == "" || s == "-" || vPort(s)
				}) {
					return 1
				}
				if inputVal == "-" {
					external = ""
				} else if inputVal != "" {
					external = inputVal
				}
			} else {
				if !a.askInput(fmt.Sprintf("%s 内网 %s -> 外网端口（回车=同号）: ", proto, internal), "", func(s string) bool {
					return s == "" || vPort(s)
				}) {
					return 1
				}
				external = inputVal
			}
			seen[internal] = external
			maps = append(maps, external)
		}
	}
	mapStr := strings.Join(maps, ",")
	protoStr := protocolsToLetters(strings.Join(protos, ","))
	layoutFlag := ""
	if manualPorts != "" {
		layoutFlag = " --ports " + manualPorts
	}
	a.println("")
	a.println("生成配置命令：")
	a.printf("  bash %s generate-config --protocols %s%s --port-map %s\n", a.prog, protoStr, layoutFlag, mapStr)
	a.println("安装命令：")
	a.printf("  bash %s install --protocols %s%s --port-map %s\n", a.prog, protoStr, layoutFlag, mapStr)
	a.println("说明：内网监听端口不变，订阅链接使用外网端口；Argo 链接不受映射影响。")
	a.println("注意：--port-map 按上面的协议顺序对齐，共用内网端口的协议共用外网端口；之后改协议子集要重跑本工具，别直接套用旧映射。")
	return 0
}

func isTTY(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// menuStatusLine 主菜单顶部一行状态：协议数 | 隧道域名 | 累计流量 | 版本
func (a *app) menuStatusLine(sbVer string) string {
	protoCount := 0
	if data, err := os.ReadFile(a.configFile()); err == nil {
		var cfg struct {
			Inbounds []json.RawMessage `json:"inbounds"`
		}
		if json.Unmarshal(data, &cfg) == nil {
			protoCount = len(cfg.Inbounds)
		}
	}
	domain := "无隧道"
	if b, err := os.ReadFile(filepath.Join(a.configDir, ".argo-domain")); err == nil && strings.TrimSpace(string(b)) != "" {
		domain = strings.TrimSpace(string(b))
	}
	traffic := "流量 -"
	if data, err := os.ReadFile(filepath.Join(a.configDir, ".stats-state.json")); err == nil {
		var state statsState
		if json.Unmarshal(data, &state) == nil {
			traffic = "累计 " + fmtBytes(float64(state.OffsetUp+state.LastUp+state.OffsetDown+state.LastDown))
		}
	}
	ver := "sing-box 未装"
	if sbVer != "" {
		ver = "sing-box v" + sbVer
	}
	return fmt.Sprintf(" 状态: %d 协议 | %s | %s | %s / %s", protoCount, domain, traffic, ver, version)
}

// ---------- 菜单状态轻量判定（减少每轮 fork）----------
// 静态系统信息进程内只探一次；sing-box 版本按二进制 mtime/size 缓存
// （菜单内更新/重装换了二进制会自动失效）；运行状态先看 pidfile、
// 再扫 /proc（exe 名 + cmdline 含 configDir），都不 fork，
// /proc 不可用时才退回 serviceActive 的 systemctl/rc-service。

type menuStaticInfo struct{ osPretty, kernel, arch, virt string }

var menuStatic *menuStaticInfo
var osReleasePrettyRe = regexp.MustCompile(`(?m)^PRETTY_NAME="([^"]+)"`)

func menuStaticInfoCached() menuStaticInfo {
	if menuStatic != nil {
		return *menuStatic
	}
	info := menuStaticInfo{
		osPretty: strings.TrimSpace(cmdOut("uname", "-s")),
		kernel:   strings.TrimSpace(cmdOut("uname", "-r")),
		arch:     strings.TrimSpace(cmdOut("uname", "-m")),
		virt:     strings.TrimSpace(cmdOut("systemd-detect-virt")),
	}
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		if m := osReleasePrettyRe.FindSubmatch(data); m != nil {
			info.osPretty = string(m[1])
		}
	}
	if info.virt == "" {
		info.virt = "未知"
	}
	menuStatic = &info
	return info
}

var menuVerCache struct {
	path string
	mod  time.Time
	size int64
	ver  string
}

func (a *app) menuInstalledVersion() string {
	st, err := os.Stat(a.binPath)
	if err != nil {
		return ""
	}
	if menuVerCache.path == a.binPath && menuVerCache.mod.Equal(st.ModTime()) && menuVerCache.size == st.Size() {
		return menuVerCache.ver
	}
	ver := a.installedVersion()
	menuVerCache.path, menuVerCache.mod, menuVerCache.size, menuVerCache.ver = a.binPath, st.ModTime(), st.Size(), ver
	return ver
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func procCmdline(pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return ""
	}
	return strings.ReplaceAll(string(b), "\x00", " ")
}

// configDirProcesses 扫 /proc 找 exe 为 sing-box/cloudflared/sb-agent 且
// cmdline 指向本 configDir 的进程（排除自身）。卸载验死与菜单运行判定共用，
// 不 fork。/proc 不可读返回 nil（调用方靠服务管理器判定兜底）。
func (a *app) configDirProcesses() []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		if err != nil {
			continue
		}
		switch filepath.Base(exe) {
		case "sing-box", "cloudflared", "sb-agent":
		default:
			continue
		}
		cmd := procCmdline(pid)
		if strings.Contains(cmd, a.configDir+"/") || strings.Contains(cmd, a.configDir+" ") {
			pids = append(pids, pid)
		}
	}
	return pids
}

// pidfileRunning OpenRC pidfile 判定：pid 活、exe 属本服务且 cmdline
// 指向本 configDir 才算运行（防 pid 复用/多实例误判）。
func (a *app) pidfileRunning(name string) bool {
	pidStr := a.manualPID(name)
	pid, err := strconv.Atoi(pidStr)
	if err != nil || !pidAlive(pid) {
		return false
	}
	if exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil {
		switch filepath.Base(exe) {
		case "sing-box", "cloudflared", "sb-agent":
		default:
			return false // pid 已被无关进程复用，pidfile 过期
		}
	}
	cmd := procCmdline(pid)
	return strings.Contains(cmd, a.configDir) || strings.Contains(cmd, openrcSvcName(name))
}

// menuServiceRunning 菜单显示用轻量判定（启停操作仍走 serviceActive 权威判定）。
func (a *app) menuServiceRunning(name string) bool {
	if a.pidfileRunning(name) || (name == "argo" && a.pidfileRunning("argo-ws")) {
		return true
	}
	if _, err := os.Stat("/proc/self"); err == nil {
		// /proc 可用：扫不到就是没运行（systemd/OpenRC 进程都在 /proc 里）
		for _, pid := range a.configDirProcesses() {
			exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
			switch name {
			case "sing-box":
				if filepath.Base(exe) == "sing-box" {
					return true
				}
			case "argo", "argo-ws":
				if filepath.Base(exe) == "cloudflared" {
					return true
				}
			}
		}
		if os.Geteuid() == 0 {
			return false
		}
		// 非 root 读不到 root 服务进程的 /proc/exe，扫不到不算数，退回权威判定
	}
	return a.serviceActive(name)
}

func (a *app) mainMenu() {
	for {
		if isTTY(os.Stdout) {
			fmt.Fprint(a.out, "\033[H\033[2J")
		}
		static := menuStaticInfoCached()
		sbVer := a.menuInstalledVersion()
		sbState := "未安装"
		if a.isInstalled() {
			if a.menuServiceRunning("sing-box") {
				sbState = "运行中"
			} else {
				sbState = "已安装，未运行"
			}
		}
		argoState := "未配置"
		if a.menuServiceRunning("argo") {
			argoState = "运行中"
		} else if _, err := os.Stat(filepath.Join(a.systemdDir, "argo.service")); err == nil || a.serviceConfigured("argo") || a.serviceConfigured("argo-ws") {
			argoState = "已配置，未运行"
		}
		a.println("======================================================================================================================")
		a.println("")
		a.printf(" 版本: %s（七协议）\n", scriptVersion)
		a.println(a.menuStatusLine(sbVer))
		a.println(" 系统信息:")
		a.printf("\t 操作系统: %s\n", static.osPretty)
		a.printf("\t 内核: %s\n", static.kernel)
		a.printf("\t 处理器架构: %s\n", static.arch)
		a.printf("\t 虚拟化: %s\n", static.virt)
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
		var choice string
		for {
			c, ok := a.readLine("\n 请选择: ")
			if !ok {
				a.println("")
				return
			}
			if n, err := strconv.Atoi(c); err == nil && n >= 0 && n <= 10 {
				choice = c
				break
			}
			a.noteInputError("请输入正确数字 [0-10]")
		}
		switch choice {
		case "1":
			a.fastInstall(false)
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
			a.doUninstall() // CLI 锁在 /run，不随 configDir 删除，无需重锁
		case "0":
			return
		}
		a.inputErrs = 0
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
	a.trimTokenFields()
	a.detectOS()
	a.detectArch()
	a.installDeps()
	version := a.getLatestStable()
	a.infof("安装 sing-box 最新稳定版 v%s", version)
	if !a.installSingbox(version) {
		a.errf("sing-box v%s 安装失败，已中止（现有配置未改动）", version)
		a.fixf("检查网络/磁盘空间后重跑 install")
		os.Exit(1)
	}
	a.setupSystemd()
	a.optimizeSystem()
	needGen := false
	if _, err := os.Stat(a.configFile()); err != nil {
		needGen = true
	}
	if a.forceConfig || a.argo == "true" || a.nodeManual || a.nodeForceAuto {
		needGen = true
	}
	if a.stats == "true" {
		if data, err := os.ReadFile(a.configFile()); err != nil || !strings.Contains(string(data), `"clash_api"`) {
			needGen = true
		}
	}
	// 下载/安装都成功、马上要生成或沿用配置时才清旧 Argo 残留，
	// 中途失败不误删正在跑的固定隧道凭据文件
	a.clearStaleArgoFiles()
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
	updated := false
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
		restoreBak := func(msg string) {
			if bak != "" {
				if data, err := os.ReadFile(bak); err == nil && len(data) > 0 {
					writeFileAtomicSys(a.binPath, data, 0o755)
					a.warnf(msg, strOr(installed, "未知"))
				}
				os.Remove(bak)
			}
		}
		kind := "稳定版"
		if strings.Contains(latest, "-") {
			kind = "预发布版"
		}
		a.infof("尝试更新 sing-box 到最新%s v%s（当前 %s，最新稳定版 v%s）", kind, latest, strOr(installed, "未安装"), stable)
		if a.installSingbox(latest) {
			updated = true
			a.logf("sing-box 已更新到 v%s", a.installedVersion())
		} else if latest != stable {
			a.warnf("更新到 v%s 失败（下载/安装/验证任一步），自动回退最新稳定版 v%s", latest, stable)
			if a.installSingbox(stable) {
				updated = true
				a.logf("已回退到 sing-box 稳定版 v%s", a.installedVersion())
			} else {
				restoreBak("回退稳定版也失败，已恢复更新前的二进制 v%s")
				a.errf("sing-box 更新失败且回退失败")
				a.fixf("检查网络后重跑 sb -v；仍失败可重跑 install 修复二进制")
				return 1
			}
		} else {
			restoreBak("已恢复更新前的二进制 v%s")
			a.errf("sing-box 更新到 v%s 失败", latest)
			a.fixf("检查网络后重跑 sb -v")
			return 1
		}
		if bak != "" {
			os.Remove(bak)
		}
	}
	if !updated {
		a.installSbShortcut()
		return 0 // 无新版不重启服务，临时隧道域名不白变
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

// uninstallSvcs 卸载要停的服务：openrc key 与 systemd unit 同表
// （含旧版遗留名），两条路径共用同一验死逻辑。
var uninstallSvcs = []struct{ openrc, unit string }{
	{"argo-ws-temp-watch", "argo-ws-temp-watch"},
	{"argo-sub-temp-watch", "argo-sub-temp-watch"},
	{"argo", "argo"},
	{"argo-ws", "argo-ws"},
	{"argo-subscribe", "argo-subscribe"},
	{"subscribe", "sing-box-subscribe"},
	{"stats", "sing-box-stats"},
	{"agent", "sing-box-agent"},
	{"sing-box", "sing-box"},
	{"", "argo-temp-watch"}, // 仅 systemd 旧名
}

// waitConfigProcessesDead 统一验死：/proc 里不再有指向本 configDir 的
// sing-box/cloudflared/sb-agent 进程（最多等约 5 秒）。systemd 与
// OpenRC 停完都走这里，防停命令报成功但进程被 supervisor 拉起/孤儿残留
// 时就删配置、二进制被占或凭证文件被进程重写。
func (a *app) waitConfigProcessesDead() bool {
	for i := 0; i < 50; i++ {
		if len(a.configDirProcesses()) == 0 {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return len(a.configDirProcesses()) == 0
}

// stopServicesForUninstall 停全部服务并验死；任一 stop 失败且进程仍活
// 返回 false 中止卸载（不删配置、不宣称清除）。
func (a *app) stopServicesForUninstall() bool {
	if a.isAlpine() {
		for _, svc := range uninstallSvcs {
			if svc.openrc == "" {
				continue
			}
			a.manualStop(svc.openrc, svc.openrc)
			if a.manualRunning(svc.openrc) || a.pidfileRunning(svc.openrc) {
				a.errf("卸载中止：%s 停止失败、进程仍存活（pid %s），配置未删除", openrcSvcName(svc.openrc), a.manualPID(svc.openrc))
				a.fixf("手动 rc-service %s stop 并确认进程已死后重跑卸载", openrcSvcName(svc.openrc))
				return false
			}
		}
	} else if lookPath("systemctl") {
		for _, svc := range uninstallSvcs {
			unit := svc.unit
			if unit == "" {
				continue
			}
			_, statErr := os.Stat(filepath.Join(a.systemdDir, unit+".service"))
			if statErr != nil && !a.serviceActive(unit) {
				continue // 没装过这个 unit
			}
			if !cmdOK("systemctl", "stop", unit) && a.serviceActive(unit) {
				a.errf("卸载中止：systemctl stop %s 失败且服务仍在运行，配置未删除", unit)
				a.fixf("手动 systemctl stop %s 并确认进程已死后重跑卸载", unit)
				return false
			}
			for i := 0; i < 50 && a.serviceActive(unit); i++ {
				if i == 20 {
					cmdOK("systemctl", "kill", "-s", "SIGKILL", unit)
				}
				time.Sleep(100 * time.Millisecond)
			}
			if a.serviceActive(unit) {
				a.errf("卸载中止：%s 停止后仍在运行，配置未删除", unit)
				a.fixf("手动 systemctl kill %s 确认进程已死后重跑卸载", unit)
				return false
			}
			cmdOK("systemctl", "disable", unit)
		}
	}
	if !a.waitConfigProcessesDead() {
		a.errf("卸载中止：仍有指向 %s 的进程存活（pid %v），配置未删除", a.configDir, a.configDirProcesses())
		a.fixf("手动 kill 上述进程并确认已死后重跑卸载")
		return false
	}
	return true
}

// doUninstall 返回退出码：0=已卸载或用户取消，1=停服务/删除失败中止
// （失败时不宣称已清除，配置保留可重试）。
func (a *app) doUninstall() int {
	a.checkRoot()
	a.detectOS()
	a.dangerf("卸载将停止全部服务并完全清除 %s（配置、凭证、订阅 token、流量统计、证书），恢复 sysctl/防火墙；重装为全新凭证，旧节点与订阅链接全部失效，不可恢复", a.configDir)
	ans, _ := a.readLine("确认卸载 sing-box？[y/N] ")
	if ans != "y" && ans != "Y" {
		a.infof("已取消")
		return 0 // 菜单里取消回菜单，不整进程退出；CLI sb -u 取消同样返回 0
	}
	a.clearHoppingRedirect()
	if !a.stopServicesForUninstall() {
		return 1
	}
	if a.isAlpine() {
		for _, svc := range uninstallSvcs {
			if svc.openrc != "" {
				a.openrcRemove(svc.openrc)
			}
		}
	}
	switch a.pkg {
	case "deb":
		if err := exec.Command("apt-get", "remove", "-y", "sing-box").Run(); err != nil {
			a.warnf("apt-get remove sing-box 失败：%v（二进制可能残留，请手动移除）", err)
		}
	case "rpm":
		if exec.Command("dnf", "remove", "-y", "sing-box").Run() != nil {
			if err := exec.Command("yum", "remove", "-y", "sing-box").Run(); err != nil {
				a.warnf("dnf/yum remove sing-box 失败：%v（二进制可能残留，请手动移除）", err)
			}
		}
	default:
		if err := os.Remove(a.binPath); err != nil && !os.IsNotExist(err) {
			a.warnf("移除 sing-box 二进制 %s 失败：%v", a.binPath, err)
		}
	}
	for _, svc := range uninstallSvcs {
		if svc.unit == "" {
			continue
		}
		unitFile := filepath.Join(a.systemdDir, svc.unit+".service")
		if err := os.Remove(unitFile); err != nil && !os.IsNotExist(err) {
			a.warnf("移除 systemd unit 失败 %s：%v", unitFile, err)
		}
	}
	// 完全清除在下方 RemoveAll configDir 一并完成（含旧清单文件）
	if data, err := os.ReadFile("/etc/local.d/sing-box.start"); err == nil && strings.Contains(string(data), "sing-box-manual-autostart") {
		os.Remove("/etc/local.d/sing-box.start")
	}
	a.removeSbShortcut()
	if lookPath("systemctl") {
		cmdOK("systemctl", "daemon-reload")
	}
	if err := os.RemoveAll(filepath.Join(a.systemdDir, "sing-box.service.d")); err != nil {
		a.errf("卸载中止：删除 %s 失败：%v，配置未清除", filepath.Join(a.systemdDir, "sing-box.service.d"), err)
		a.fixf("手动删除该目录后重跑卸载")
		return 1
	}
	// 删服务定义后进程可能被 supervisor 拉起：删配置前再验一次死
	if !a.waitConfigProcessesDead() {
		a.errf("卸载中止：服务定义删除后仍有指向 %s 的进程存活（pid %v），配置未清除", a.configDir, a.configDirProcesses())
		a.fixf("手动 kill 上述进程并确认已死后重跑卸载")
		return 1
	}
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
				for _, kv := range sysctlPairs {
					if kv.key == key {
						optVal = kv.val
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
	if err := os.RemoveAll(a.configDir); err != nil {
		a.errf("卸载未完成：删除 %s 失败：%v，未宣称清除（残留文件仍在）", a.configDir, err)
		a.fixf("手动 rm -rf %s 后确认，或修好权限后重跑卸载", a.configDir)
		return 1
	}
	if _, err := os.Stat(a.configDir); err == nil {
		a.errf("卸载未完成：%s 删除后仍存在，未宣称清除", a.configDir)
		return 1
	}
	a.logf("已卸载并完全清除 %s，sysctl 与防火墙放行已恢复（重装为全新凭证和参数）", a.configDir)
	// B2：菜单保留但内存状态重置，旧 token/协议/Argo 不带进下一次安装
	a.resetAppAfterUninstall()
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
func cliMutatingCmd(cmd, statsAction string) bool {
	switch cmd {
	case "menu", "fast", "change", "protocols", "toggle-singbox", "toggle-argo",
		"install", "update", "update-agent", "uninstall", "setup", "generate-config":
		return true
	case "stats":
		return statsAction == "reset"
	}
	return false
}

// peekCLICommand 只看 argv 首词定命令（不 load、不改状态）：runCLI 先据此
// 拿锁，再 parseArgs 在锁内 load/derive，防 parse 前读到旧状态、
// 拿锁后另一进程已改完配置还按旧状态生成。别名映射与 parseArgs 共用。
func peekCLICommand(args []string) (string, string) {
	if len(args) == 0 {
		return "menu", ""
	}
	cmd := args[0]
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
	if cmd == "stats" && len(args) > 1 && args[1] == "reset" {
		return cmd, "reset"
	}
	return cmd, ""
}

// cliLockPathIn CLI 锁文件路径：放 /run（a.runDir，SB_RUN_DIR 可改）而非
// configDir——卸载 RemoveAll(configDir) 不再删掉正持有的锁文件、
// 菜单卸载后也不用重锁；文件名带 configDir 哈希区分多实例。
func (a *app) cliLockPathIn(dir string) string {
	abs, err := filepath.Abs(a.configDir)
	if err != nil {
		abs = a.configDir
	}
	sum := sha256.Sum256([]byte(filepath.Clean(abs)))
	return filepath.Join(dir, "sb-cli-"+hex.EncodeToString(sum[:8])+".lock")
}

// acquireCLILock CLI 入口锁：变更类命令全程独占 /run/sb-cli-<哈希>.lock，
// 防两个 sb 同时安装/改参/卸载互相踩。返回 (锁文件, 是否可继续)。
// /run 不可写（非 root/容器无 /run）时回退 os.TempDir：回退锁与 /run 锁
// 互不互斥，但能写 /run 的是 root、回退的多为非 root，其变更操作会被
// checkRoot 挡下，实际并发改配置的窗口不存在。两处都打不开只警告放行，
// 后续 checkRoot 等会给出真正的失败原因。守护的 .sb-agent.lock 是另一把
// 短锁（configDir 内），互不阻塞。
func (a *app) acquireCLILock(cmd, statsAction string) (*os.File, bool) {
	if !cliMutatingCmd(cmd, statsAction) {
		return nil, true
	}
	dirs := []string{a.runDir}
	if tmp := os.TempDir(); tmp != a.runDir {
		dirs = append(dirs, tmp)
	}
	var lastErr error
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		lock, err := tryFlockFile(a.cliLockPathIn(dir), 0)
		if err == nil {
			return lock, true
		}
		if errors.Is(err, syscall.EWOULDBLOCK) {
			a.errf("另一个 sb 正在运行（菜单/安装/改参数），为防并发改坏配置已中止")
			a.fixf("等它结束或退出那个菜单后重跑")
			return nil, false
		}
		lastErr = err // 打不开（/run 不可写等）：试下一个目录回退
	}
	if errors.Is(lastErr, os.ErrPermission) {
		return nil, true // 非 root 看菜单等：静默放行，变更操作自有 checkRoot
	}
	a.warnf("并发锁获取失败，继续执行：%v", lastErr)
	return nil, true
}

// runCLI 入口分发，返回退出码
func runCLI(args []string) int {
	a := newApp()
	// 先 peek 命令拿锁、再 parseArgs：load/derive 在锁内刷新状态，
	// 不再 parse 时读旧状态、拿锁后按过期状态生成
	cmd, statsAction := peekCLICommand(args)
	lock, ok := a.acquireCLILock(cmd, statsAction)
	if !ok {
		return 1
	}
	defer unlockFlock(lock)
	cmd, statsAction = a.parseArgs(args)
	a.trimTokenFields()
	switch cmd {
	case "menu":
		a.mainMenu()
	case "fast":
		a.fastInstall(true)
	case "nodes":
		return a.showNodes()
	case "stats":
		if statsAction == "reset" && !a.confirmStatsReset() {
			return 0
		}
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
	case "update-agent":
		return a.doUpdateAgent()
	case "uninstall":
		return a.doUninstall()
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
		a.clearStaleArgoFiles()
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
