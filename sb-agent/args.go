package main

// 命令行参数：usage 文案、flag 表与 parseArgs 解析。

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
