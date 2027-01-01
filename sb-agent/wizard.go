package main

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// 安装向导：极速安装、自定义向导、NAT port-map 向导。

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

// 交互输入：读行、带校验与错误计数上限的提问、常用校验器。

func (a *app) readLine(prompt string) (string, bool) {
	if prompt != "" {
		fmt.Fprint(a.errOut, prompt)
	}
	line, err := a.in.ReadString('\n')
	line = strings.TrimRight(line, "\r\n")
	if err != nil && line == "" {
		return "", false
	}
	return line, true
}

var inputVal string

// noteInputError 记录一次交互输入错误；连续达 5 次退出。msg 为空用默认提示。
func (a *app) noteInputError(msg string) {
	a.inputErrs++
	if a.inputErrs >= 5 {
		a.errf("输入错误达 5 次，脚本退出")
		os.Exit(1)
	}
	if msg == "" {
		msg = "输入有误，请重新输入"
	}
	a.printf("%s（剩余 %d 次）\n", msg, 5-a.inputErrs)
}

func (a *app) askInput(prompt, def string, validator func(string) bool) bool {
	for {
		v, ok := a.readLine(prompt)
		if !ok {
			return false
		}
		if v == "" {
			v = def
		}
		inputVal = v
		if validator == nil || validator(v) {
			a.inputErrs = 0
			return true
		}
		a.noteInputError("")
	}
}

func vPort(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}
func vNonempty(s string) bool { return s != "" }

var (
	argoTokenRe = regexp.MustCompile(`^[A-Za-z0-9+/=._-]{120,250}$`)
)

func vYN(s string) bool     { return len(s) == 1 && strings.ContainsRune("YyNn", rune(s[0])) }
func vDomain(s string) bool { return validDomainName(s) }
func vObfs(s string) bool   { return s == "gecko" || s == "salamander" || s == "none" }
func vChoice(max byte) func(string) bool {
	return func(s string) bool { return len(s) == 1 && s[0] >= '0' && s[0] <= max }
}
func v12(s string) bool  { return vChoice('2')(s) && s != "0" }
func v123(s string) bool { return vChoice('3')(s) && s != "0" }
func vArgoJSON(s string) bool {
	return strings.Contains(s, `"TunnelSecret"`) && strings.Contains(s, `"TunnelID"`)
}

// isArgoJSONAuth 当前 argoAuth 是否 Json 固定隧道凭据（统一判定，与
// vArgoJSON 同标准：含带引号的 "TunnelSecret" 与 "TunnelID"；Token 里
// 恰含 TunnelSecret 子串不再误判为 Json）。
func (a *app) isArgoJSONAuth() bool { return vArgoJSON(a.argoAuth) }

func vArgoToken(s string) bool { return argoTokenRe.MatchString(s) }
