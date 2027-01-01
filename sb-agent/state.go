package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// 参数记忆与状态反推：last-args 读写、从 config.json 反推协议/端口/凭证（config-as-state）。

// ---------- 参数记忆 / 状态反推 ----------
// lastArgFields：last-args 键 -> 字段指针单表（只存不可反推项，与
// saveLastArgs 写入的键一一对应；端口/凭证等从 conf/config.json 反推。
// PROTOCOLS 存生成意图：ws 因 Argo 关被跳过时 config 里没有它，靠意图
// 区分"选了但跳过"与"子集没选"，derive 以 config 为准、仅按意图补 ws）。
func (a *app) lastArgFields() map[string]*string {
	return map[string]*string{
		"PROTOCOLS": &a.protocolIntent,
		"SERVER_IP": &a.serverIP, "HY2_HOPPING": &a.hy2Hopping, "PORT_MAP": &a.portMap,
		"HY2_UP": &a.hy2Up, "HY2_DOWN": &a.hy2Down,
		"CDN": &a.cdn, "CDN_PORT": &a.cdnPort, "ARGO": &a.argo, "ARGO_DOMAIN": &a.argoDomain,
		"ARGO_AUTH": &a.argoAuth, "NODE_NAME": &a.nodeName,
		"CLIENT_TEMPLATE": &a.clientTemplate, "AGENT_URL": &a.agentURL, "SUBSCRIBE": &a.subscribe,
		"SUBSCRIBE_ARGO": &a.subscribeArgo, "DYNAMIC_SUB": &a.dynamicSub, "AUTO_UPDATE": &a.autoUpdate, "WARP": &a.warp,
	}
}

// parseShellValue 解析 last-args 的 shell 赋值右值（单引号转义/双引号/裸值）
func parseShellValue(v string) string {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "'") {
		// shell 单引号串：'\'' 表示一个单引号
		var b strings.Builder
		i := 0
		for i < len(v) {
			if v[i] == '\'' {
				if i+3 < len(v) && v[i+1] == '\\' && v[i+2] == '\'' && v[i+3] == '\'' {
					b.WriteByte('\'')
					i += 4
					continue
				}
				i++
				continue
			}
			b.WriteByte(v[i])
			i++
		}
		return b.String()
	}
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		if u, err := strconv.Unquote(v); err == nil {
			return u
		}
		return v[1 : len(v)-1]
	}
	return v
}

// resetLastArgState load 前把 last-args 字段清回环境/默认值：菜单长驻
// 进程里上一次操作（删协议/关 Argo/换 token 等）的内存值不能在本次
// load 缺项时复活，文件里有什么用什么、缺项就是默认。CLI flag 在
// load 之后应用（parseArgs），不受影响。
func (a *app) resetLastArgState() {
	fresh := newApp()
	a.protocolIntent, a.serverIP, a.hy2Hopping, a.portMap = "", fresh.serverIP, fresh.hy2Hopping, fresh.portMap
	a.hy2Up, a.hy2Down = fresh.hy2Up, fresh.hy2Down
	a.cdn, a.cdnPort, a.cdnHost = fresh.cdn, fresh.cdnPort, ""
	a.argo, a.argoDomain, a.argoAuth = fresh.argo, fresh.argoDomain, fresh.argoAuth
	a.nodeName, a.nodeManual, a.nodeForceAuto = fresh.nodeName, false, false
	a.clientTemplate, a.agentURL = fresh.clientTemplate, fresh.agentURL
	a.subscribe, a.subscribeArgo = fresh.subscribe, fresh.subscribeArgo
	a.dynamicSub, a.autoUpdate, a.warp = fresh.dynamicSub, fresh.autoUpdate, fresh.warp
	a.warpForce = false
	a.serverIPOver = fresh.serverIPOver
	a.protocols, a.savedProtocols = defaultProtocols(), ""
	a.portMapCanon, a.portMapAligned, a.loadedPortMap = false, "", ""
	a.cliPortsSet = false
	a.argoEnabled, a.argoTunnel, a.subscribeEnabled = false, false, false
	a.argoType, a.argoRuns, a.argoDomainEff = "", "", ""
	a.templateSource = ""
}

// clearDerivedState derive 前清掉 config/token 文件反推字段：删掉某协议
// 后再加回，旧 Reality 私钥/UUID/token/混淆密码等不得从内存复活，
// 一律以当前 config 为准、缺失即重新生成。protocolIntent/portMap 等
// last-args 字段不在此清（derive 要用它们对齐），由 resetLastArgState 管。
func (a *app) clearDerivedState() {
	fresh := newApp()
	a.configCorrupt, a.configCorruptErr = false, ""
	a.derivedShortIDs = map[string]string{}
	a.derivedObfsPass, a.derivedWsPath = "", ""
	a.derivedAnyTLSPad = nil
	a.protocols, a.savedProtocols, a.ports = defaultProtocols(), "", ""
	a.uuidOverride, a.realityPriv, a.realityPub = "", "", ""
	a.sni = fresh.sni
	a.hy2Obfs = fresh.hy2Obfs // hy2Up/Down 属 last-args 字段，由 resetLastArgState 管，derive 无值时保留
	a.hy2Realm, a.hy2RealmURL = fresh.hy2Realm, fresh.hy2RealmURL
	a.hy2RealmToken, a.hy2RealmID, a.hy2RealmSTUN = fresh.hy2RealmToken, fresh.hy2RealmID, fresh.hy2RealmSTUN
	a.stats = fresh.stats
	a.subscribeToken, a.statsSecret = "", ""
	a.protosArr, a.portsArr, a.mapArr, a.effPorts = nil, nil, nil, nil
	a.genSNI, a.genServerIP, a.genUUID, a.genObfsPass = "", "", "", ""
	a.genPriv, a.genPub, a.genCert, a.genKey, a.genCert200 = "", "", "", "", ""
	a.pinB64, a.pinHex, a.genNodeName, a.genNodeEnc = "", "", "", ""
	a.wsEnabled, a.genTmp = false, ""
}

// enforceRealmIDNotUUID realm_id 等于节点 UUID 时强制轮换为独立随机：
// realm_id 经公共 realm server 会合、可见面比 UUID 大，存量等值
// （旧版回车用 UUID）等于把节点凭证公开。derive/参数解析/向导落值后调用。
func (a *app) enforceRealmIDNotUUID() {
	if a.hy2RealmID != "" && a.uuidOverride != "" && strings.EqualFold(a.hy2RealmID, a.uuidOverride) {
		a.hy2RealmID = randHex(16)
		a.warnf("Hy2 realm_id 与节点 UUID 相同，已强制轮换为独立随机值（旧 realm_id 不再使用，下次生成生效）")
	}
}

// validLastArgValue last-args 字段级校验：防带空格/注入字符值二阶进服务定义。
func validLastArgValue(key, v string) bool {
	if v == "" {
		return true
	}
	switch key {
	case "NODE_NAME", "ARGO_AUTH": // 节点名可含空格；Argo 凭据 Json 可含空格（消费侧再验）
		return true
	case "SUBSCRIBE", "SUBSCRIBE_ARGO", "DYNAMIC_SUB", "AUTO_UPDATE", "ARGO", "WARP":
		return v == "true" || v == "false"
	case "HY2_UP", "HY2_DOWN":
		n, err := strconv.Atoi(v)
		return err == nil && n >= 0 && n <= 100000
	case "SERVER_IP":
		return net.ParseIP(strings.Trim(v, "[]")) != nil
	case "AGENT_URL", "CLIENT_TEMPLATE":
		return !strings.ContainsAny(v, " \t'\"") && (strings.HasPrefix(v, "https://") || !strings.Contains(v, "://"))
	default:
		return !strings.ContainsAny(v, " \t'\"\\$`")
	}
}

func (a *app) loadLastArgsFile(path string) {
	a.resetLastArgState() // 先清菜单残留，文件缺项不复活旧值
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	fields := a.lastArgFields()
	vals := map[string]string{}
	hasArgo := false
	for _, line := range strings.Split(string(data), "\n") {
		m := lastArgsLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if _, ok := fields[m[1]]; !ok {
			continue
		}
		v := parseShellValue(m[2])
		if hasControl(v) {
			a.warnf("last-args %s 含控制字符，已忽略该项", m[1])
			continue
		}
		if !validLastArgValue(m[1], v) {
			a.warnf("last-args %s 值非法，已忽略该项", m[1])
			continue
		}
		vals[m[1]] = v
		if m[1] == "ARGO" {
			hasArgo = true
		}
	}
	for k, v := range vals {
		if p, ok := fields[k]; ok {
			*p = v
		}
	}
	if !hasArgo {
		a.argo = ""
	}
	if a.argo == "" && a.argoAuth != "" {
		a.argo = "true"
	}
	if a.protocolIntent != "" && !validProtocolList(a.protocolIntent) {
		a.warnf("last-args PROTOCOLS 非法（%s），已忽略，协议以 config 为准", a.protocolIntent)
		a.protocolIntent = ""
	}
	if a.protocolIntent != "" {
		a.protocols = a.protocolIntent
		a.savedProtocols = a.protocolIntent
		a.portMapAligned = a.protocolIntent // PORT_MAP 与意图同序落盘
	} else {
		a.savedProtocols = a.protocols
	}
	a.agentURL = normalizeAgentURL(a.agentURL)
	a.loadedPortMap = a.portMap
	if a.nodeName == "sing-box" {
		a.nodeName = ""
	}
}

func (a *app) ensureDirs() {
	for _, d := range []string{"conf", "sub", "cert", "log"} {
		os.MkdirAll(filepath.Join(a.configDir, d), 0o700)
		os.Chmod(filepath.Join(a.configDir, d), 0o700)
	}
	// 日志可能含 ws path（UUID）等，已有日志收紧到仅 root（目录上方已 700）
	if logs, _ := filepath.Glob(filepath.Join(a.configDir, "log/*.log")); logs != nil {
		for _, l := range logs {
			os.Chmod(l, 0o600)
		}
	}
}

// deriveStateFromConfig 配置即状态：从 conf/config.json 反推（等价 v6.39 bash+jq）。
// config 存在但损坏时置 configCorrupt 标记（不静默当新装），generate 检查后报错。
// 协议以 config 实装为准；仅当 last-args PROTOCOLS 意图比 config 多一个
// vless-ws-tls（Argo 关被跳过）时按意图补回 ws，子集安装不复活协议/端口。
func (a *app) deriveStateFromConfig() {
	a.clearDerivedState() // 先清旧反推值，删协议再加回不复活旧私钥/token
	data, err := os.ReadFile(a.configFile())
	if err != nil {
		if !os.IsNotExist(err) {
			a.configCorrupt, a.configCorruptErr = true, err.Error()
		}
		return
	}
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		a.configCorrupt, a.configCorruptErr = true, "JSON 解析失败: "+err.Error()
		return
	}
	inbounds, _ := root["inbounds"].([]any)
	if len(inbounds) == 0 {
		a.configCorrupt, a.configCorruptErr = true, "inbounds 为空或缺失"
		return
	}
	var tags, ports []string
	uuid, sni, priv := "", "", ""
	obfs, up, down := "", "", ""
	realmURL, realmTok, realmID, realmSTUN := "", "", "", ""
	hasHy2 := false
	seenTag := map[string]bool{}
	for _, iv := range inbounds {
		in, _ := iv.(map[string]any)
		tag, _ := in["tag"].(string)
		if !isSupported(tag) {
			// 手工加的 inbound 不是损坏：跳过不管理（重新生成会覆盖掉，
			// 先警告让用户知道）；只有 JSON 坏/无已知 inbound 才判损坏中止
			a.warnf("config 含未知 inbound tag %q，已跳过（手工 inbound 不受管理，重新生成配置时会被覆盖）", tag)
			continue
		}
		if seenTag[tag] {
			a.configCorrupt, a.configCorruptErr = true, "重复的 inbound tag: "+tag
			return
		}
		seenTag[tag] = true
		tags = append(tags, tag)
		lp, _ := in["listen_port"].(float64)
		if tag == "vless-ws-tls" && int(lp) == argoOriginPort {
			ports = append(ports, "")
		} else if int(lp) < 1 || int(lp) > 65535 {
			a.configCorrupt, a.configCorruptErr = true, tag+" listen_port 非法"
			return
		} else {
			ports = append(ports, strconv.Itoa(int(lp)))
		}
		if uuid == "" {
			if users, ok := in["users"].([]any); ok {
				for _, uv := range users {
					u, _ := uv.(map[string]any)
					for _, k := range []string{"uuid", "password", "username"} {
						if s, ok := u[k].(string); ok && s != "" {
							uuid = s
							break
						}
					}
					if uuid != "" {
						break
					}
				}
			}
			if uuid == "" {
				// 纯 snell 无 users，UUID 即 psk
				uuid, _ = in["psk"].(string)
			}
		}
		tls, _ := in["tls"].(map[string]any)
		if sni == "" && (tag == "xtls-reality" || tag == "anytls-reality" || tag == "hysteria2" || tag == "tuic") {
			sni, _ = tls["server_name"].(string)
		}
		if r, ok := tls["reality"].(map[string]any); ok {
			if priv == "" {
				priv, _ = r["private_key"].(string)
			}
			// ShortID 各协议独立读回（xtls/anytls 不共用）
			switch sid := r["short_id"].(type) {
			case []any:
				if len(sid) > 0 {
					if str, ok := sid[0].(string); ok && validShortID(str) {
						a.derivedShortIDs[tag] = str
					}
				}
			case string:
				if validShortID(sid) {
					a.derivedShortIDs[tag] = sid
				}
			}
		}
		if tag == "anytls-reality" {
			if raw, ok := in["padding_scheme"].([]any); ok {
				var scheme []string
				for _, v := range raw {
					if s, ok := v.(string); ok {
						scheme = append(scheme, s)
					}
				}
				if validAnyTLSPaddingScheme(scheme) {
					a.derivedAnyTLSPad = scheme // 存量方案复用，不每次轮换
				}
			}
		}
		if tag == "vless-ws-tls" {
			if tr, ok := in["transport"].(map[string]any); ok {
				if path, ok := tr["path"].(string); ok && validWsPath(path) {
					a.derivedWsPath = path // 旧 path（含旧 UUID 式）复用，不断现有链
				}
			}
		}
		if tag == "hysteria2" {
			hasHy2 = true
			if o, ok := in["obfs"].(map[string]any); ok {
				obfs, _ = o["type"].(string)
				a.derivedObfsPass, _ = o["password"].(string)
			}
			if obfs == "" {
				obfs = "none"
			}
			// 存量入站带宽是旧服务端语义（up=服务端上行=客户端下行），
			// 读回时互换为客户端语义；新版入站不再写带宽。
			if v, ok := in["down_mbps"].(float64); ok {
				up = strconv.Itoa(int(v))
			}
			if v, ok := in["up_mbps"].(float64); ok {
				down = strconv.Itoa(int(v))
			}
			if r, ok := in["realm"].(map[string]any); ok {
				realmURL, _ = r["server_url"].(string)
				realmTok, _ = r["token"].(string)
				realmID, _ = r["realm_id"].(string)
				if st, ok := r["stun_servers"].([]any); ok {
					var ss []string
					for _, s := range st {
						if str, ok := s.(string); ok {
							ss = append(ss, str)
						}
					}
					realmSTUN = strings.Join(ss, ",")
				}
			}
		}
	}
	if len(tags) == 0 {
		a.configCorrupt, a.configCorruptErr = true, "inbounds 无已知协议（全为未知 tag）"
		return
	}
	origTags := strings.Join(tags, ",")
	// 存量 config 入站顺序可能是旧协议序（v7.15 重排序前）或字母输入序：
	// 按协议名归一化为当前表顺序，端口随协议走。
	order := make([]int, len(tags))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(x, y int) bool {
		return protoIndex(tags[order[x]]) < protoIndex(tags[order[y]])
	})
	cTags := make([]string, len(tags))
	cPorts := make([]string, len(tags))
	for i, j := range order {
		cTags[i], cPorts[i] = tags[j], ports[j]
	}
	tags, ports = cTags, cPorts
	dProtos := strings.Join(tags, ",")
	final, finalPorts := dProtos, ports
	if a.protocolIntent != "" && a.protocolIntent != dProtos &&
		hasProto(a.protocolIntent, "vless-ws-tls") && !hasProto(dProtos, "vless-ws-tls") &&
		sameProtoSet(removeProto(a.protocolIntent, "vless-ws-tls"), dProtos) {
		// 意图只比实装多 ws（Argo 关跳过）：补回 ws 意图，端口按名对齐
		final = a.protocolIntent
		finalPorts = strings.Split(remapPortsFor(dProtos, strings.Join(ports, ","), final), ",")
	}
	a.protocols, a.savedProtocols = final, final
	if dPorts := strings.Join(finalPorts, ","); dPorts == defaultPortsFor(final) {
		a.ports = ""
	} else {
		a.ports = dPorts
	}
	// PORT_MAP 按名 remap：对齐基准为意图（新格式）或 config 原序（旧格式）
	if a.portMap != "" && !a.portMapCanon {
		aligned := a.portMapAligned
		if aligned == "" {
			aligned = origTags
		}
		if aligned != final {
			a.portMap = trimJoined(strings.Split(remapPortsFor(aligned, a.portMap, final), ","))
		}
	}
	a.portMapAligned, a.portMapCanon, a.loadedPortMap = final, true, a.portMap
	if uuid != "" {
		a.uuidOverride = uuid
	}
	if sni == "" && seenTag["naive"] {
		// naive 服务端 tls 无 server_name：SNI 在 cert_200 SAN（签发时写入）
		for _, name := range []string{"cert/cert_200.pem", "cert/cert.pem"} {
			if c := parseCertFile(filepath.Join(a.configDir, name)); c != nil && len(c.DNSNames) > 0 {
				sni = c.DNSNames[0]
				break
			}
		}
	}
	if sni != "" {
		a.sni = sni
	}
	if priv != "" {
		a.realityPriv = priv
		a.realityPub = realityPubFromPriv(priv) // 恒由私钥推导，不读 sub/sing-box.json
	}
	if hasHy2 {
		if obfs != "" {
			a.hy2Obfs = obfs
		}
		if up == "" && down == "" {
			// 新版入站无带宽：从客户端配置 outbound 读回（客户端语义直读），
			// 再没有则保留 last-args 已加载值，不清零。
			up, down = a.derivedHy2ClientBW()
		}
		if up != "" || down != "" {
			a.hy2Up, a.hy2Down = up, down
		}
		if realmURL != "" {
			a.hy2Realm = "true"
			a.hy2RealmURL, a.hy2RealmToken, a.hy2RealmID, a.hy2RealmSTUN = realmURL, realmTok, realmID, realmSTUN
		} else {
			a.hy2Realm = "false"
		}
	}
	if exp, ok := root["experimental"].(map[string]any); ok {
		if _, ok := exp["clash_api"]; ok {
			a.stats = "true"
		} else {
			a.stats = "false"
		}
	} else {
		a.stats = "false"
	}
	if b, err := os.ReadFile(filepath.Join(a.configDir, ".subscribe-token")); err == nil && len(b) > 0 {
		a.subscribeToken = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(filepath.Join(a.configDir, ".stats-secret")); err == nil && len(b) > 0 {
		a.statsSecret = strings.TrimSpace(string(b))
	}
	a.enforceRealmIDNotUUID() // 存量 realm_id==UUID 强制轮换
}

// validWsPath ws path 格式：/xxx-vless（后缀兼容 main watcher 按 config 读 path）
func validWsPath(p string) bool {
	if !strings.HasPrefix(p, "/") || !strings.HasSuffix(p, "-vless") || len(p) > 128 || hasControl(p) {
		return false
	}
	for _, ch := range p[1:] {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' ||
			ch == '-' || ch == '_' || ch == '.' || ch == '~') {
			return false
		}
	}
	return len(p) > len("/-vless")
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// lastArgRow saveLastArgs 的一行（always=空也写，带默认值）。
type lastArgRow struct {
	key, val string
	always   bool
}

// lastArgRows 落盘行表：键集须与 lastArgFields 一一对应（cli_test 守）。
func (a *app) lastArgRows(sip, intent string) []lastArgRow {
	return []lastArgRow{
		{"PROTOCOLS", intent, false},
		{"SERVER_IP", sip, false},
		{"HY2_HOPPING", a.hy2Hopping, false},
		{"HY2_UP", a.hy2Up, false},
		{"HY2_DOWN", a.hy2Down, false},
		{"PORT_MAP", a.portMap, false},
		{"CDN", a.cdn, false},
		{"CDN_PORT", a.cdnPort, false},
		{"SUBSCRIBE", strOr(a.subscribe, "true"), true},
		{"SUBSCRIBE_ARGO", strOr(a.subscribeArgo, "true"), true},
		{"DYNAMIC_SUB", strOr(a.dynamicSub, "false"), true},
		{"AUTO_UPDATE", strOr(a.autoUpdate, "false"), true},
		{"WARP", strOr(a.warp, "false"), true},
		{"ARGO", strOr(a.argo, "false"), true},
		{"ARGO_DOMAIN", a.argoDomain, false},
		{"ARGO_AUTH", a.argoAuth, false},
		{"NODE_NAME", a.nodeName, false},
		{"AGENT_URL", a.agentURL, false},
		{"CLIENT_TEMPLATE", a.clientTemplate, false},
	}
}

func (a *app) saveLastArgs() {
	os.MkdirAll(filepath.Join(a.configDir, "conf"), 0o755)
	var b strings.Builder
	b.WriteString("# sing-box 最小状态（自动生成；端口/凭证等从 conf/config.json 反推，PROTOCOLS 存生成意图，此文件只存不可反推项，含 Argo 凭据勿外传）\n")
	sip := a.serverIP
	if sip == "" {
		sip = a.genServerIP
	}
	if net.ParseIP(strings.Trim(sip, "[]")) == nil {
		sip = "" // 占位符/非法 IP 不落盘，下次重新探测
	} else {
		sip = net.ParseIP(strings.Trim(sip, "[]")).String()
	}
	intent := a.protocolIntent
	if len(a.protosArr) > 0 {
		intent = strings.Join(a.protosArr, ",")
	} else if validProtocolList(a.protocols) {
		intent = a.protocols
	}
	if !validProtocolList(intent) {
		intent = ""
	}
	// 所有值一律 shellQuote（load 的 parseShellValue 兼容带引号/裸值旧格式）；
	// always=空也写（带默认值）。含控制字符的值拒绝落盘（防换行注入伪造行）。
	rows := a.lastArgRows(sip, intent)
	for _, r := range rows {
		if r.val == "" && !r.always {
			continue
		}
		if hasControl(r.val) {
			a.warnf("last-args %s 含控制字符，拒绝保存该项", r.key)
			continue
		}
		fmt.Fprintf(&b, "%s=%s\n", r.key, shellQuote(r.val))
	}
	dst := filepath.Join(a.configDir, "conf/last-args.conf")
	if err := writeFileAtomicSys(dst, []byte(b.String()), 0o600); err != nil {
		a.warnf("保存 last-args 失败: %v", err)
	}
	if intent != "" {
		a.protocolIntent = intent
		a.portMapAligned, a.loadedPortMap = intent, a.portMap
	}
}
func strOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// derivedHy2ClientBW 从客户端配置 sub/sing-box.json 的 hy2 outbound
// 读回带宽上报（客户端语义：up=客户端上行、down=客户端下行）。
func (a *app) derivedHy2ClientBW() (string, string) {
	data, err := os.ReadFile(filepath.Join(a.configDir, "sub/sing-box.json"))
	if err != nil {
		return "", ""
	}
	var root map[string]any
	if json.Unmarshal(data, &root) != nil {
		return "", ""
	}
	outs, _ := root["outbounds"].([]any)
	for _, o := range outs {
		m, _ := o.(map[string]any)
		if m["type"] != "hysteria2" {
			continue
		}
		var up, down string
		if v, ok := m["up_mbps"].(float64); ok && v > 0 {
			up = strconv.Itoa(int(v))
		}
		if v, ok := m["down_mbps"].(float64); ok && v > 0 {
			down = strconv.Itoa(int(v))
		}
		return up, down
	}
	return "", ""
}

func (a *app) loadLastArgs() {
	f := filepath.Join(a.configDir, "conf/last-args.conf")
	if _, err := os.Stat(f); err == nil {
		a.loadLastArgsFile(f)
		a.infof("已沿用上次参数 %s（--fresh 可忽略）", f)
	} else {
		a.resetLastArgState() // 无参数记忆也清菜单残留，恒 derive 以 config 为准
	}
	a.deriveStateFromConfig()
}

// loadLastArgsIfExists 只读场景（sb -n / sb -t）：有 last-args 就加载，
// 返回是否存在；状态反推由调用方按需 deriveStateFromConfig。
func (a *app) loadLastArgsIfExists() bool {
	f := filepath.Join(a.configDir, "conf/last-args.conf")
	if _, err := os.Stat(f); err != nil {
		a.resetLastArgState() // 文件没了菜单旧值也不复活，调用方 derive 以 config 为准
		return false
	}
	a.loadLastArgsFile(f)
	return true
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}
func randUUID() string {
	if b, err := os.ReadFile("/proc/sys/kernel/random/uuid"); err == nil {
		return strings.TrimSpace(string(b))
	}
	raw := make([]byte, 16)
	rand.Read(raw)
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
}

// 命令行参数：usage 文案、flag 表与 parseArgs 解析。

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
