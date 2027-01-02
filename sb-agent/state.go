package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// 参数记忆与状态反推：last-args 读写、从 config.json 反推协议/端口/凭证（config-as-state）。

// ---------- 参数记忆 / 状态反推 ----------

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
	for _, d := range settingDefs { // last-args 字段整表清回环境/默认值
		if d.lastArg != "" {
			d.set(a, d.get(fresh))
		}
	}
	a.cdnHost = ""
	a.genBackup, a.genSnaps = "", nil // 新一轮 load=上次 generate 已结算，释放回滚快照
	a.nodeManual, a.nodeForceAuto, a.warpForce, a.cliPortsSet = false, false, false, false
	a.serverIPOver = fresh.serverIPOver
	a.ports = fresh.ports // 菜单残留端口清回 PORTS env/默认，CLI --ports 在 load 后应用
	a.protocols, a.savedProtocols = defaultProtocols(), ""
	a.portMapCanon, a.portMapAligned, a.loadedPortMap = false, "", ""
	a.argoEnabled, a.argoTunnel, a.subscribeEnabled = false, false, false
	a.argoType, a.argoRuns, a.argoDomainEff, a.templateSource = "", "", "", ""
}

// clearDerivedState derive 前清掉 config/token 文件反推字段：删掉某协议
// 后再加回，旧 Reality 私钥/UUID/token/混淆密码等不得从内存复活，
// 一律以当前 config 为准、缺失即重新生成。protocolIntent/portMap 等
// last-args 字段不在此清（derive 要用它们对齐），由 resetLastArgState 管。
func (a *app) clearDerivedState() {
	fresh := newApp()
	a.genCtx = genCtx{derivedShortIDs: map[string]string{}} // 反推凭证/生成上下文整组清零
	for _, d := range settingDefs {                         // config 反推覆盖的设置清回环境/默认值
		if d.derived {
			d.set(a, d.get(fresh))
		}
	}
	a.protocols, a.savedProtocols = defaultProtocols(), ""
	a.ports = fresh.ports // PORTS env（第 4 通道）：无 config 首装生效，有 config 时 derive 覆盖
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

var lastArgsLineRe = regexp.MustCompile(`^([A-Z_0-9]+)=(.*)$`)

func parseLastArgsLine(line string) (string, string, bool) {
	m := lastArgsLineRe.FindStringSubmatch(line)
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

func (a *app) loadLastArgsFile(path string) {
	a.resetLastArgState() // 先清菜单残留，文件缺项不复活旧值
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	fields := lastArgFields()
	vals := map[string]string{}
	hasArgo := false
	for _, line := range strings.Split(string(data), "\n") {
		key, rawVal, ok := parseLastArgsLine(line)
		if !ok {
			continue
		}
		if _, ok := fields[key]; !ok {
			continue
		}
		if key == "ARGO" {
			hasArgo = true // 见键即记：值非法也不走 auth 推断误开隧道
		}
		v := parseShellValue(rawVal)
		bad := ""
		if hasControl(v) {
			bad = "含控制字符"
		} else if !validLastArgValue(key, v) {
			bad = "值非法"
		}
		if bad != "" {
			// 三态非法 fail-closed：显式置关，不留默认 true 重开
			// 隧道/订阅，也不走 ARGO_AUTH 推断；重复键后写覆盖。
			if fields[key].triField != nil {
				a.warnf("last-args %s %s，已按关闭处理（只认 true/false）", key, bad)
				vals[key] = "false"
			} else {
				a.warnf("last-args %s %s，已忽略该项", key, bad)
			}
			continue
		}
		vals[key] = v
	}
	for k, v := range vals {
		if d, ok := fields[k]; ok {
			d.set(a, v)
		}
	}
	if !hasArgo {
		a.argo = triUnset
	}
	if a.argo == triUnset && a.argoAuth != "" {
		a.argo = triTrue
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
	for _, d := range []string{a.confDir(), a.subDir(), a.certDir(), a.logDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			a.warnf("创建目录失败 %s：%v", d, err)
			continue
		}
		// 含凭证/token 的目录收紧失败不能静默降级
		if err := os.Chmod(d, 0o700); err != nil {
			a.warnf("目录权限收紧失败 %s（应为 700）：%v", d, err)
		}
	}
	// 日志可能含 ws path（UUID）等，已有日志收紧到仅 root（目录上方已 700）
	if logs, _ := filepath.Glob(a.logGlob()); logs != nil {
		for _, l := range logs {
			if err := os.Chmod(l, 0o600); err != nil {
				a.warnf("日志权限收紧失败 %s（应为 600）：%v", l, err)
			}
		}
	}
}

// deriveStateFromConfig 配置即状态：从 conf/config.json 反推（等价 v6.39 bash+jq）。
// config 存在但损坏时置 configCorrupt 标记（不静默当新装），generate 检查后报错。
// 协议以 config 实装为准；仅当 last-args PROTOCOLS 意图比 config 多一个
// vless-ws-tls（Argo 关被跳过）时按意图补回 ws，子集安装不复活协议/端口。
//
// 解析用带 json tag 的结构体，未知字段天然容忍（手工 inbound 字段、
// sing-box 新字段都不报错）；字段类型不符时 flex* 类型按旧 map 断言
// 语义降级为零值/跳过，不把整个 config 判损坏（损坏判定只留给
// JSON 本身坏、inbounds 空/无已知协议、重复 tag、listen_port 非法）。
// 协议专属反推走 protoDefs.derive 钩子，通用反推（uuid/psk、
// reality 私钥/ShortID）留在主循环——reality 块出现在任何已知
// tag 上都读回，与旧实现一致。

// flexString 只认 JSON 字符串，其余类型降级为空串。
type flexString string

func (s *flexString) UnmarshalJSON(data []byte) error {
	var v string
	if json.Unmarshal(data, &v) == nil {
		*s = flexString(v)
	}
	return nil
}

// flexFloat 只认 JSON 数字；ok 区分缺失/类型不符与数字 0。
type flexFloat struct {
	v  float64
	ok bool
}

func (f *flexFloat) UnmarshalJSON(data []byte) error {
	var v *float64 // null 不算数字（旧断言失败同义），不能当 0
	if json.Unmarshal(data, &v) == nil && v != nil {
		f.v, f.ok = *v, true
	}
	return nil
}

// flexStringList 只认 JSON 数组，保留其中字符串元素（非字符串跳过）。
type flexStringList []string

func (l *flexStringList) UnmarshalJSON(data []byte) error {
	var raw []json.RawMessage
	if json.Unmarshal(data, &raw) != nil {
		return nil
	}
	for _, e := range raw {
		var s *string // null 不是字符串元素，跳过（旧断言失败同义）
		if json.Unmarshal(e, &s) == nil && s != nil {
			*l = append(*l, *s)
		}
	}
	return nil
}

// flexShortID reality short_id 两种形态：字符串或字符串数组（取首个）。
type flexShortID string

func (s *flexShortID) UnmarshalJSON(data []byte) error {
	var v string
	if json.Unmarshal(data, &v) == nil {
		*s = flexShortID(v)
		return nil
	}
	var arr []json.RawMessage
	if json.Unmarshal(data, &arr) == nil && len(arr) > 0 {
		if json.Unmarshal(arr[0], &v) == nil {
			*s = flexShortID(v)
		}
	}
	return nil
}

// cfgUser/cfgTLS/cfgInbound 只声明反推要读的字段；元素/子对象
// 不是 JSON 对象时整段降级零值（旧 map 断言失败同义）。
type cfgUser struct {
	UUID     flexString `json:"uuid"`
	Password flexString `json:"password"`
	Username flexString `json:"username"`
}

func (u *cfgUser) UnmarshalJSON(data []byte) error {
	type plain cfgUser
	var v plain
	if json.Unmarshal(data, &v) == nil {
		*u = cfgUser(v)
	}
	return nil
}

type cfgReality struct {
	PrivateKey flexString  `json:"private_key"`
	ShortID    flexShortID `json:"short_id"`
}

func (r *cfgReality) UnmarshalJSON(data []byte) error {
	type plain cfgReality
	var v plain
	if json.Unmarshal(data, &v) == nil {
		*r = cfgReality(v)
	}
	return nil
}

type cfgTLS struct {
	ServerName flexString  `json:"server_name"`
	Reality    *cfgReality `json:"reality"`
}

func (t *cfgTLS) UnmarshalJSON(data []byte) error {
	type plain cfgTLS
	var v plain
	if json.Unmarshal(data, &v) == nil {
		*t = cfgTLS(v)
	}
	return nil
}

// flexUsers users 非数组时降级为空（tag 等其余字段不受影响）。
type flexUsers []cfgUser

func (u *flexUsers) UnmarshalJSON(data []byte) error {
	var v []cfgUser
	if json.Unmarshal(data, &v) == nil {
		*u = v
	}
	return nil
}

type cfgTransport struct {
	Path flexString `json:"path"`
}

func (t *cfgTransport) UnmarshalJSON(data []byte) error {
	type plain cfgTransport
	var v plain
	if json.Unmarshal(data, &v) == nil {
		*t = cfgTransport(v)
	}
	return nil
}

type cfgObfs struct {
	Type     flexString `json:"type"`
	Password flexString `json:"password"`
}

func (o *cfgObfs) UnmarshalJSON(data []byte) error {
	type plain cfgObfs
	var v plain
	if json.Unmarshal(data, &v) == nil {
		*o = cfgObfs(v)
	}
	return nil
}

type cfgRealm struct {
	ServerURL   flexString     `json:"server_url"`
	Token       flexString     `json:"token"`
	RealmID     flexString     `json:"realm_id"`
	STUNServers flexStringList `json:"stun_servers"`
}

func (r *cfgRealm) UnmarshalJSON(data []byte) error {
	type plain cfgRealm
	var v plain
	if json.Unmarshal(data, &v) == nil {
		*r = cfgRealm(v)
	}
	return nil
}

type cfgInbound struct {
	Tag           flexString     `json:"tag"`
	ListenPort    flexFloat      `json:"listen_port"`
	Users         flexUsers      `json:"users"`
	PSK           flexString     `json:"psk"`
	TLS           *cfgTLS        `json:"tls"`
	PaddingScheme flexStringList `json:"padding_scheme"`
	Transport     *cfgTransport  `json:"transport"`
	Obfs          *cfgObfs       `json:"obfs"`
	UpMbps        flexFloat      `json:"up_mbps"`
	DownMbps      flexFloat      `json:"down_mbps"`
	Realm         *cfgRealm      `json:"realm"`
}

func (in *cfgInbound) UnmarshalJSON(data []byte) error {
	type plain cfgInbound
	var v plain
	if json.Unmarshal(data, &v) == nil {
		*in = cfgInbound(v)
	}
	return nil
}

// cfgRoot inbounds/experimental 非预期形态时降级为空（旧断言失败同义：
// inbounds 空判损坏、experimental 缺失判 stats 关）。
type cfgRoot struct {
	Inbounds     []cfgInbound `json:"inbounds"`
	Experimental *struct {
		ClashAPI json.RawMessage `json:"clash_api"`
	} `json:"experimental"`
}

func (r *cfgRoot) UnmarshalJSON(data []byte) error {
	type plain cfgRoot
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		// 字段类型不符（如 inbounds 是字符串）不算 JSON 损坏，
		// 逐字段宽容重读；JSON 本身坏由调用方 probe 先行把关。
		var raw map[string]json.RawMessage
		if json.Unmarshal(data, &raw) != nil {
			return nil
		}
		if b, ok := raw["inbounds"]; ok {
			_ = json.Unmarshal(b, &v.Inbounds)
		}
		if b, ok := raw["experimental"]; ok {
			_ = json.Unmarshal(b, &v.Experimental)
		}
	}
	*r = cfgRoot(v)
	return nil
}

// deriveState 一次反推的中间量；deferred 是须等全部 inbound 扫完
// 才跑的钩子（如 naive 从证书 SAN 补 SNI，不能抢在 reality 类之前）。
type deriveState struct {
	uuid, sni, priv    string
	obfs, up, down     string
	realmURL, realmTok string
	realmID, realmSTUN string
	hasHy2             bool
	deferred           []func()
}

// deriveSNI reality 类/hy2/tuic 的 SNI 读回（首个非空为准）。
func deriveSNI(_ *app, st *deriveState, in *cfgInbound) {
	if st.sni == "" && in.TLS != nil {
		st.sni = string(in.TLS.ServerName)
	}
}

// deriveAnyTLS SNI + padding_scheme 存量方案读回复用，不轮换。
func deriveAnyTLS(a *app, st *deriveState, in *cfgInbound) {
	deriveSNI(a, st, in)
	if validAnyTLSPaddingScheme(in.PaddingScheme) {
		a.derivedAnyTLSPad = in.PaddingScheme
	}
}

// deriveWS ws path 读回（旧 path 含旧 UUID 式复用，不断现有链）。
func deriveWS(a *app, _ *deriveState, in *cfgInbound) {
	if in.Transport != nil && validWSPath(string(in.Transport.Path)) {
		a.derivedWSPath = string(in.Transport.Path)
	}
}

// deriveNaive naive 服务端 tls 无 server_name：SNI 在 cert_200 SAN
// （签发时写入），全部 inbound 扫完仍无 SNI 才补（deferred）。
func deriveNaive(a *app, st *deriveState, _ *cfgInbound) {
	st.deferred = append(st.deferred, func() {
		if st.sni != "" {
			return
		}
		for _, name := range []string{a.cert200File(), a.certFile()} {
			if c := parseCertFile(name); c != nil && len(c.DNSNames) > 0 {
				st.sni = c.DNSNames[0]
				break
			}
		}
	})
}

// deriveHy2 混淆/带宽/realm 读回；应用（写回 a.hy2*）在主循环后
// 统一做（带宽缺失时还要查客户端配置，见 deriveStateFromConfig）。
func validBWFloat(v float64) bool { return v == float64(int(v)) && v >= 0 && v <= 100000 }

func deriveHy2(a *app, st *deriveState, in *cfgInbound) {
	deriveSNI(a, st, in)
	st.hasHy2 = true
	if in.Obfs != nil {
		st.obfs = string(in.Obfs.Type)
		a.derivedObfsPass = string(in.Obfs.Password)
	}
	if st.obfs == "" {
		st.obfs = "none"
	}
	// 存量入站带宽是旧服务端语义（up=服务端上行=客户端下行），
	// 读回时互换为客户端语义；新版入站不再写带宽。
	if in.DownMbps.ok && validBWFloat(in.DownMbps.v) {
		st.up = strconv.Itoa(int(in.DownMbps.v))
	}
	if in.UpMbps.ok && validBWFloat(in.UpMbps.v) {
		st.down = strconv.Itoa(int(in.UpMbps.v))
	}
	if in.Realm != nil {
		st.realmURL = string(in.Realm.ServerURL)
		st.realmTok = string(in.Realm.Token)
		st.realmID = string(in.Realm.RealmID)
		st.realmSTUN = strings.Join(in.Realm.STUNServers, ",")
	}
}

func (a *app) deriveStateFromConfig() {
	a.clearDerivedState() // 先清旧反推值，删协议再加回不复活旧私钥/token
	data, err := os.ReadFile(a.configFile())
	if err != nil {
		if !os.IsNotExist(err) {
			a.configCorrupt, a.configCorruptErr = true, err.Error()
		}
		return
	}
	// 先按旧实现探一遍顶层形态：JSON 坏/顶层非对象判损坏，
	// 错误文案与旧 map 解析逐字一致；字段级类型不符不算损坏，
	// 由下面结构体 flex 降级。
	var probe map[string]any
	if err := json.Unmarshal(data, &probe); err != nil {
		a.configCorrupt, a.configCorruptErr = true, "JSON 解析失败: "+err.Error()
		return
	}
	var root cfgRoot
	_ = json.Unmarshal(data, &root) // flex 降级不报错；未知字段容忍
	if len(root.Inbounds) == 0 {
		a.configCorrupt, a.configCorruptErr = true, "inbounds 为空或缺失"
		return
	}
	var tags, ports []string
	st := &deriveState{}
	seenTag := map[string]bool{}
	for i := range root.Inbounds {
		in := &root.Inbounds[i]
		tag := string(in.Tag)
		def, ok := protoByName(tag)
		if !ok {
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
		lp := in.ListenPort.v
		if lp != float64(int(lp)) {
			a.configCorrupt, a.configCorruptErr = true, tag+" listen_port 非整数"
			return
		}
		if tag == "vless-ws-tls" && int(lp) == argoOriginPort {
			ports = append(ports, "")
		} else if int(lp) < 1 || int(lp) > 65535 {
			a.configCorrupt, a.configCorruptErr = true, tag+" listen_port 非法"
			return
		} else {
			ports = append(ports, strconv.Itoa(int(lp)))
		}
		if st.uuid == "" {
			for _, u := range in.Users {
				for _, s := range []flexString{u.UUID, u.Password, u.Username} {
					if s != "" {
						st.uuid = string(s)
						break
					}
				}
				if st.uuid != "" {
					break
				}
			}
			if st.uuid == "" {
				st.uuid = string(in.PSK) // 纯 snell 无 users，UUID 即 psk
			}
		}
		if def.derive != nil {
			def.derive(a, st, in)
		}
		if in.TLS != nil && in.TLS.Reality != nil {
			if st.priv == "" {
				st.priv = string(in.TLS.Reality.PrivateKey)
			}
			// ShortID 各协议独立读回（xtls/anytls 不共用）
			if sid := string(in.TLS.Reality.ShortID); validShortID(sid) {
				a.derivedShortIDs[tag] = sid
			}
		}
	}
	if len(tags) == 0 {
		a.configCorrupt, a.configCorruptErr = true, "inbounds 无已知协议（全为未知 tag）"
		return
	}
	for _, fn := range st.deferred {
		fn()
	}
	origTags := strings.Join(tags, ",")
	// 存量 config 入站顺序可能是旧协议序（v7.15 重排序前）或字母输入序：
	// 按协议名归一化为当前表顺序，端口随协议走。
	order := make([]int, len(tags))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(x, y int) int { return protoIndex(tags[x]) - protoIndex(tags[y]) })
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
	if st.uuid != "" {
		a.uuidOverride = st.uuid
	}
	if st.sni != "" {
		a.sni = st.sni
	}
	if st.priv != "" {
		a.realityPriv = st.priv
		a.realityPub = realityPubFromPriv(st.priv) // 恒由私钥推导，不读 sub/sing-box.json
	}
	if st.hasHy2 {
		if st.obfs != "" {
			a.hy2Obfs = st.obfs
		}
		if st.up == "" && st.down == "" {
			// 新版入站无带宽：从客户端配置 outbound 读回（客户端语义直读），
			// 再没有则保留 last-args 已加载值，不清零。
			st.up, st.down = a.derivedHy2ClientBW()
		}
		if st.up != "" || st.down != "" {
			a.hy2Up, a.hy2Down = st.up, st.down
		}
		if st.realmURL != "" {
			a.hy2Realm = triTrue
			a.hy2RealmURL, a.hy2RealmToken, a.hy2RealmID, a.hy2RealmSTUN = st.realmURL, st.realmTok, st.realmID, st.realmSTUN
		} else {
			a.hy2Realm = triFalse
		}
	}
	if root.Experimental != nil && len(root.Experimental.ClashAPI) > 0 &&
		root.Experimental.ClashAPI[0] == '{' {
		a.stats = triTrue // clash_api:null/false 不算开
	} else {
		a.stats = triFalse
	}
	if b, err := os.ReadFile(a.subscribeTokenFile()); err == nil && len(b) > 0 {
		a.subscribeToken = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(a.statsSecretFile()); err == nil && len(b) > 0 {
		a.statsSecret = strings.TrimSpace(string(b))
	}
	a.enforceRealmIDNotUUID() // 存量 realm_id==UUID 强制轮换
}

// validWSPath ws path 格式：/xxx-vless（后缀兼容 main watcher 按 config 读 path）
func validWSPath(p string) bool {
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

func (a *app) saveLastArgs() bool {
	var b strings.Builder
	b.WriteString("# sing-box 最小状态（自动生成；端口/凭证等从 conf/config.json 反推，PROTOCOLS 存生成意图，此文件只存不可反推项，含 Argo 凭据勿外传）\n")
	sip := a.serverIP
	if sip == "" {
		sip = a.genServerIP
	}
	if ip, ok := parseIP(strings.Trim(sip, "[]")); !ok {
		sip = "" // 占位符/非法 IP 不落盘，下次重新探测
	} else {
		sip = ip.Unmap().String()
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
			a.warnf("last-args %s 含控制字符，拒绝保存（全有全无，不写部分状态）", r.key)
			return false
		}
		fmt.Fprintf(&b, "%s=%s\n", r.key, shellQuote(r.val))
	}
	if err := os.MkdirAll(a.confDir(), 0o755); err != nil {
		a.warnf("保存 last-args 失败: %v", err)
		return false
	}
	if err := writeFileAtomicSys(a.lastArgsFile(), []byte(b.String()), 0o600); err != nil {
		a.warnf("保存 last-args 失败: %v", err)
		return false
	}
	if intent != "" {
		a.protocolIntent = intent
		a.portMapAligned, a.loadedPortMap = intent, a.portMap
	}
	return true
}
func strOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// cfgOutboundBW 客户端配置 outbound 里只读 hy2 带宽三字段；
// 元素非对象降级零值跳过（旧 map 断言同义）。
type cfgOutboundBW struct {
	Type     flexString `json:"type"`
	UpMbps   flexFloat  `json:"up_mbps"`
	DownMbps flexFloat  `json:"down_mbps"`
}

func (o *cfgOutboundBW) UnmarshalJSON(data []byte) error {
	type plain cfgOutboundBW
	var v plain
	if json.Unmarshal(data, &v) == nil {
		*o = cfgOutboundBW(v)
	}
	return nil
}

// derivedHy2ClientBW 从客户端配置 sub/sing-box.json 的 hy2 outbound
// 读回带宽上报（客户端语义：up=客户端上行、down=客户端下行）。
func (a *app) derivedHy2ClientBW() (string, string) {
	data, err := os.ReadFile(a.clientConfigFile())
	if err != nil {
		return "", ""
	}
	var root struct {
		Outbounds []cfgOutboundBW `json:"outbounds"`
	}
	if json.Unmarshal(data, &root) != nil {
		return "", ""
	}
	for _, o := range root.Outbounds {
		if o.Type != "hysteria2" {
			continue
		}
		var up, down string
		if o.UpMbps.ok && validBWFloat(o.UpMbps.v) && o.UpMbps.v > 0 {
			up = strconv.Itoa(int(o.UpMbps.v))
		}
		if o.DownMbps.ok && validBWFloat(o.DownMbps.v) && o.DownMbps.v > 0 {
			down = strconv.Itoa(int(o.DownMbps.v))
		}
		return up, down
	}
	return "", ""
}

func (a *app) loadLastArgs() {
	f := a.lastArgsFile()
	if _, err := os.Stat(f); err == nil {
		a.loadLastArgsFile(f)
	} else {
		a.resetLastArgState() // 无参数记忆也清菜单残留，恒 derive 以 config 为准
	}
	a.deriveStateFromConfig()
}

// loadLastArgsIfExists 只读场景（sb -n / sb -t）：有 last-args 就加载，
// 返回是否存在；状态反推由调用方按需 deriveStateFromConfig。
func (a *app) loadLastArgsIfExists() bool {
	f := a.lastArgsFile()
	if _, err := os.Stat(f); err != nil {
		a.resetLastArgState() // 文件没了菜单旧值也不复活，调用方 derive 以 config 为准
		return false
	}
	a.loadLastArgsFile(f)
	return true
}

func mustRand(b []byte) {
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		panic("crypto/rand 失败，拒绝生成弱凭证: " + err.Error())
	}
}
func randHex(n int) string {
	b := make([]byte, n)
	mustRand(b)
	return hex.EncodeToString(b)
}
func randUUID() string {
	if b, err := os.ReadFile("/proc/sys/kernel/random/uuid"); err == nil {
		return strings.TrimSpace(string(b))
	}
	raw := make([]byte, 16)
	mustRand(raw)
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
}

// 命令行参数：usage 文案、flag 表与 parseArgs 解析。

// printUsage 散文说明手写保可读性，机械清单（协议字母、
// 全部 flag）从 protoDefs/settingDefs/specialFlags 派生：新增
// 协议/设置自动进 usage，不再靠人记得同步（守卫测试断言
// 每个 flag 与协议字母都在输出里）。
func (a *app) printUsage() {
	letters := make([]string, 0, len(protoDefs)+1)
	letters = append(letters, "a=全选")
	for _, d := range protoDefs {
		letters = append(letters, d.letter+"="+d.name)
	}
	flags := make([]string, 0, len(settingDefs)+len(specialFlags))
	for _, d := range settingDefs {
		if d.flag != "" {
			flags = append(flags, d.flag)
		}
	}
	flags = append(flags, specialFlags...)
	fmt.Fprintf(a.outW(), `sing-box 安装脚本 %s（%d 协议）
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
协议字母：%s
全部参数：%s
`, scriptVersion, len(protoDefs), a.prog, a.prog, a.prog, a.prog, a.prog, a.configDir, a.configDir,
		strings.Join(letters, " "), strings.Join(flags, " "))
}

func (a *app) setArgoTemp() { a.argo, a.argoDomain, a.argoAuth = triTrue, "", "" }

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
// a.argo 未表态（triUnset）时不动文件。
func (a *app) clearStaleArgoFiles() bool {
	ok := true
	remove := func(names ...string) {
		for _, name := range names {
			if err := os.Remove(name); err != nil && !os.IsNotExist(err) {
				a.warnf("清理旧 Argo 凭据文件失败 %s：%v（旧凭据可能残留）", name, err)
				ok = false
			}
		}
	}
	switch {
	case a.argo == triUnset:
		// 未表态：不猜模式，不删
	case !a.argo.or(false):
		remove(a.argoDomainFile(), a.tunnelJSONFile(), a.tunnelYMLFile())
	case a.isArgoJSONAuth():
		remove(a.argoDomainFile())
	default: // Token 固定或临时隧道
		remove(a.tunnelJSONFile(), a.tunnelYMLFile())
	}
	return ok
}

// resetAppAfterUninstall 菜单内卸载后重置内存状态（B2）：旧协议/token/
// Argo 字段不带进下一次安装，菜单保留。路径与 IO 句柄保留
// （含带缓冲的 stdin reader，换掉会丢已缓冲输入）。
func (a *app) resetAppAfterUninstall() {
	fresh := newApp()
	fresh.paths = a.paths
	fresh.runtimeState = runtimeState{ // 只保留主机路径与 IO 句柄，其余整组 fresh
		sysctlConf: a.sysctlConf, binPath: a.binPath, logFile: a.logFile,
		sbPath: a.sbPath, systemdDir: a.systemdDir, initdDir: a.initdDir,
		runDir: a.runDir, prog: a.prog, in: a.in, out: a.out, errOut: a.errOut,
	}
	*a = *fresh
}

// confirmStatsReset sb -t reset / sb -d 重置统计前的确认（低危）：
// 历史用量不可恢复，误敲不直接清零。EOF/非 y 一律取消。
func (a *app) confirmStatsReset() bool {
	ans, ok := a.readLine("确认重置流量统计？累计与按协议统计清零，历史用量不可恢复 [y/N] ")
	if !ok || (ans != "y" && ans != "Y") {
		a.infof("已取消")
		return false
	}
	return true
}
func (a *app) setNodeName(v string, manual bool) {
	a.nodeName, a.nodeManual, a.nodeForceAuto = v, manual, !manual
}
func onOff(v triState) string {
	if v.or(false) {
		return "开"
	}
	return "关"
}
func (a *app) askSNI() bool {
	def := strOr(a.sni, defaultSNI)
	sniIn, ok := a.askInput(fmt.Sprintf("SNI [%s]: ", def), def, vNonempty)
	if !ok {
		return false
	}
	a.sni = sniIn
	return true
}
func (a *app) askCDNChoice() bool {
	def := a.cdn
	if def == "" || def == "off" {
		def = "1"
	}
	cdnIn, ok := a.askInput(fmt.Sprintf("优选序号 1-%d 或域名/IP[:端口] [%s]: ", len(cdnDomains), def), def, vCDNInput)
	if !ok {
		return false
	}
	if !(a.cdn == "" && (cdnIn == "1" || cdnIn == cdnDomains[0])) {
		a.cdn = cdnIn // 空=默认优选（首候选），回车保持原表示
	}
	return true
}
func (a *app) askRealmCreds() bool {
	realmURL, ok := a.askInput(fmt.Sprintf("realm server URL [%s]: ", a.hy2RealmURL), a.hy2RealmURL, vNonempty)
	if !ok {
		return false
	}
	a.hy2RealmURL = realmURL
	realmToken, ok := a.askInput(fmt.Sprintf("realm token [%s]: ", a.hy2RealmToken), a.hy2RealmToken, vNonempty)
	if !ok {
		return false
	}
	a.hy2RealmToken = realmToken
	return true
}

// specialFlags parseArgs 的 switch 单独处理的 flag（可选值/特殊赋值/无值开关）。
var specialFlags = []string{
	"--ports", "--protocol", "--protocols", "--fresh", "--server-ip", "--hy2-realm",
	"--cdn-list", "--argo", "--argo=true", "--argo=false", "--no-argo", "--argo-temp",
	"--agent-url", "--client-template", "--node-name", "--force-config", "--full",
	"-h", "--help",
}

// isKnownFlag 参数解析认得的 flag：紧跟已知 flag 即视为缺值
// （--uuid --sni x 里的 --sni 不是 uuid 的值）。扫 settingDefs
// 与 specialFlags，不建常驻 map。
func isKnownFlag(s string) bool {
	return slices.ContainsFunc(settingDefs, func(d settingDef) bool {
		return d.flag == s && d.kind != kindNone
	}) || slices.Contains(specialFlags, s)
}

// flagValue 取 rest[i] 这个 flag 的值；缺值返回 ok=false。
func flagValue(rest []string, i int) (string, bool) {
	if i+1 >= len(rest) || isKnownFlag(rest[i+1]) {
		return "", false
	}
	return rest[i+1], true
}

// parseArgs 返回 (cmd, statsAction)
func (a *app) parseArgs(args []string) (string, string) {
	a.protocols = defaultProtocols()
	if len(args) > 0 && args[0] == "--cdn-list" {
		a.listCDN()
		exitNow(0)
	}
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
		a.printUsage()
		exitNow(0)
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
			a.subscribeArgo, a.dynamicSub, a.autoUpdate, a.stats, a.statsSecret = triTrue, triFalse, triFalse, triTrue, ""
			a.warp = triFalse
			a.hy2Realm, a.hy2RealmID = triFalse, ""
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
			a.fatalf(fmt.Sprintf("给 %s 补上值后重跑；sb --help 看用法", arg), "%s 缺少值（后面没有参数或紧跟另一个参数），已中止，未改动任何配置", arg)
		}
		return v
	}
	strFlagDefs := strFlags()
	boolFlagDefs := boolFlags()
	// setting flag 只在 install/generate-config/fast 生效；其余命令
	// （sb -d/-r/菜单/update-agent 等）随后 loadLastArgs/derive 会
	// 覆盖回去，静默吞掉比报错更误导——明确拒绝并指路。
	settingCmd := cmd == "install" || cmd == "generate-config" || cmd == "fast"
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		if !settingCmd && arg != "--full" && arg != "-h" && arg != "--help" && arg != "--cdn-list" {
			if _, ok := strFlagDefs[arg]; ok {
				a.fatalf("改参数用 sb -d 对应项，或 install/generate-config 带此参数重跑", "%s 只对 install/generate-config 生效，%s 命令不接受，已中止，未改动任何配置", arg, cmd)
			}
			if _, ok := boolFlagDefs[arg]; ok {
				a.fatalf("改参数用 sb -d 对应项，或 install/generate-config 带此参数重跑", "%s 只对 install/generate-config 生效，%s 命令不接受，已中止，未改动任何配置", arg, cmd)
			}
			if slices.Contains(specialFlags, arg) {
				a.fatalf("改参数用 sb -d 对应项，或 install/generate-config 带此参数重跑", "%s 只对 install/generate-config 生效，%s 命令不接受，已中止，未改动任何配置", arg, cmd)
			}
		}
		if d, ok := strFlagDefs[arg]; ok {
			d.set(a, need(arg, i))
			i++
			continue
		}
		if d, ok := boolFlagDefs[arg]; ok {
			v := need(arg, i)
			if v != "true" && v != "false" {
				a.fatalf("", "%s 只支持 true|false，当前：%s", arg, v)
			}
			d.set(a, v)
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
				a.fatalf(fmt.Sprintf("字母对照：%s", protoLetterHint), "--protocols 只接受字母（a=全选，b-h 组合如 bcdf），当前：%s", raw)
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
				a.hy2Realm = triState(v)
			case strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://"):
				a.hy2Realm, a.hy2RealmURL = triTrue, v
			default:
				a.fatalf("", "--hy2-realm 只支持 true|false 或 realm server URL，当前：%s", v)
			}
			i++
		case arg == "--cdn-list":
			a.listCDN()
			exitNow(0)
		case arg == "--argo":
			// 可选值：紧跟 true|false 才消费，否则无值=开（不报错）
			if i+1 < len(rest) && (rest[i+1] == "true" || rest[i+1] == "false") {
				a.argo = triState(rest[i+1])
				i++
			} else {
				a.argo = triTrue
			}
		case arg == "--argo=true" || arg == "--argo=false":
			a.argo = triState(strings.TrimPrefix(arg, "--argo="))
		case arg == "--no-argo":
			a.argo = triFalse
		case arg == "--argo-temp":
			a.setArgoTemp()
		case arg == "--agent-url":
			a.agentURL = need(arg, i) // "-" 禁用哨兵原样落盘，守护据此跳过自动更新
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
			exitNow(0)
		default:
			if cliMutatingCmd(cmd, statsAction) {
				a.fatalf("核对参数拼写后重跑；sb --help 看用法", "未知参数：%s（参数打错字不会静默用默认值，已中止）", arg)
			}
			a.warnf("未知参数：%s", arg)
		}
	}
	a.enforceRealmIDNotUUID() // --hy2-realm-id 与 --uuid/存量 UUID 等值也轮换
	return cmd, statsAction
}
