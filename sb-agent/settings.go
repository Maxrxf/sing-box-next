package main

import (
	"strconv"
	"strings"
)

// 状态五通道与优先级（高→低）：
//  1. CLI flag（parseArgs 在 load/derive 后应用，恒胜）；
//  2. config.json 反推（derived 段：协议/端口/SNI/凭证等，
//     config-as-state，存量实装为准）；
//  3. last-args（不可反推的意图/开关，loadLastArgsFile）；
//  4. 环境变量（applySettingDefaults，newApp 时注入）；
//  5. 表内默认值 def。
// 例外：hy2 带宽双源（config 入站旧式/server 不写时读 client
// 出站，见 derive）；守护 flag 是生成时烘焙的通道快照
// （auto-update/dynamic-sub 等，last-args 后改靠守护现读纠正，
// 见 autoUpdateSource）。PORTS env 属第 4 通道：无 config 的
// 首装生效，有 config 时被反推端口覆盖（第 2 通道胜）。
//
// 设置单一事实源：同一设置只在 settingDefs 登记一行，
// flag 表（strFlags/boolFlags）、last-args 读写键（lastArgFields/
// lastArgRows）、字段校验（validLastArgValue）、环境/默认值
// （newApp 经 applySettingDefaults）、resetLastArgState 清理
// 全部由此派生。新增设置加一行即可，键集等价由测试守。
//
// 表序即 lastArgRows 落盘序（lastArg 非空的前段）；其后为
// 不落盘设置（config 反推或特殊 flag 处理）。

type settingKind int

const (
	kindNone settingKind = iota // 无简单 flag（specialFlags 单独处理或无 flag）
	kindStr                     // 字符串 flag，值原样赋值
	kindBool                    // bool flag，只收 true|false
)

type settingDef struct {
	flag, lastArg, env string // flag/lastArg/env 任一为空=该通道不登记
	field              func(*app) *string
	triField           func(*app) *triState // 三态设置用此通道（与 field 二选一）
	kind               settingKind
	def                string // 环境缺省值（env 为空时即初值）
	validator          func(string) bool
	always             string // 非空=落盘时空值写此默认（always 行）
	derived            bool   // clearDerivedState 时从 fresh 恢复（config 反推覆盖）
}

// last-args 字段校验器：防带空格/注入字符值二阶进服务定义。
func validFreeVal(string) bool   { return true } // 节点名/Argo Json 可含空格（消费侧再验）
func validBoolVal(v string) bool { return v == "true" || v == "false" }
func validBWVal(v string) bool {
	n, err := strconv.Atoi(v)
	return err == nil && n >= 0 && n <= 100000
}
func validIPVal(v string) bool { _, ok := parseIP(strings.Trim(v, "[]")); return ok }
func validURLVal(v string) bool {
	return !strings.ContainsAny(v, " \t'\"") && (strings.HasPrefix(v, "https://") || !strings.Contains(v, "://"))
}
func validPlainVal(v string) bool { return !strings.ContainsAny(v, " \t'\"\\$`") }

var settingDefs = []settingDef{
	// last-args 落盘段（表序=落盘序，只存不可反推项；PROTOCOLS 存生成
	// 意图：ws 因 Argo 关被跳过时 config 里没有它，靠意图区分"选了但
	// 跳过"与"子集没选"，derive 以 config 为准、仅按意图补 ws）
	{lastArg: "PROTOCOLS", field: func(a *app) *string { return &a.protocolIntent }, validator: validPlainVal},
	{lastArg: "SERVER_IP", field: func(a *app) *string { return &a.serverIP }, validator: validIPVal},
	{flag: "--hy2-hopping", lastArg: "HY2_HOPPING", env: "HY2_HOPPING", field: func(a *app) *string { return &a.hy2Hopping }, kind: kindStr, validator: validPlainVal},
	{flag: "--hy2-up", lastArg: "HY2_UP", env: "HY2_UP", field: func(a *app) *string { return &a.hy2Up }, kind: kindStr, validator: validBWVal},
	{flag: "--hy2-down", lastArg: "HY2_DOWN", env: "HY2_DOWN", field: func(a *app) *string { return &a.hy2Down }, kind: kindStr, validator: validBWVal},
	{flag: "--port-map", lastArg: "PORT_MAP", env: "PORT_MAP", field: func(a *app) *string { return &a.portMap }, kind: kindStr, validator: validPlainVal},
	{flag: "--cdn", lastArg: "CDN", env: "CDN", field: func(a *app) *string { return &a.cdn }, kind: kindStr, validator: validPlainVal},
	{flag: "--cdn-port", lastArg: "CDN_PORT", env: "CDN_PORT", field: func(a *app) *string { return &a.cdnPort }, kind: kindStr, def: "443", validator: vPort},
	{flag: "--subscribe", lastArg: "SUBSCRIBE", env: "SUBSCRIBE", triField: func(a *app) *triState { return &a.subscribe }, kind: kindStr, def: "true", validator: validBoolVal, always: "true"},
	{flag: "--subscribe-argo", lastArg: "SUBSCRIBE_ARGO", env: "SUBSCRIBE_ARGO", triField: func(a *app) *triState { return &a.subscribeArgo }, kind: kindBool, def: "true", validator: validBoolVal, always: "true"},
	{flag: "--dynamic-sub", lastArg: "DYNAMIC_SUB", env: "DYNAMIC_SUB", triField: func(a *app) *triState { return &a.dynamicSub }, kind: kindBool, def: "false", validator: validBoolVal, always: "false"},
	{flag: "--auto-update", lastArg: "AUTO_UPDATE", env: "AUTO_UPDATE", triField: func(a *app) *triState { return &a.autoUpdate }, kind: kindBool, def: "false", validator: validBoolVal, always: "false"},
	{flag: "--warp", lastArg: "WARP", env: "WARP", triField: func(a *app) *triState { return &a.warp }, kind: kindBool, def: "false", validator: validBoolVal, always: "false"},
	{lastArg: "ARGO", env: "ARGO", triField: func(a *app) *triState { return &a.argo }, def: "true", validator: validBoolVal, always: "false"},
	{flag: "--argo-domain", lastArg: "ARGO_DOMAIN", env: "ARGO_DOMAIN", field: func(a *app) *string { return &a.argoDomain }, kind: kindStr, validator: validPlainVal},
	{flag: "--argo-auth", lastArg: "ARGO_AUTH", env: "ARGO_AUTH", field: func(a *app) *string { return &a.argoAuth }, kind: kindStr, validator: validFreeVal},
	{lastArg: "NODE_NAME", env: "NODE_NAME", field: func(a *app) *string { return &a.nodeName }, validator: validFreeVal},
	{lastArg: "AGENT_URL", env: "SB_AGENT_URL", field: func(a *app) *string { return &a.agentURL }, def: defaultAgentURL, validator: validURLVal},
	{lastArg: "CLIENT_TEMPLATE", env: "CLIENT_TEMPLATE", field: func(a *app) *string { return &a.clientTemplate }, validator: validURLVal},
	// 不落盘段：config 反推（derived）或特殊 flag（--protocols/--ports/
	// --server-ip/--hy2-realm 在 parseArgs switch 单独处理）
	{field: func(a *app) *string { return &a.protocols }, def: defaultProtocols()},
	{env: "PORTS", field: func(a *app) *string { return &a.ports }},
	{env: "SERVER_IP", field: func(a *app) *string { return &a.serverIPOver }},
	{flag: "--sni", env: "SNI", field: func(a *app) *string { return &a.sni }, kind: kindStr, derived: true},
	{flag: "--hy2-obfs", env: "HY2_OBFS", field: func(a *app) *string { return &a.hy2Obfs }, kind: kindStr, def: "gecko", derived: true},
	{env: "HY2_REALM", triField: func(a *app) *triState { return &a.hy2Realm }, def: "false", derived: true},
	{flag: "--hy2-realm-url", env: "HY2_REALM_URL", field: func(a *app) *string { return &a.hy2RealmURL }, kind: kindStr, def: "https://realm.hy2.io", derived: true},
	{flag: "--hy2-realm-token", env: "HY2_REALM_TOKEN", field: func(a *app) *string { return &a.hy2RealmToken }, kind: kindStr, def: "public", derived: true},
	{flag: "--hy2-realm-id", env: "HY2_REALM_ID", field: func(a *app) *string { return &a.hy2RealmID }, kind: kindStr, derived: true},
	{flag: "--hy2-realm-stun", env: "HY2_REALM_STUN", field: func(a *app) *string { return &a.hy2RealmSTUN }, kind: kindStr, def: "turn.cloudflare.com:3478,stun.nextcloud.com:3478,stun.sip.us:3478,global.stun.twilio.com:3478", derived: true},
	{flag: "--stats", env: "STATS", triField: func(a *app) *triState { return &a.stats }, kind: kindBool, def: "true", derived: true},
	{flag: "--uuid", field: func(a *app) *string { return &a.uuidOverride }, kind: kindStr},
	{flag: "--agent-bin", env: "SB_AGENT_BIN", field: func(a *app) *string { return &a.agentBinFlag }, kind: kindStr},
}

// get/set 设置值字符串形态往返：三态字段原样转换（非法值不吞，
// 校验点再报错），字符串字段直通。flag/last-args/env/默认值
// 四通道共用，表外不再摸字段指针。
func (d settingDef) get(a *app) string {
	if d.triField != nil {
		return string(*d.triField(a))
	}
	return *d.field(a)
}
func (d settingDef) set(a *app, v string) {
	if d.triField != nil {
		*d.triField(a) = triState(v)
		return
	}
	*d.field(a) = v
}

// applySettingDefaults 环境/默认值初始化（newApp 用）：
// env 已设（含空串）用 env 值，未设用 def；无 env 通道直接 def。
func (a *app) applySettingDefaults() {
	for _, d := range settingDefs {
		if d.env != "" {
			d.set(a, envOr(d.env, d.def))
		} else {
			d.set(a, d.def)
		}
	}
	a.agentURL = normalizeAgentURL(a.agentURL)
}

// flagsByKind 按 kind 派生 flag 表：kindStr 值原样赋值，kindBool 只收 true|false。
func flagsByKind(kind settingKind) map[string]settingDef {
	m := map[string]settingDef{}
	for _, d := range settingDefs {
		if d.kind == kind {
			m[d.flag] = d
		}
	}
	return m
}
func strFlags() map[string]settingDef  { return flagsByKind(kindStr) }
func boolFlags() map[string]settingDef { return flagsByKind(kindBool) }

// lastArgFields last-args 键 -> 设置定义，由 settingDefs 派生。
func lastArgFields() map[string]settingDef {
	m := map[string]settingDef{}
	for _, d := range settingDefs {
		if d.lastArg != "" {
			m[d.lastArg] = d
		}
	}
	return m
}

// lastArgRow saveLastArgs 的一行（always=空也写，带默认值）。
type lastArgRow struct {
	key, val string
	always   bool
}

// lastArgRows 落盘行表（表序即落盘序）：PROTOCOLS/SERVER_IP 用调用方
// 归一化后的 intent/sip，其余取字段当前值，always 行空值填默认。
func (a *app) lastArgRows(sip, intent string) []lastArgRow {
	var rows []lastArgRow
	for _, d := range settingDefs {
		if d.lastArg == "" {
			continue
		}
		val := d.get(a)
		switch d.lastArg {
		case "PROTOCOLS":
			val = intent
		case "SERVER_IP":
			val = sip
		}
		if d.always != "" {
			val = strOr(val, d.always)
		}
		rows = append(rows, lastArgRow{d.lastArg, val, d.always != ""})
	}
	return rows
}

// validLastArgValue last-args 字段级校验：空值恒过；未登记键走 plain。
func validLastArgValue(key, v string) bool {
	if v == "" {
		return true
	}
	for _, d := range settingDefs {
		if d.lastArg == key && d.validator != nil {
			return d.validator(v)
		}
	}
	return validPlainVal(v)
}
