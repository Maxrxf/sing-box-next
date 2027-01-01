package main

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// app 核心：版本/默认地址常量、app 状态结构、日志与输出。
// bash 只剩引导层（下载 agent 后 exec），sb 快捷指令直接指向 agent 二进制。

const scriptVersion = "v7.41"
const fallbackVersion = "1.14.11"

// defaultTemplateURL var 仅供测试改指假仓库，生产恒默认。
var defaultTemplateURL = "https://raw.githubusercontent.com/Maxrxf/client_template/main/sing-box"

// 二进制走 GitHub Release assets（不存仓库）；同目录约定下
// VERSION/SHA256SUMS 亦为同 release 的 assets，sibling 推导不变。
const defaultAgentURL = "https://github.com/Maxrxf/sing-box-next/releases/latest/download/sb-agent-linux-{arch}"

// legacyDefaultAgentURL v7.28 前默认源（仓库内二进制，已改走 Release）：
// 存量 last-args/环境里写死的旧默认值迁移到新默认，自定义源不动。
const legacyDefaultAgentURL = "https://raw.githubusercontent.com/Maxrxf/sing-box-next/main/sb-agent-linux-{arch}"

func normalizeAgentURL(u string) string {
	if u == legacyDefaultAgentURL {
		return defaultAgentURL
	}
	return u
}

const defaultSNI = "gateway.icloud.com"

const (
	agentPort      = 18080
	argoOriginPort = 18081
	metricsPortWS  = 18083
	statsPort      = 19090
	red            = "\033[0;31m"
	green          = "\033[0;32m"
	yellow         = "\033[1;33m"
	blue           = "\033[0;34m"
	nc             = "\033[0m"
)

// triState 三态开关：triUnset=未表态（消费点 or(def) 给默认），
// triTrue/triFalse 明确表态。底层 string 保 last-args/env/flag
// 原样往返；非法值（如 yes）fail-closed：or 恒关（不按默认开），
// 校验点（validateGenerateInputs）仍按原文报错拒绝。
type triState string

const (
	triUnset triState = ""
	triTrue  triState = "true"
	triFalse triState = "false"
)

// or 未表态取 def，明确表态取其值，非法值恒关。
func (t triState) or(def bool) bool {
	switch t {
	case triTrue:
		return true
	case triUnset:
		return def
	}
	return false
}

// str 显示/落盘形态：未表态取 def，其余原样（含非法值，不掩盖）。
func (t triState) str(def string) string {
	if t == triUnset {
		return def
	}
	return string(t)
}

// settings 用户参数（命令行 > last-args > 环境 > 默认）：单一事实源表
// settingDefs（settings.go）登记 flag/last-args/env/默认值，字段在此。
type settings struct {
	protocols      string
	savedProtocols string
	protocolIntent string // last-args PROTOCOLS：生成意图（含被跳过的 ws），与 config 实装区分
	portMapAligned string // PORT_MAP 当前对齐的协议串
	loadedPortMap  string // load/derive 后 PORT_MAP 快照（未改动才按名 remap）
	ports          string
	portMap        string
	sni            string
	serverIP       string // last-args/--server-ip
	serverIPOver   string
	hy2Obfs        string
	hy2Hopping     string
	hy2Up, hy2Down string
	hy2Realm       triState
	hy2RealmURL    string
	hy2RealmToken  string
	hy2RealmID     string
	hy2RealmSTUN   string
	cdn            string
	cdnPort        string
	cdnHost        string
	argo           triState // triUnset=未表态
	argoDomain     string
	argoAuth       string
	nodeName       string
	nodeManual     bool
	nodeForceAuto  bool
	clientTemplate string
	templateSource string
	subscribe      triState
	subscribeArgo  triState
	dynamicSub     triState
	autoUpdate     triState
	warp           triState
	warpForce      bool // sb -d 重新注册 WARP（不持久化）
	stats          triState
	agentBinFlag   string
	agentURL       string
	forceConfig    bool
	cliPortsSet    bool
}

// runtimeState 运行时：主机路径/IO 句柄与探测结果（不落盘）。
// 命名避开 stdlib runtime 包。
type runtimeState struct {
	sysctlConf              string
	binPath                 string
	logFile                 string
	sbPath                  string
	systemdDir              string
	initdDir                string
	runDir                  string
	prog                    string
	in                      *bufio.Reader
	inputErrs               int  // 连续输入错误计数，达 5 退出，正确输入重置
	nodesFull               bool // sb -n --full 显示参数明细
	portMapCanon            bool // PORT_MAP 已按当前协议序重排（防 derive 重复重排）
	out                     io.Writer
	errOut                  io.Writer
	osID, osLike, pkg, arch string
	argoEnabled, argoTunnel bool
	subscribeEnabled        bool
	argoType, argoRuns      string
	argoDomainEff           string
	agentResolved           bool
	agentMode               bool
	agentBin                string
	countryCode             string
	countryDetected         bool
}

// genCtx 生成上下文：config 反推的凭证/派生值与单次生成中间量。
// clearDerivedState 整组赋值清零，删协议再加回不复活旧凭证。
type genCtx struct {
	configCorrupt    bool // derive 发现 config 损坏：generate 必须报错而非静默新装
	configCorruptErr string
	derivedShortIDs  map[string]string // xtls/anytls 各自 ShortID（config 读回）
	derivedObfsPass  string            // Hy2 混淆密码（config 读回）
	derivedWSPath    string            // ws path（config 读回，旧 path 复用不断链）
	derivedAnyTLSPad []string          // anytls padding_scheme（config 读回，存量复用不轮换）
	subscribeToken   string
	statsSecret      string
	uuidOverride     string
	realityPriv      string
	realityPub       string
	protosArr        []string
	portsArr         []string
	mapArr           []string
	effPorts         []int
	genSNI           string
	genServerIP      string
	genUUID          string
	genObfsPass      string
	genPriv          string
	genPub           string
	genCert          string
	genKey           string
	genCert200       string
	pinB64           string
	pinHex           string
	genNodeName      string
	genNodeEnc       string
	wsEnabled        bool
	genTmp           string
	genBackup        string      // 本次 generate 落盘前备份的旧 config（启动失败回滚用）
	genSnaps         []fileSnap  // 本次 generate 改动文件的生成前快照（启动失败全量回滚；下次 load/generate 清）
	stage            *genStaging // 当前 generate 暂存（菜单内多次 generate 逐次重置）
}

// app 四组嵌入：paths（路径表）/settings（参数）/runtimeState（运行时）/
// genCtx（生成上下文）；字段经提升访问（a.sni、a.out 等）。
type app struct {
	paths
	settings
	runtimeState
	genCtx
}

func envOr(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

// validateConfigDir 拒绝浅路径：卸载会 RemoveAll(configDir)，
// CONFIG_DIR=/、/etc 等误设会删系统目录。至少两级且非系统根目录。
func validateConfigDir(dir string) string {
	clean := filepath.Clean(dir)
	parts := strings.Split(strings.Trim(clean, "/"), "/")
	bad := clean == "/" || clean == "." || len(parts) < 2
	switch clean {
	case "/etc", "/usr", "/var", "/home", "/root", "/opt", "/bin", "/sbin", "/lib", "/boot", "/dev", "/proc", "/sys":
		bad = true
	}
	if bad {
		fmt.Fprintf(os.Stderr, "[ERROR] CONFIG_DIR=%s 过浅，拒绝使用（卸载会整目录删除）；请用 /etc/sing-box 这类专用目录\n", dir)
		exitNow(1)
	}
	return clean
}

func newApp() *app {
	a := &app{
		paths: paths{configDir: validateConfigDir(envOr("CONFIG_DIR", "/etc/sing-box"))},
		runtimeState: runtimeState{
			sysctlConf: envOr("SYSCTL_CONF", "/etc/sysctl.conf"),
			binPath:    envOr("SB_BIN_PATH", "/usr/local/bin/sing-box"),
			logFile:    envOr("SB_LOG_FILE", "/var/log/sing-box-install.log"),
			sbPath:     envOr("SB_PATH", "/usr/bin/sb"),
			systemdDir: envOr("SB_SYSTEMD_DIR", "/etc/systemd/system"),
			initdDir:   envOr("SB_INITD_DIR", "/etc/init.d"),
			runDir:     envOr("SB_RUN_DIR", "/run"),
			prog:       os.Args[0],
			in:         bufio.NewReader(os.Stdin),
			out:        os.Stdout,
			errOut:     os.Stderr,
		},
	}
	a.applySettingDefaults() // 参数环境/默认值由 settingDefs 单表派生
	return a
}

func (a *app) logLine(w io.Writer, s string) {
	fmt.Fprintln(w, s)
	if f, err := os.OpenFile(a.logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		fmt.Fprintln(f, s)
		f.Close()
	}
}
func (a *app) logf(format string, args ...any) {
	a.logLine(a.out, fmt.Sprintf("%s[%s] %s%s", green, time.Now().Format("15:04:05"), fmt.Sprintf(format, args...), nc))
}
func (a *app) infof(format string, args ...any) {
	a.logLine(a.out, fmt.Sprintf("%s[INFO] %s%s", blue, fmt.Sprintf(format, args...), nc))
}
func (a *app) warnf(format string, args ...any) {
	a.logLine(a.out, fmt.Sprintf("%s[WARN] %s%s", yellow, fmt.Sprintf(format, args...), nc))
}
func (a *app) errf(format string, args ...any) {
	a.logLine(a.errOut, fmt.Sprintf("%s[ERROR] %s%s", red, fmt.Sprintf(format, args...), nc))
}

// fixf 错误修复指引：主要报错后附一行可执行修复路径
func (a *app) fixf(format string, args ...any) {
	a.logLine(a.errOut, fmt.Sprintf("%s修复：%s%s", yellow, fmt.Sprintf(format, args...), nc))
}

// exitError 致命退出信号（v7.30 error 冒泡）：文案已在抛出点
// 按原顺序打印完毕，此处只带退出码；runCLI 统一 recover 后
// 返回该码，recover 处绝不补打输出（防双打/错序）。真 bug 的
// panic 原样 re-panic（exit 2 + 栈）。fatalf 家族只许在 CLI
// 主 goroutine 调用（daemon cert 链经 scheduler 窄守卫转
// os.Exit，见 daemon.go）；新 goroutine 里调用无人 recover。
type exitError struct{ code int }

func (e exitError) Error() string { return fmt.Sprintf("exit %d", e.code) }

// exitNow 抛出退出信号替代裸 os.Exit：defer 清理（解锁、
// 暂存目录恢复、证书 tmp 删除）得以执行，退出码不变。
func exitNow(code int) { panic(exitError{code}) }

// fatalf 致命错误统一退出：errf -> fixf（fix 非空时，
// 已格式化文本）-> exitNow(1)，顺序与原各站点一致。只收编
// 原本就是这三步、无清理/无夹带输出的站点；需
// RemoveAll(genTmp)、解锁或夹带 check/journal 输出的站点
// 保留手写（genFatal 等），保清理与输出顺序不变。
func (a *app) fatalf(fix, format string, args ...any) {
	a.errf(format, args...)
	if fix != "" {
		a.fixf("%s", fix)
	}
	exitNow(1)
}

// dangerf 危险操作影响明示：确认前显示影响范围
func (a *app) dangerf(format string, args ...any) {
	a.logLine(a.out, fmt.Sprintf("%s影响：%s%s", yellow, fmt.Sprintf(format, args...), nc))
}
func (a *app) hint(s string)                     { fmt.Fprintf(a.out, "\033[33m\033[01m%s\033[0m\n", s) }
func (a *app) printf(format string, args ...any) { fmt.Fprintf(a.out, format, args...) }
func (a *app) println(s string)                  { fmt.Fprintln(a.out, s) }

// readLine 读一行（去尾 \r\n）；EOF 返回 ok=false。提示写 stderr（与 bash read -p 一致，
// 管道输入时提示不污染 stdout）。

// 协议描述表：七协议顺序/字母/传输/CF443 默认端口/生成/反推单表登记，
// 新增协议加一行（gen/derive 钩子见 inbound.go/state.go）。
// 表序即协议序（字母 b-h 连续、节点/端口列表顺序），derive 为 nil
// 表示该协议无专属反推（uuid/reality 等通用反推在 derive 主循环）。

type protoDef struct {
	name, letter, transport string
	cfPort                  int // ws 2096 仅端口列表占位（实际 Argo 回环 18081，不监听公网）
	gen                     func(*genOut, genProto) error
	derive                  func(*app, *deriveState, *cfgInbound)
}

var protoDefs = []protoDef{
	{"xtls-reality", "b", "tcp", 443, (*genOut).xtls, deriveSNI},
	{"hysteria2", "c", "udp", 443, (*genOut).hy2, deriveHy2},
	{"anytls-reality", "d", "tcp", 8443, (*genOut).anytls, deriveAnyTLS},
	{"tuic", "e", "udp", 8443, (*genOut).tuic, deriveSNI},
	{"naive", "f", "both", 2053, (*genOut).naive, deriveNaive},
	{"snell", "g", "tcp", 2083, (*genOut).snell, nil},
	{"vless-ws-tls", "h", "tcp", 2096, func(g *genOut, _ genProto) error { return g.ws() }, deriveWS},
}

const cf443Label = "CF443系默认（xtls/hy2 443、anytls/tuic 8443、naive 2053、snell 2083；ws 走 Argo 回环不占公网端口）"

var cdnDomains = []string{"openai.com", "staticdelivery.nexusmods.com", "www.shopify.com", "cdn.204910.best", "xin.usfox.qzz.io", "saas.sin.fan", "nrt.xxxxxxxx.nyc.mn", "cf.877771.xyz", "nrtcfdns.zone.id", "cloudflare-ip.mofashi.ltd", "cfyx.aliyun.20237737.xyz"}

func defaultProtocols() string {
	names := make([]string, len(protoDefs))
	for i, d := range protoDefs {
		names[i] = d.name
	}
	return strings.Join(names, ",")
}

// ---------- 协议元数据 ----------
func protoIndex(name string) int {
	for i, d := range protoDefs {
		if d.name == name {
			return i
		}
	}
	return -1
}

// protoByName 按名取协议描述；未知协议 ok=false（调用方按原语义报错/跳过）。
func protoByName(name string) (protoDef, bool) {
	if i := protoIndex(name); i >= 0 {
		return protoDefs[i], true
	}
	return protoDef{}, false
}
func isSupported(name string) bool { return protoIndex(name) >= 0 }

// cfPortOf/transportOf 未知协议返回零值；调用方均已先验 isSupported
// 或协议来自已校验列表（旧平行数组下标 -1 会 panic，无可达路径依赖它）。
func cfPortOf(name string) int       { d, _ := protoByName(name); return d.cfPort }
func transportOf(name string) string { d, _ := protoByName(name); return d.transport }

// 协议选择输入只接受字母：a=全选，b-h 组合如 bcdf。
// 全名/别名不再解析（展示文案仍保留全名+字母保可读性）；
// 内部 a.protocols 仍存全名逗号串（配置反推/生成用）。
var protoLetterHint = func() string {
	parts := make([]string, len(protoDefs))
	for i, d := range protoDefs {
		parts[i] = d.letter + "=" + d.name
	}
	return "a=全选 " + strings.Join(parts, " ")
}()

func lettersToProtocols(input string) (string, bool) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", false
	}
	if input == "a" {
		return defaultProtocols(), true
	}
	lo, hi := protoDefs[0].letter[0], protoDefs[len(protoDefs)-1].letter[0]
	var idx []int
	seen := map[byte]bool{}
	for i := 0; i < len(input); i++ {
		ch := input[i]
		if ch < lo || ch > hi || seen[ch] {
			return "", false
		}
		seen[ch] = true
		idx = append(idx, int(ch-lo))
	}
	sort.Ints(idx) // 归一化为协议表顺序，节点/端口列表顺序与输入顺序无关
	out := make([]string, len(idx))
	for i, j := range idx {
		out[i] = protoDefs[j].name
	}
	return strings.Join(out, ","), true
}

func protocolsToLetters(list string) string {
	var b, all strings.Builder
	for _, p := range strings.Split(list, ",") {
		if d, ok := protoByName(p); ok {
			b.WriteString(d.letter)
		}
	}
	for _, d := range protoDefs {
		all.WriteString(d.letter)
	}
	if b.String() == all.String() {
		return "a"
	}
	return b.String()
}

// validateProtocols 校验内部全名串（输入边界已把字母转全名，
// 配置反推亦为全名）；此处不再接受全名/别名形式的用户输入。
func (a *app) validateProtocols(list string) {
	if strings.TrimSpace(list) == "a" {
		list = defaultProtocols()
		a.protocols = list
	}
	a.protosArr = nil
	for _, p := range strings.Split(list, ",") {
		if isSupported(p) {
			a.protosArr = append(a.protosArr, p)
		} else {
			a.fatalf("", "不支持的协议：%s（协议选择只接受字母：%s，如 --protocols bcdf）", p, protoLetterHint)
		}
	}
}
func hasProto(list, name string) bool {
	return strings.Contains(","+list+",", ","+name+",")
}
func (a *app) protosInclude(name string) bool {
	for _, p := range a.protosArr {
		if p == name {
			return true
		}
	}
	return false
}

// 入口字段校验：域名/IP/UUID/short_id/协议列表等，防注入与坏值落盘。

// ---------- 入口字段校验 helpers ----------
func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) })
}

// validDomainName 严格域名：标签字母数字/连字符、不以连字符起止、含点、TLD 字母
func validDomainName(s string) bool {
	if s == "" || len(s) > 253 || hasControl(s) || strings.ContainsAny(s, " \t@#/?%_*:;\\") {
		return false
	}
	labels := strings.Split(strings.TrimSuffix(s, "."), ".")
	if len(labels) < 2 {
		return false
	}
	for i, lb := range labels {
		if lb == "" || len(lb) > 63 || lb[0] == '-' || lb[len(lb)-1] == '-' {
			return false
		}
		for _, ch := range lb {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
		if i == len(labels)-1 { // TLD 纯字母至少 2
			if len(lb) < 2 {
				return false
			}
			for _, ch := range lb {
				if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z') {
					return false
				}
			}
		}
	}
	return true
}

func validHostOrIP(s string) bool {
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if ip := net.ParseIP(s); ip != nil {
		return true
	}
	if strings.Contains(s, ":") {
		return false // 含冒号又不是合法 IP（端口应已拆出）
	}
	return validDomainName(s)
}

// 手写字符集校验替代 regexp（整包移除省体积）：与原正则逐一对应，
// $ 为文本末尾（非行尾），\s=[\t\n\f\r ]，字符类均为 ASCII。
func isDigitB(c byte) bool { return c >= '0' && c <= '9' }
func isAlnumB(c byte) bool {
	return isDigitB(c) || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// charsetOK 全串为字母数字+extra 且长度在 [min,max]（max<0 不限）
func charsetOK(s, extra string, min, max int) bool {
	if len(s) < min || max >= 0 && len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isAlnumB(s[i]) && !strings.ContainsRune(extra, rune(s[i])) {
			return false
		}
	}
	return true
}

// headCharsetOK 首字符字母数字、其余字母数字+extra，长度 1..max（max<0 不限）
func headCharsetOK(s, extra string, max int) bool {
	if s == "" || !isAlnumB(s[0]) || max >= 0 && len(s) > max {
		return false
	}
	return charsetOK(s[1:], extra, 0, -1)
}

func isWSB(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r' }

// trimLeftWS 去行首 \s（原 ^\s* 前缀）
func trimLeftWS(s string) string { return strings.TrimLeft(s, " \t\n\f\r") }

func skipWS(s string, i int) int {
	for i < len(s) && isWSB(s[i]) {
		i++
	}
	return i
}

// hasLinePrefix (?m)^prefix
func hasLinePrefix(s, prefix string) bool {
	return strings.HasPrefix(s, prefix) || strings.Contains(s, "\n"+prefix)
}

// hoppingParts ^([0-9]+):([0-9]+)$
func hoppingParts(s string) (string, string, bool) {
	lo, hi, ok := strings.Cut(s, ":")
	return lo, hi, ok && isAllDigits(lo) && isAllDigits(hi)
}

func validHopping(s string) bool { _, _, ok := hoppingParts(s); return ok }

// scanJSONField 找 "key"\s*:\s*"([^"]*)" 首个捕获满足 valid 者
// （valid=nil 不限；某处结构/捕获不合时继续找下一处，同 FindStringSubmatch）。
func scanJSONField(s, key string, valid func(string) bool) (string, bool) {
	pat := "\"" + key + "\""
	for from := 0; ; {
		i := strings.Index(s[from:], pat)
		if i < 0 {
			return "", false
		}
		i += from
		j := skipWS(s, i+len(pat))
		if j < len(s) && s[j] == ':' {
			j = skipWS(s, j+1)
			if j < len(s) && s[j] == '"' {
				if k := strings.IndexByte(s[j+1:], '"'); k >= 0 {
					if v := s[j+1 : j+1+k]; valid == nil || valid(v) {
						return v, true
					}
				}
			}
		}
		from = i + 1
	}
}

func validCountryCode(s string) bool {
	return len(s) == 2 && s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z'
}

// validUUID ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$
func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !isDigitB(c) && !(c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// isReservedPort 本机保留口：agent 分流/ws 回源/ws metrics/统计 clash_api
func isReservedPort(n int) bool {
	return n == agentPort || n == argoOriginPort || n == metricsPortWS || n == statsPort
}

func validShortID(s string) bool {
	if s == "" || len(s) > 16 || len(s)%2 != 0 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// realityPubFromPriv 公钥恒由私钥 X25519 推导，不信任任何外部保存的公钥
func realityPubFromPriv(priv string) string {
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		raw, err := enc.DecodeString(priv)
		if err != nil || len(raw) != 32 {
			continue
		}
		k, err := ecdh.X25519().NewPrivateKey(raw)
		if err != nil {
			return ""
		}
		return base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes())
	}
	return ""
}

func validProtocolList(list string) bool {
	if list == "" {
		return false
	}
	seen := map[string]bool{}
	for _, p := range strings.Split(list, ",") {
		if !isSupported(p) || seen[p] {
			return false
		}
		seen[p] = true
	}
	return true
}

func sameProtoSet(a, b string) bool {
	as, bs := strings.Split(a, ","), strings.Split(b, ",")
	if len(as) != len(bs) {
		return false
	}
	set := map[string]bool{}
	for _, p := range as {
		set[p] = true
	}
	for _, p := range bs {
		if !set[p] {
			return false
		}
	}
	return true
}

func removeProto(list, name string) string {
	var out []string
	for _, p := range strings.Split(list, ",") {
		if p != name {
			out = append(out, p)
		}
	}
	return strings.Join(out, ",")
}

// 端口推算：CF443 默认端口、协议增删时端口重映射、NAT port-map、CDN 优选解析。

// ---------- 端口推算 ----------
func defaultPortsFor(list string) string {
	var out []string
	for _, p := range strings.Split(list, ",") {
		i := protoIndex(p)
		if i < 0 {
			i = 0
		}
		out = append(out, strconv.Itoa(protoDefs[i].cfPort))
	}
	return strings.Join(out, ",")
}
func remapPortsFor(oldList, oldPorts, newList string) string {
	olds := strings.Split(oldList, ",")
	ops := strings.Split(oldPorts, ",")
	var out []string
	for _, p := range strings.Split(newList, ",") {
		found := ""
		for j, o := range olds {
			if o == p && j < len(ops) {
				found = ops[j]
				break
			}
		}
		out = append(out, found)
	}
	return strings.Join(out, ",")
}

func portsListValid(list, protos string) bool {
	parr := strings.Split(protos, ",")
	var ports []string
	if list != "" {
		ports = strings.Split(list, ",")
		for i := range ports {
			ports[i] = strings.TrimSpace(ports[i]) // 只容忍逗号旁空白，数字内部空格仍非法
		}
	}
	if len(ports) > len(parr) {
		return false
	}
	eff := make([]int, len(parr))
	for i, p := range parr {
		name := p
		if !isSupported(name) {
			return false
		}
		portStr := ""
		if i < len(ports) {
			portStr = ports[i]
		}
		var port int
		if portStr != "" {
			n, err := strconv.Atoi(portStr)
			if err != nil || n < 1 || n > 65535 {
				return false
			}
			port = n
		} else {
			port = cfPortOf(name)
		}
		if name == "vless-ws-tls" {
			continue // ws 走 Argo 回环 18081，2096 只是列表占位不监听：不占保留口、不与真实协议撞口（手动值仍须 1-65535）
		}
		if isReservedPort(port) {
			return false // 18080/18081/18083/19090 为本机保留口，真实监听协议不得占
		}
		eff[i] = port
	}
	for i := range parr {
		for j := i + 1; j < len(parr); j++ {
			if eff[i] != eff[j] {
				continue
			}
			t1, t2 := transportOf(parr[i]), transportOf(parr[j])
			if t1 == "both" || t2 == "both" || t1 == t2 {
				return false
			}
		}
	}
	return true
}

func trimJoined(arr []string) string {
	s := strings.Join(arr, ",")
	s = strings.TrimRight(s, ",")
	if strings.Trim(s, ",") == "" {
		return ""
	}
	return s
}

func (a *app) prepareEffectivePorts() {
	cur := strings.Join(a.protosArr, ",")
	if a.ports != "" && !a.cliPortsSet && a.savedProtocols != "" && a.savedProtocols != cur {
		remapped := remapPortsFor(a.savedProtocols, a.ports, cur)
		a.portsArr = strings.Split(remapped, ",")
		for len(a.portsArr) < len(a.protosArr) {
			a.portsArr = append(a.portsArr, "")
		}
	}
	for i := range a.portsArr {
		a.portsArr[i] = strings.TrimSpace(a.portsArr[i])
	}
	if !portsListValid(strings.Join(a.portsArr, ","), cur) {
		a.fatalf("", "端口列表非法：%s（--ports 需与协议顺序对齐、空位=默认、1-65535、同传输不重复）", a.ports)
	}
	a.effPorts = nil
	for i, proto := range a.protosArr {
		port := cfPortOf(proto)
		if i < len(a.portsArr) && a.portsArr[i] != "" {
			port, _ = strconv.Atoi(a.portsArr[i]) // 已校验+去空白，不会落 0
		}
		a.effPorts = append(a.effPorts, port)
	}
	a.ports = trimJoined(a.portsArr)
	// hopping 的 UDP REDIRECT 会劫走范围内其它 UDP 协议（tuic/naive）
	// 的包：范围覆盖其监听口时拒绝（hy2 自身口在范围内无害）。
	if a.hy2Hopping != "" && a.protosInclude("hysteria2") {
		if loS, hiS, ok := hoppingParts(a.hy2Hopping); ok {
			lo, _ := strconv.Atoi(loS)
			hi, _ := strconv.Atoi(hiS)
			for i, proto := range a.protosArr {
				if proto != "hysteria2" && transportOf(proto) != "tcp" &&
					a.effPorts[i] >= lo && a.effPorts[i] <= hi {
					a.fatalf("", "HY2_HOPPING 范围 %s 覆盖 %s 的 UDP 监听口 %d，跳跃重定向会劫走其流量；缩小范围或给 %s 换端口", a.hy2Hopping, proto, a.effPorts[i], proto)
				}
			}
		}
	}
}

func (a *app) normalizePortMap() {
	if a.portMap == "" {
		return
	}
	for i := range a.mapArr {
		a.mapArr[i] = strings.TrimSpace(a.mapArr[i])
	}
	canon := map[int]string{}
	for i, proto := range a.protosArr {
		if proto == "vless-ws-tls" || i >= len(a.mapArr) {
			continue
		}
		ext := a.mapArr[i]
		if ext != "" {
			if !vPort(ext) {
				a.fatalf("", "--port-map 外网端口非法：%s（%s，须 1-65535 或空位）", ext, proto)
			}
			if _, ok := canon[a.effPorts[i]]; !ok {
				canon[a.effPorts[i]] = ext
			}
		}
	}
	for i, proto := range a.protosArr {
		for len(a.mapArr) <= i {
			a.mapArr = append(a.mapArr, "")
		}
		if proto == "vless-ws-tls" {
			if a.mapArr[i] != "" {
				a.warnf("vless-ws-tls 走 Argo 不占 NAT 映射位，已忽略其外网端口 %s", a.mapArr[i])
				a.mapArr[i] = ""
			}
			continue
		}
		if c, ok := canon[a.effPorts[i]]; ok && a.mapArr[i] != c {
			if a.mapArr[i] != "" {
				a.warnf("port-map 纠正：%s 与同内网端口 %d 的协议共用外网端口 %s（原填 %s 已改，服务商按内网端口映射）", proto, a.effPorts[i], c, a.mapArr[i])
			}
			a.mapArr[i] = c
		}
	}
	// 有效外网口冲突：空位=同号也算。不同内网口、同外网口、
	// 传输重叠（相等或任一 both）时链接必错其一；tcp 与 udp
	// 同号可并存（服务商按协议映射），同内网口共用是设计。
	for i, pi := range a.protosArr {
		if pi == "vless-ws-tls" {
			continue
		}
		ei := a.effPorts[i]
		if a.mapArr[i] != "" {
			ei, _ = strconv.Atoi(a.mapArr[i])
		}
		for j := i + 1; j < len(a.protosArr); j++ {
			pj := a.protosArr[j]
			if pj == "vless-ws-tls" || a.effPorts[j] == a.effPorts[i] {
				continue
			}
			ej := a.effPorts[j]
			if a.mapArr[j] != "" {
				ej, _ = strconv.Atoi(a.mapArr[j])
			}
			ti, tj := transportOf(pi), transportOf(pj)
			if ei == ej && (ti == tj || ti == "both" || tj == "both") {
				a.fatalf("", "--port-map 外网端口 %d 重复：%s（内网 %d）与 %s（内网 %d）传输重叠不能共用同一外网端口，改掉其一后重跑", ei, pi, a.effPorts[i], pj, a.effPorts[j])
			}
		}
	}
	a.portMap = trimJoined(a.mapArr)
}

func (a *app) portsLabel() string {
	if a.ports != "" {
		return fmt.Sprintf("手动/沿用端口（%s，空位=默认）", a.ports)
	}
	return "CF443系默认"
}

// ---------- CDN ----------
// parseCDNIPv6 ^\[([0-9a-fA-F:]+)\](:([0-9]+))?$，返回 host/端口
func parseCDNIPv6(raw string) (string, string, bool) {
	if !strings.HasPrefix(raw, "[") {
		return "", "", false
	}
	end := strings.IndexByte(raw, ']')
	if end <= 1 { // 捕获非空
		return "", "", false
	}
	host := raw[1:end]
	for i := 0; i < len(host); i++ {
		c := host[i]
		if !isDigitB(c) && c != ':' && !(c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return "", "", false
		}
	}
	rest := raw[end+1:]
	if rest == "" {
		return host, "", true
	}
	if rest[0] == ':' && isAllDigits(rest[1:]) {
		return host, rest[1:], true
	}
	return "", "", false
}

// parseCDNHostPort ^([^:]+):([0-9]+)$（host 不含冒号，故恰一个冒号）
func parseCDNHostPort(raw string) (string, string, bool) {
	host, port, ok := strings.Cut(raw, ":")
	return host, port, ok && host != "" && isAllDigits(port)
}

// vCDNInput CDN 优选输入校验，与 parseCDN 同口径：序号 1-N、
// 域名/IP、host:port、[IPv6][:port]，填错当场重试不拖到生成。
func vCDNInput(s string) bool {
	if isAllDigits(s) {
		n, _ := strconv.Atoi(s)
		return n >= 1 && n <= len(cdnDomains)
	}
	if host, port, ok := parseCDNIPv6(s); ok {
		return validHostOrIP(host) && (port == "" || vPort(port))
	}
	if host, port, ok := parseCDNHostPort(s); ok {
		return validHostOrIP(host) && vPort(port)
	}
	return validHostOrIP(s)
}

func isAllDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}
func (a *app) parseCDN() {
	a.cdnHost = ""
	if a.cdnPort == "" {
		a.cdnPort = "443"
	}
	// CDN_PORT 无条件校验：CDN 未设置时默认优选仍用它组 ws 链接，
	// 非法值曾一路落到 Atoi 失败变端口 0。
	if !vPort(a.cdnPort) {
		a.fatalf("", "CDN 端口非法：%s（须 1-65535）", a.cdnPort)
	}
	if a.cdn == "off" || a.cdn == "none" {
		a.cdn = "off" // 明确关闭优选：Argo ws 连接地址回隧道域名（与未设置=默认优选区分）
		return
	}
	raw := a.cdn
	if raw == "" {
		// 未设置=默认优选，端口校验/80 归一照走下方尾段
	} else if isAllDigits(raw) {
		n, _ := strconv.Atoi(raw)
		if n >= 1 && n <= len(cdnDomains) {
			a.cdnHost = cdnDomains[n-1]
		} else {
			a.fatalf("", "CDN 序号超出范围：%s（1-%d）", raw, len(cdnDomains))
		}
	} else if host, port, ok := parseCDNIPv6(raw); ok {
		a.cdnHost = host
		if port != "" {
			a.cdnPort = port
		}
	} else if host, port, ok := parseCDNHostPort(raw); ok {
		a.cdnHost, a.cdnPort = host, port
	} else {
		a.cdnHost = raw
	}
	if a.cdnHost != "" && !validHostOrIP(a.cdnHost) {
		a.fatalf("", "CDN 优选地址非法：%s（须域名或 IP，不含空白/控制/注入字符）", a.cdnHost)
	}
	if !vPort(a.cdnPort) {
		a.fatalf("", "CDN 端口非法：%s（须 1-65535）", a.cdnPort)
	}
	if a.cdnPort == "80" {
		a.warnf("CDN_PORT=80 对 TLS 的 WS 无效，已改成 443")
		a.cdnPort = "443"
	}
	switch a.cdnPort {
	case "443", "2053", "2083", "2087", "2096", "8443":
	default:
		a.warnf("CDN_PORT=%s 不在 Cloudflare 支持的 HTTPS 端口里（443/2053/2083/2087/2096/8443），CDN 链接可能连不上", a.cdnPort)
	}
	if a.cdnHost != "" {
		a.cdn = a.cdnHost
	}
}
func (a *app) listCDN() {
	a.println("CDN 优选候选（--cdn 序号 / 域名）：")
	for i, d := range cdnDomains {
		a.printf("  %d. %s\n", i+1, d)
	}
	a.println("也可直接给域名 / IP[:端口]，例如 --cdn openai.com 或 --cdn 1.1.1.1:443；--cdn off 关闭优选（Argo ws 地址回隧道域名）")
}

// 节点名：IP 国旗 emoji（固定前缀）+ 主机名，国家探测与名称清洗。

// ---------- 节点名 ----------
func flagEmoji(cc string) string {
	var b strings.Builder
	for _, ch := range cc {
		b.WriteRune(0x1F1E6 + (ch - 'A'))
	}
	return b.String()
}
func (a *app) httpGet(url string, timeout time.Duration) string {
	return a.httpGetCtx(context.Background(), url, timeout)
}

// httpGetCtx 同 httpGet，另受 ctx 取消（detectCountry 定案后
// 取消其余在途探测，不白跑满超时）。
func (a *app) httpGetCtx(ctx context.Context, url string, timeout time.Duration) string {
	body, _ := a.httpGetRetryable(ctx, url, timeout)
	return body
}

// httpGetRetryable 同 httpGetCtx，另报失败是否值得重试（网络
// 错误/408/429/5xx/截断可重试，其余 4xx 立即放弃不空等）。
func (a *app) httpGetRetryable(ctx context.Context, url string, timeout time.Duration) (string, bool) {
	// 禁止 https->http 降级重定向（模板/IP 探测等不得被中间人降到明文）
	client := &http.Client{Timeout: timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("too many redirects")
		}
		if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
			return fmt.Errorf("https downgrade redirect rejected")
		}
		return nil
	}}
	if testTransportOverride != nil {
		client.Transport = testTransportOverride
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", false
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", true
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", retryableStatus(resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", true // 截断不把半截内容当成功
	}
	return string(data), false
}

// detectCountry 并行探测国家码：4 个源同时发、按优先级取结果
// （cloudflare > ip-api > ipinfo > ifconfig）。高优先级源成功即返回，
// 不等低优先级；最坏耗时约单个源的 3s 超时（旧串行最坏约 12s）。
func (a *app) detectCountry() {
	if a.countryDetected {
		return
	}
	a.countryDetected = true
	a.countryCode = ""
	parsers := []func(string) string{
		func(body string) string { // cloudflare trace: loc=XX
			for _, line := range strings.Split(body, "\n") {
				if strings.HasPrefix(line, "loc=") {
					return strings.TrimSpace(line[4:])
				}
			}
			return ""
		},
		func(body string) string { // ip-api JSON
			if v, ok := scanJSONField(body, "countryCode", validCountryCode); ok {
				return v
			}
			return ""
		},
		func(body string) string { return strings.TrimSpace(body) }, // ipinfo 纯文本
		func(body string) string { return strings.TrimSpace(body) }, // ifconfig 纯文本
	}
	urls := []string{
		"https://www.cloudflare.com/cdn-cgi/trace",
		"https://ip-api.com/json/?fields=countryCode",
		"https://ipinfo.io/country",
		"https://ifconfig.co/country-iso",
	}
	type result struct {
		idx int
		cc  string
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel() // 定案早退时取消其余在途请求
	ch := make(chan result, len(urls))
	for i, url := range urls {
		go func(idx int, url string) {
			cc := parsers[idx](a.httpGetCtx(ctx, url, 3*time.Second))
			if !validCountryCode(cc) {
				cc = ""
			}
			ch <- result{idx, cc}
		}(i, url)
	}
	got := make([]string, len(urls))
	done := make([]bool, len(urls))
	for range urls {
		r := <-ch
		got[r.idx], done[r.idx] = r.cc, true
		// 按优先级判定：前面源都已返回时，第一个有效结果即定案
		for i := range urls {
			if !done[i] {
				break
			}
			if got[i] != "" {
				a.countryCode = got[i]
				return
			}
		}
	}
}
func hostnameClean() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		if out := cmdOut("uname", "-n"); out != "" {
			h = strings.TrimSpace(out)
		}
	}
	h = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.Join(strings.Fields(h), ""))
	if r := []rune(h); len(r) > 64 {
		h = string(r[:64]) // 超长主机名不拖到生成晚期才 fatal
	}
	if h == "" {
		h = "sing-box"
	}
	return h
}
func stripFlagPrefix(s string) string {
	r := []rune(s)
	if len(r) >= 2 && r[0] >= 0x1F1E6 && r[0] <= 0x1F1FF && r[1] >= 0x1F1E6 && r[1] <= 0x1F1FF {
		s = string(r[2:])
		s = strings.TrimPrefix(s, " ")
	}
	return s
}
func urlEncodeFragment(s string) string {
	repl := map[rune]string{' ': "%20", '#': "%23", '&': "%26", '?': "%3F", '%': "%25", '"': "%22", '<': "%3C", '>': "%3E", '\\': "%5C", '^': "%5E", '`': "%60", '{': "%7B", '|': "%7C", '}': "%7D", '/': "%2F", '@': "%40", ':': "%3A", ';': "%3B", '=': "%3D", '+': "%2B", '$': "%24", ',': "%2C", '[': "%5B", ']': "%5D", '\'': "%27", '(': "%28", ')': "%29", '*': "%2A", '!': "%21"}
	var b strings.Builder
	for _, ch := range s {
		if r, ok := repl[ch]; ok {
			b.WriteString(r)
		} else {
			b.WriteRune(ch)
		}
	}
	return b.String()
}
func (a *app) flaggedNodeName(name string) string {
	a.detectCountry()
	if a.countryCode != "" {
		return flagEmoji(a.countryCode) + " " + name
	}
	a.warnf("未能探测公网 IP 所在国家，节点名只用主机名部分：%s", name)
	return name
}
func (a *app) autoNodeName() string { return a.flaggedNodeName(hostnameClean()) }
func (a *app) resolveNodeName() {
	a.nodeName = stripFlagPrefix(a.nodeName)
	if a.nodeForceAuto || a.nodeName == "" || a.nodeName == "sing-box" {
		a.nodeName = hostnameClean()
		a.nodeForceAuto = false
	}
	a.genNodeName = a.flaggedNodeName(a.nodeName)
	a.genNodeEnc = urlEncodeFragment(a.genNodeName)
}
