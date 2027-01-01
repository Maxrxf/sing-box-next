package main

// CLI 层（阶段 5 终局）：原 bash 脚本的菜单/向导/参数解析/状态反推全部迁入。
// bash 只剩引导层（下载 agent 后 exec），sb 快捷指令直接指向 agent 二进制。

import (
	"bufio"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const scriptVersion = "v7.28"
const fallbackVersion = "1.14.11"
const defaultTemplateURL = "https://raw.githubusercontent.com/Maxrxf/client_template/main/sing-box"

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

var protoNames = []string{"xtls-reality", "hysteria2", "anytls-reality", "tuic", "naive", "snell", "vless-ws-tls"}
var protoLetters = []string{"b", "c", "d", "e", "f", "g", "h"}
var protoTransports = []string{"tcp", "udp", "tcp", "udp", "both", "tcp", "tcp"}

// ws 末尾 2096 仅端口列表占位（实际 Argo 回环 18081，不监听公网）
var protoCFPorts = []int{443, 443, 8443, 8443, 2053, 2083, 2096}

const cf443Label = "CF443系默认（xtls/hy2 443、anytls/tuic 8443、naive 2053、snell 2083；ws 走 Argo 回环不占公网端口）"

var cdnDomains = []string{"openai.com", "staticdelivery.nexusmods.com", "www.shopify.com", "cdn.204910.best", "xin.usfox.qzz.io", "saas.sin.fan", "nrt.xxxxxxxx.nyc.mn", "cf.877771.xyz", "nrtcfdns.zone.id", "cloudflare-ip.mofashi.ltd", "cfyx.aliyun.20237737.xyz"}

func defaultProtocols() string { return strings.Join(protoNames, ",") }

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

type app struct {
	configDir    string
	sysctlConf   string
	binPath      string
	logFile      string
	sbPath       string
	systemdDir   string
	initdDir     string
	runDir       string
	prog         string
	in           *bufio.Reader
	inputErrs    int  // 连续输入错误计数，达 5 退出，正确输入重置
	nodesFull    bool // sb -n --full 显示参数明细
	portMapCanon bool // PORT_MAP 已按当前协议序重排（防 derive 重复重排）
	out          io.Writer
	errOut       io.Writer
	// 参数（命令行 > last-args > 环境 > 默认）
	protocols        string
	savedProtocols   string
	protocolIntent   string // last-args PROTOCOLS：生成意图（含被跳过的 ws），与 config 实装区分
	portMapAligned   string // PORT_MAP 当前对齐的协议串
	loadedPortMap    string // load/derive 后 PORT_MAP 快照（未改动才按名 remap）
	configCorrupt    bool   // derive 发现 config 损坏：generate 必须报错而非静默新装
	configCorruptErr string
	derivedShortIDs  map[string]string // xtls/anytls 各自 ShortID（config 读回）
	derivedObfsPass  string            // Hy2 混淆密码（config 读回）
	derivedWsPath    string            // ws path（config 读回，旧 path 复用不断链）
	derivedAnyTLSPad []string          // anytls padding_scheme（config 读回，存量复用不轮换）
	ports            string
	portMap          string
	sni              string
	serverIP         string // last-args/--server-ip
	serverIPOver     string
	hy2Obfs          string
	hy2Hopping       string
	hy2Up, hy2Down   string
	hy2Realm         string
	hy2RealmURL      string
	hy2RealmToken    string
	hy2RealmID       string
	hy2RealmSTUN     string
	cdn              string
	cdnPort          string
	cdnHost          string
	argo             string // ""=未表态
	argoDomain       string
	argoAuth         string
	nodeName         string
	nodeManual       bool
	nodeForceAuto    bool
	clientTemplate   string
	templateSource   string
	subscribe        string
	subscribeArgo    string
	dynamicSub       string
	autoUpdate       string
	warp             string
	warpForce        bool // sb -d 重新注册 WARP（不持久化）
	stats            string
	subscribeToken   string
	statsSecret      string
	uuidOverride     string
	realityPriv      string
	realityPub       string
	agentBinFlag     string
	agentURL         string
	forceConfig      bool
	cliPortsSet      bool
	// 运行时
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
	// 生成上下文
	protosArr   []string
	portsArr    []string
	mapArr      []string
	effPorts    []int
	genSNI      string
	genServerIP string
	genUUID     string
	genObfsPass string
	genPriv     string
	genPub      string
	genCert     string
	genKey      string
	genCert200  string
	pinB64      string
	pinHex      string
	genNodeName string
	genNodeEnc  string
	wsEnabled   bool
	genTmp      string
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
		os.Exit(1)
	}
	return clean
}

func newApp() *app {
	a := &app{
		configDir:  validateConfigDir(envOr("CONFIG_DIR", "/etc/sing-box")),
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
	}
	a.protocols = defaultProtocols()
	a.subscribe = envOr("SUBSCRIBE", "true")
	a.subscribeArgo = envOr("SUBSCRIBE_ARGO", "true")
	a.dynamicSub = envOr("DYNAMIC_SUB", "false")
	a.autoUpdate = envOr("AUTO_UPDATE", "false")
	a.warp = envOr("WARP", "false")
	a.stats = envOr("STATS", "true")
	a.hy2Obfs = envOr("HY2_OBFS", "gecko")
	a.hy2Hopping = os.Getenv("HY2_HOPPING")
	a.hy2Up = os.Getenv("HY2_UP")
	a.hy2Down = os.Getenv("HY2_DOWN")
	a.hy2Realm = envOr("HY2_REALM", "false")
	a.hy2RealmURL = envOr("HY2_REALM_URL", "https://realm.hy2.io")
	a.hy2RealmToken = envOr("HY2_REALM_TOKEN", "public")
	a.hy2RealmID = os.Getenv("HY2_REALM_ID")
	a.hy2RealmSTUN = envOr("HY2_REALM_STUN", "turn.cloudflare.com:3478,stun.nextcloud.com:3478,stun.sip.us:3478,global.stun.twilio.com:3478")
	a.ports = os.Getenv("PORTS")
	a.portMap = os.Getenv("PORT_MAP")
	a.cdn = os.Getenv("CDN")
	a.cdnPort = envOr("CDN_PORT", "443")
	a.argo = envOr("ARGO", "true")
	a.argoDomain = os.Getenv("ARGO_DOMAIN")
	a.argoAuth = os.Getenv("ARGO_AUTH")
	a.agentBinFlag = os.Getenv("SB_AGENT_BIN")
	a.agentURL = normalizeAgentURL(envOr("SB_AGENT_URL", defaultAgentURL))
	a.serverIPOver = os.Getenv("SERVER_IP")
	a.nodeName = os.Getenv("NODE_NAME")
	a.clientTemplate = os.Getenv("CLIENT_TEMPLATE")
	a.sni = os.Getenv("SNI")
	return a
}

func (a *app) configFile() string     { return filepath.Join(a.configDir, "conf/config.json") }
func (a *app) cloudflaredBin() string { return filepath.Join(a.configDir, "cloudflared") }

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

// dangerf 危险操作影响明示：确认前显示影响范围
func (a *app) dangerf(format string, args ...any) {
	a.logLine(a.out, fmt.Sprintf("%s影响：%s%s", yellow, fmt.Sprintf(format, args...), nc))
}
func (a *app) hint(s string)                     { fmt.Fprintf(a.out, "\033[33m\033[01m%s\033[0m\n", s) }
func (a *app) printf(format string, args ...any) { fmt.Fprintf(a.out, format, args...) }
func (a *app) println(s string)                  { fmt.Fprintln(a.out, s) }

// readLine 读一行（去尾 \r\n）；EOF 返回 ok=false。提示写 stderr（与 bash read -p 一致，
// 管道输入时提示不污染 stdout）。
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

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func validUUID(s string) bool { return uuidRe.MatchString(s) }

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

// ---------- 协议元数据 ----------
func protoIndex(name string) int {
	for i, p := range protoNames {
		if p == name {
			return i
		}
	}
	return -1
}
func isSupported(name string) bool { return protoIndex(name) >= 0 }

// 协议选择输入只接受字母：a=全选，b-h 组合如 bcdf。
// 全名/别名不再解析（展示文案仍保留全名+字母保可读性）；
// 内部 a.protocols 仍存全名逗号串（配置反推/生成用）。
var protoLetterHint = func() string {
	parts := make([]string, len(protoNames))
	for i, p := range protoNames {
		parts[i] = protoLetters[i] + "=" + p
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
	lo, hi := protoLetters[0][0], protoLetters[len(protoLetters)-1][0]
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
		out[i] = protoNames[j]
	}
	return strings.Join(out, ","), true
}

func protocolsToLetters(list string) string {
	var b strings.Builder
	for _, p := range strings.Split(list, ",") {
		if i := protoIndex(p); i >= 0 {
			b.WriteString(protoLetters[i])
		}
	}
	if b.String() == strings.Join(protoLetters, "") {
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
			a.errf("不支持的协议：%s（协议选择只接受字母：%s，如 --protocols bcdf）", p, protoLetterHint)
			os.Exit(1)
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

// ---------- 端口推算 ----------
func defaultPortsFor(list string) string {
	var out []string
	for _, p := range strings.Split(list, ",") {
		i := protoIndex(p)
		if i < 0 {
			i = 0
		}
		out = append(out, strconv.Itoa(protoCFPorts[i]))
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
	list = strings.ReplaceAll(list, " ", "")
	parr := strings.Split(protos, ",")
	var ports []string
	if list != "" {
		ports = strings.Split(list, ",")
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
			port = protoCFPorts[protoIndex(name)]
		}
		if isReservedPort(port) {
			return false // 18080/18081/18083/19090 为本机保留口，任何协议不得占（含 ws 占位）
		}
		eff[i] = port
	}
	for i := range parr {
		for j := i + 1; j < len(parr); j++ {
			if eff[i] != eff[j] {
				continue
			}
			t1 := protoTransports[protoIndex(parr[i])]
			t2 := protoTransports[protoIndex(parr[j])]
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
	if !portsListValid(strings.Join(a.portsArr, ","), cur) {
		a.errf("端口列表非法：%s（--ports 需与协议顺序对齐、空位=默认、1-65535、同传输不重复）", a.ports)
		os.Exit(1)
	}
	a.effPorts = nil
	for i, proto := range a.protosArr {
		port := protoCFPorts[protoIndex(proto)]
		if i < len(a.portsArr) && a.portsArr[i] != "" {
			port, _ = strconv.Atoi(a.portsArr[i])
		}
		a.effPorts = append(a.effPorts, port)
	}
	a.ports = trimJoined(a.portsArr)
}

func (a *app) normalizePortMap() {
	if a.portMap == "" {
		return
	}
	canon := map[int]string{}
	for i, proto := range a.protosArr {
		if proto == "vless-ws-tls" || i >= len(a.mapArr) {
			continue
		}
		ext := a.mapArr[i]
		if ext != "" {
			if !vPort(ext) {
				a.errf("--port-map 外网端口非法：%s（%s，须 1-65535 或空位）", ext, proto)
				os.Exit(1)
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
	a.portMap = trimJoined(a.mapArr)
}

func (a *app) portsLabel() string {
	if a.ports != "" {
		return fmt.Sprintf("手动/沿用端口（%s，空位=默认）", a.ports)
	}
	return "CF443系默认"
}

// ---------- CDN ----------
var (
	cdnIPv6Re     = regexp.MustCompile(`^\[([0-9a-fA-F:]+)\](:([0-9]+))?$`)
	cdnHostPortRe = regexp.MustCompile(`^([^:]+):([0-9]+)$`)
)

func isAllDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}
func (a *app) parseCDN() {
	a.cdnHost = ""
	if a.cdnPort == "" {
		a.cdnPort = "443"
	}
	if a.cdn == "" {
		return
	}
	if a.cdn == "off" || a.cdn == "none" {
		a.cdn = "off" // 明确关闭优选：Argo ws 连接地址回隧道域名（与未设置=默认优选区分）
		return
	}
	raw := a.cdn
	if isAllDigits(raw) {
		n, _ := strconv.Atoi(raw)
		if n >= 1 && n <= len(cdnDomains) {
			a.cdnHost = cdnDomains[n-1]
		} else {
			a.errf("CDN 序号超出范围：%s（1-%d）", raw, len(cdnDomains))
			os.Exit(1)
		}
	} else if m := cdnIPv6Re.FindStringSubmatch(raw); m != nil {
		a.cdnHost = m[1]
		if m[3] != "" {
			a.cdnPort = m[3]
		}
	} else if m := cdnHostPortRe.FindStringSubmatch(raw); m != nil {
		a.cdnHost, a.cdnPort = m[1], m[2]
	} else {
		a.cdnHost = raw
	}
	if !validHostOrIP(a.cdnHost) {
		a.errf("CDN 优选地址非法：%s（须域名或 IP，不含空白/控制/注入字符）", a.cdnHost)
		os.Exit(1)
	}
	if !vPort(a.cdnPort) {
		a.errf("CDN 端口非法：%s（须 1-65535）", a.cdnPort)
		os.Exit(1)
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
	a.cdn = a.cdnHost
}
func (a *app) listCDN() {
	a.println("CDN 优选候选（--cdn 序号 / 域名）：")
	for i, d := range cdnDomains {
		a.printf("  %d. %s\n", i+1, d)
	}
	a.println("也可直接给域名 / IP[:端口]，例如 --cdn openai.com 或 --cdn 1.1.1.1:443；--cdn off 关闭优选（Argo ws 地址回隧道域名）")
}

// ---------- 节点名 ----------
func flagEmoji(cc string) string {
	var b strings.Builder
	for _, ch := range cc {
		b.WriteRune(0x1F1E6 + (ch - 'A'))
	}
	return b.String()
}
func (a *app) httpGet(url string, timeout time.Duration) string {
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
	resp, err := client.Get(url)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return ""
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(data)
}

var (
	countryCodeRe  = regexp.MustCompile(`^[A-Z]{2}$`)
	countryJSONRe  = regexp.MustCompile(`"countryCode"\s*:\s*"([A-Z]{2})"`)
	lastArgsLineRe = regexp.MustCompile(`^([A-Z_0-9]+)=(.*)$`)
)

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
			if m := countryJSONRe.FindStringSubmatch(body); m != nil {
				return m[1]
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
	ch := make(chan result, len(urls))
	for i, url := range urls {
		go func(idx int, url string) {
			cc := parsers[idx](a.httpGet(url, 3*time.Second))
			if !countryCodeRe.MatchString(cc) {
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
		if out, e := exec.Command("uname", "-n").Output(); e == nil {
			h = strings.TrimSpace(string(out))
		}
	}
	h = strings.Join(strings.Fields(h), "")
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
func (a *app) autoNodeName() string {
	host := hostnameClean()
	a.detectCountry()
	if a.countryCode != "" {
		return flagEmoji(a.countryCode) + " " + host
	}
	a.warnf("未能探测公网 IP 所在国家，节点名只用主机名：%s（可 --node-name 手动指定）", host)
	return host
}
func (a *app) resolveNodeName() {
	a.nodeName = stripFlagPrefix(a.nodeName)
	if a.nodeForceAuto || a.nodeName == "" || a.nodeName == "sing-box" {
		a.nodeName = hostnameClean()
		a.nodeForceAuto = false
	}
	a.detectCountry()
	if a.countryCode != "" {
		a.genNodeName = flagEmoji(a.countryCode) + " " + a.nodeName
	} else {
		a.warnf("未能探测公网 IP 所在国家，节点名只用主机名部分：%s", a.nodeName)
		a.genNodeName = a.nodeName
	}
	a.genNodeEnc = urlEncodeFragment(a.genNodeName)
}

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

// lastArgRows 落盘行表：键集须与 lastArgFields 一一对应（refactor_test 守）。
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
