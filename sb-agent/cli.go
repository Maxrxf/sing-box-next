package main

// CLI 层（阶段 5 终局）：原 bash 脚本的菜单/向导/参数解析/状态反推全部迁入。
// bash 只剩引导层（下载 agent 后 exec），sb 快捷指令直接指向 agent 二进制。

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const scriptVersion = "v7.11"
const fallbackVersion = "1.14.11"
const defaultTemplateURL = "https://raw.githubusercontent.com/Maxrxf/client_template/main/sing-box"
const defaultAgentURL = "https://raw.githubusercontent.com/Maxrxf/sing-box-next/main/sb-agent-linux-{arch}"

var protoNames = []string{"xtls-reality", "hysteria2", "tuic", "vless-ws-tls", "anytls-reality", "naive", "snell"}
var protoLetters = []string{"b", "c", "d", "e", "f", "g", "h"}
var protoTransports = []string{"tcp", "udp", "udp", "tcp", "tcp", "both", "tcp"}
var protoCFPorts = []int{443, 443, 8443, 2096, 8443, 2083, 2053}

const cf443Label = "CF443系默认（xtls/hy2 443、tuic/anytls 8443、naive 2083、snell 2053；ws 走 Argo 回环不占公网端口）"

var cdnDomains = []string{"openai.com", "staticdelivery.nexusmods.com", "www.shopify.com", "cdn.204910.best", "xin.usfox.qzz.io", "saas.sin.fan", "nrt.xxxxxxxx.nyc.mn", "cf.877771.xyz", "nrtcfdns.zone.id", "cloudflare-ip.mofashi.ltd", "cfyx.aliyun.20237737.xyz"}

func defaultProtocols() string { return strings.Join(protoNames, ",") }

const (
	agentPort      = 18080
	argoOriginPort = 18081
	subscribePort  = 18082
	metricsPortWS  = 18083
	statsPort      = 19090
	red            = "\033[0;31m"
	green          = "\033[0;32m"
	yellow         = "\033[1;33m"
	blue           = "\033[0;34m"
	nc             = "\033[0m"
)

type app struct {
	configDir  string
	sysctlConf string
	binPath    string
	logFile    string
	sbPath     string
	systemdDir string
	initdDir   string
	runDir     string
	prog       string
	in         *bufio.Reader
	inputErrs  int  // 连续输入错误计数，达 5 退出，正确输入重置
	nodesFull  bool // sb -n --full 显示参数明细
	out        io.Writer
	errOut     io.Writer
	// 参数（命令行 > last-args > 环境 > 默认）
	protocols      string
	savedProtocols string
	ports          string
	portMap        string
	sni            string
	serverIP       string // last-args/--server-ip
	serverIPOver   string
	hy2Obfs        string
	hy2Hopping     string
	hy2Up, hy2Down string
	hy2Realm       string
	hy2RealmURL    string
	hy2RealmToken  string
	hy2RealmID     string
	hy2RealmSTUN   string
	cdn            string
	cdnPort        string
	cdnHost        string
	argo           string // ""=未表态
	argoDomain     string
	argoAuth       string
	nodeName       string
	nodeManual     bool
	nodeForceAuto  bool
	nodeLegacy     bool
	clientTemplate string
	templateSource string
	subscribe      string
	subscribeArgo  string
	dynamicSub     string
	autoUpdate     string
	stats          string
	subscribeToken string
	statsSecret    string
	uuidOverride   string
	realityPriv    string
	realityPub     string
	agentBinFlag   string
	agentURL       string
	forceConfig    bool
	cliPortsSet    bool
	loadMigrate    bool
	// 运行时
	osID, osLike, pkg, arch string
	argoEnabled, argoTunnel bool
	subscribeEnabled        bool
	argoType, argoRuns      string
	argoDomainEff           string
	agentResolved           bool
	legacyCleaned           bool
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

func newApp() *app {
	a := &app{
		configDir:   envOr("CONFIG_DIR", "/etc/sing-box"),
		sysctlConf:  envOr("SYSCTL_CONF", "/etc/sysctl.conf"),
		binPath:     envOr("SB_BIN_PATH", "/usr/local/bin/sing-box"),
		logFile:     envOr("SB_LOG_FILE", "/var/log/sing-box-install.log"),
		sbPath:      envOr("SB_PATH", "/usr/bin/sb"),
		systemdDir:  envOr("SB_SYSTEMD_DIR", "/etc/systemd/system"),
		initdDir:    envOr("SB_INITD_DIR", "/etc/init.d"),
		runDir:      envOr("SB_RUN_DIR", "/run"),
		prog:        os.Args[0],
		in:          bufio.NewReader(os.Stdin),
		out:         os.Stdout,
		errOut:      os.Stderr,
		loadMigrate: true,
	}
	a.protocols = defaultProtocols()
	a.subscribe = envOr("SUBSCRIBE", "true")
	a.subscribeArgo = envOr("SUBSCRIBE_ARGO", "true")
	a.dynamicSub = envOr("DYNAMIC_SUB", "false")
	a.autoUpdate = envOr("AUTO_UPDATE", "false")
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
	a.agentURL = envOr("SB_AGENT_URL", defaultAgentURL)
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
	if f, err := os.OpenFile(a.logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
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
	domainRe    = regexp.MustCompile(`^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$`)
	argoTokenRe = regexp.MustCompile(`^[A-Za-z0-9+/=._-]{120,250}$`)
)

func vYN(s string) bool     { return len(s) == 1 && strings.ContainsRune("YyNn", rune(s[0])) }
func vDomain(s string) bool { return domainRe.MatchString(s) }
func vObfs(s string) bool   { return s == "gecko" || s == "salamander" || s == "none" }
func vChoice(max byte) func(string) bool {
	return func(s string) bool { return len(s) == 1 && s[0] >= '0' && s[0] <= max }
}
func v12(s string) bool  { return vChoice('2')(s) && s != "0" }
func v123(s string) bool { return vChoice('3')(s) && s != "0" }
func v01(s string) bool  { return vChoice('1')(s) }
func vArgoJSON(s string) bool {
	return strings.Contains(s, `"TunnelSecret"`) && strings.Contains(s, `"TunnelID"`)
}
func vArgoToken(s string) bool { return argoTokenRe.MatchString(s) }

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

var protoAliases = map[string]string{
	"xtls": "xtls-reality", "vless-reality": "xtls-reality", "xtls+reality": "xtls-reality",
	"hy2": "hysteria2", "vless-ws": "vless-ws-tls", "vless+ws+tls": "vless-ws-tls",
	"anytls": "anytls-reality", "anytls+reality": "anytls-reality", "snell-v6": "snell",
}

func normalizeProtocol(s string) string {
	if len(s) == 1 {
		for i, l := range protoLetters {
			if l == s {
				return protoNames[i]
			}
		}
	}
	if canon, ok := protoAliases[s]; ok {
		return canon
	}
	return s
}

func lettersToProtocols(input string) (string, bool) {
	input = strings.ReplaceAll(input, " ", "")
	if input == "" {
		return "", false
	}
	if input == "a" {
		return defaultProtocols(), true
	}
	var out []string
	seen := map[string]bool{}
	add := func(name string) bool {
		if !isSupported(name) || seen[name] {
			return false
		}
		seen[name] = true
		out = append(out, name)
		return true
	}
	if strings.Trim(input, "bcdefgh") == "" {
		for _, ch := range input {
			if !add(normalizeProtocol(string(ch))) {
				return "", false
			}
		}
		return strings.Join(out, ","), true
	}
	for _, r := range strings.Split(input, ",") {
		if !add(normalizeProtocol(r)) {
			return "", false
		}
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
	if b.String() == "bcdefgh" {
		return "a"
	}
	return b.String()
}

func (a *app) validateProtocols(list string) {
	a.protosArr = nil
	for _, p := range strings.Split(list, ",") {
		norm := normalizeProtocol(p)
		if isSupported(norm) {
			a.protosArr = append(a.protosArr, norm)
		} else {
			a.errf("不支持的协议：%s（只留：xtls-reality / hysteria2 / tuic / vless-ws-tls / anytls-reality / naive / snell）", p)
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
func portsFor(list string, table []int) string {
	var out []string
	for _, p := range strings.Split(list, ",") {
		i := protoIndex(normalizeProtocol(p))
		if i < 0 {
			i = 0
		}
		out = append(out, strconv.Itoa(table[i]))
	}
	return strings.Join(out, ",")
}
func defaultPortsFor(list string) string { return portsFor(list, protoCFPorts) }
func oldCFPortsFor(list string) string {
	return portsFor(list, []int{443, 443, 8443, 2096, 2053, 2083, 23456})
}
func legacyPortsFor(list, base string, dual string) string {
	b, _ := strconv.Atoi(base)
	var out []string
	for _, p := range strings.Split(list, ",") {
		i := protoIndex(p)
		if i < 0 {
			i = 0
		}
		port := b + i
		if p == "hysteria2" && dual == "true" {
			port = b
		}
		out = append(out, strconv.Itoa(port))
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
			if normalizeProtocol(o) == normalizeProtocol(p) && j < len(ops) {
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
		name := normalizeProtocol(p)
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
		if port == argoOriginPort && name != "vless-ws-tls" {
			return false
		}
		if port == subscribePort || port == metricsPortWS {
			return false
		}
		eff[i] = port
	}
	for i := range parr {
		for j := i + 1; j < len(parr); j++ {
			if eff[i] != eff[j] {
				continue
			}
			t1 := protoTransports[protoIndex(normalizeProtocol(parr[i]))]
			t2 := protoTransports[protoIndex(normalizeProtocol(parr[j]))]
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
	resp, err := (&http.Client{Timeout: timeout}).Get(url)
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

func (a *app) detectCountry() {
	if a.countryDetected {
		return
	}
	a.countryDetected = true
	a.countryCode = ""
	out := ""
	if body := a.httpGet("https://www.cloudflare.com/cdn-cgi/trace", 3*time.Second); body != "" {
		for _, line := range strings.Split(body, "\n") {
			if strings.HasPrefix(line, "loc=") {
				out = strings.TrimSpace(line[4:])
			}
		}
	}
	ccRe := countryCodeRe
	if !ccRe.MatchString(out) {
		body := a.httpGet("http://ip-api.com/json/?fields=countryCode", 3*time.Second)
		if m := countryJSONRe.FindStringSubmatch(body); m != nil {
			out = m[1]
		}
	}
	if !ccRe.MatchString(out) {
		out = strings.TrimSpace(a.httpGet("https://ipinfo.io/country", 3*time.Second))
	}
	if !ccRe.MatchString(out) {
		out = strings.TrimSpace(a.httpGet("https://ifconfig.co/country-iso", 3*time.Second))
	}
	if ccRe.MatchString(out) {
		a.countryCode = out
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
	repl := map[rune]string{' ': "%20", '#': "%23", '&': "%26", '?': "%3F", '%': "%25", '"': "%22", '<': "%3C", '>': "%3E", '\\': "%5C", '^': "%5E", '`': "%60", '{': "%7B", '|': "%7C", '}': "%7D"}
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
		a.nodeForceAuto, a.nodeLegacy = false, false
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
// lastArgFields：last-args 键 -> 字段指针单表，读取判定与赋值共用（旧键
// PORT/DUAL_443/PORT_LAYOUT 只进 vals 供端口迁移，不赋值）。
func (a *app) lastArgFields() map[string]*string {
	return map[string]*string{
		"PORTS": &a.ports, "PROTOCOLS": &a.protocols, "SNI": &a.sni, "SERVER_IP": &a.serverIP,
		"HY2_HOPPING": &a.hy2Hopping, "HY2_OBFS": &a.hy2Obfs, "HY2_UP": &a.hy2Up, "HY2_DOWN": &a.hy2Down,
		"HY2_REALM": &a.hy2Realm, "HY2_REALM_URL": &a.hy2RealmURL, "HY2_REALM_TOKEN": &a.hy2RealmToken,
		"HY2_REALM_ID": &a.hy2RealmID, "HY2_REALM_STUN": &a.hy2RealmSTUN, "PORT_MAP": &a.portMap,
		"CDN": &a.cdn, "CDN_PORT": &a.cdnPort, "ARGO": &a.argo, "ARGO_DOMAIN": &a.argoDomain,
		"ARGO_AUTH": &a.argoAuth, "NODE_NAME": &a.nodeName,
		"CLIENT_TEMPLATE": &a.clientTemplate, "AGENT_URL": &a.agentURL, "SUBSCRIBE": &a.subscribe,
		"SUBSCRIBE_ARGO": &a.subscribeArgo, "DYNAMIC_SUB": &a.dynamicSub, "AUTO_UPDATE": &a.autoUpdate,
		"SUBSCRIBE_TOKEN": &a.subscribeToken, "STATS": &a.stats, "STATS_SECRET": &a.statsSecret,
		"UUID_CONFIRM": &a.uuidOverride, "REALITY_PRIVATE": &a.realityPriv, "REALITY_PUBLIC": &a.realityPub,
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

func (a *app) loadLastArgsFile(path string) {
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
		if _, ok := fields[m[1]]; !ok && m[1] != "PORT" && m[1] != "DUAL_443" && m[1] != "PORT_LAYOUT" {
			continue
		}
		vals[m[1]] = parseShellValue(m[2])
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
	a.savedProtocols = a.protocols
	if a.nodeName == "" || a.nodeName == "sing-box" {
		a.nodeName = ""
		a.nodeLegacy = true
	} else {
		a.nodeLegacy = false
	}
	if a.loadMigrate && a.savedProtocols != "" {
		layout, port, dual := vals["PORT_LAYOUT"], vals["PORT"], vals["DUAL_443"]
		switch {
		case a.ports == "" && layout == "cf":
			a.ports = oldCFPortsFor(a.savedProtocols)
			a.warnf("检测到旧版端口，已沿用旧端口（%s），客户端链接不变；想恢复 CF443系默认用 sb -d 选 1，手动指定用 --ports", a.ports)
		case a.ports == "" && (layout == "legacy" || port != "" || dual == "true"):
			if port == "" {
				port = "443"
			}
			a.ports = legacyPortsFor(a.savedProtocols, port, dual)
			a.warnf("检测到旧版端口，已沿用旧端口（%s），客户端链接不变；想恢复 CF443系默认用 sb -d 选 1，手动指定用 --ports", a.ports)
		case a.ports != "" && a.ports == defaultPortsFor(a.savedProtocols):
			a.ports = ""
		case a.ports != "" && (layout == "random" || layout == "legacy" || layout == "cf"):
			a.warnf("已沿用现有端口（%s），客户端链接不变；想恢复 CF443系默认用 sb -d 选 1，手动指定用 --ports", a.ports)
		}
	}
}

func (a *app) ensureDirs() {
	for _, d := range []string{"conf", "sub", "cert", "log"} {
		os.MkdirAll(filepath.Join(a.configDir, d), 0o755)
	}
}
func (a *app) ensureLayout() {
	if _, err := os.Stat(a.configDir); err != nil {
		return
	}
	a.ensureDirs()
	pairs := [][2]string{
		{"config.json", "conf/config.json"}, {"client.json", "sub/sing-box.json"},
		{"subscription-info.txt", "sub/subscription-info.txt"}, {"client-info.txt", "sub/subscription-info.txt"},
		{"client-template.json", "conf/client-template.json"}, {"last-args.conf", "conf/last-args.conf"},
		{"subscription.b64", "sub/subscription.b64"}, {"subscription.txt", "sub/subscription.txt"},
		{"cert.pem", "cert/cert.pem"}, {"cert_200.pem", "cert/cert_200.pem"}, {"key.pem", "cert/key.pem"},
		{"sing-box.log", "log/sing-box.log"}, {"argo.log", "log/argo.log"}, {"agent.log", "log/agent.log"},
	}
	for _, p := range pairs {
		src := filepath.Join(a.configDir, p[0])
		dst := filepath.Join(a.configDir, p[1])
		if _, err := os.Stat(src); err == nil {
			if _, err := os.Stat(dst); err != nil {
				os.Rename(src, dst)
			}
		}
	}
	baks, _ := filepath.Glob(filepath.Join(a.configDir, "config.json.bak.*"))
	for _, b := range baks {
		dst := filepath.Join(a.configDir, "conf", filepath.Base(b))
		if _, err := os.Stat(dst); err != nil {
			os.Rename(b, dst)
		}
	}
}

// deriveStateFromConfig 配置即状态：从 conf/config.json 反推（等价 v6.39 bash+jq）
func (a *app) deriveStateFromConfig() {
	data, err := os.ReadFile(a.configFile())
	if err != nil {
		return
	}
	var root map[string]any
	if json.Unmarshal(data, &root) != nil {
		return
	}
	inbounds, _ := root["inbounds"].([]any)
	if len(inbounds) == 0 {
		return
	}
	var tags, ports []string
	uuid, sni, priv := "", "", ""
	obfs, up, down := "", "", ""
	realmURL, realmTok, realmID, realmSTUN := "", "", "", ""
	hasHy2 := false
	for _, iv := range inbounds {
		in, _ := iv.(map[string]any)
		tag, _ := in["tag"].(string)
		tags = append(tags, tag)
		lp, _ := in["listen_port"].(float64)
		if tag == "vless-ws-tls" && int(lp) == argoOriginPort {
			ports = append(ports, "")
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
		}
		tls, _ := in["tls"].(map[string]any)
		if sni == "" && (tag == "xtls-reality" || tag == "hysteria2" || tag == "tuic") {
			sni, _ = tls["server_name"].(string)
		}
		if priv == "" {
			if r, ok := tls["reality"].(map[string]any); ok {
				priv, _ = r["private_key"].(string)
			}
		}
		if tag == "hysteria2" {
			hasHy2 = true
			if o, ok := in["obfs"].(map[string]any); ok {
				obfs, _ = o["type"].(string)
			}
			if obfs == "" {
				obfs = "none"
			}
			if v, ok := in["up_mbps"].(float64); ok {
				up = strconv.Itoa(int(v))
			}
			if v, ok := in["down_mbps"].(float64); ok {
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
	dProtos := strings.Join(tags, ",")
	if dProtos == "" {
		return
	}
	wsKept := hasProto(a.savedProtocols, "vless-ws-tls") && !hasProto(dProtos, "vless-ws-tls")
	if !wsKept {
		a.protocols = dProtos
		a.savedProtocols = dProtos
		dPorts := strings.Join(ports, ",")
		if dPorts == defaultPortsFor(dProtos) {
			a.ports = ""
		} else {
			a.ports = dPorts
		}
	}
	if uuid != "" {
		a.uuidOverride = uuid
	}
	if sni != "" {
		a.sni = sni
	}
	if priv != "" {
		a.realityPriv = priv
	}
	if hasHy2 {
		if obfs != "" {
			a.hy2Obfs = obfs
		}
		a.hy2Up, a.hy2Down = up, down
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
		a.subscribeToken = string(b)
	}
	if b, err := os.ReadFile(filepath.Join(a.configDir, ".stats-secret")); err == nil && len(b) > 0 {
		a.statsSecret = string(b)
	}
	if data, err := os.ReadFile(filepath.Join(a.configDir, "sub/sing-box.json")); err == nil {
		var client map[string]any
		if json.Unmarshal(data, &client) == nil {
			if outs, ok := client["outbounds"].([]any); ok {
				for _, ov := range outs {
					o, _ := ov.(map[string]any)
					if tls, ok := o["tls"].(map[string]any); ok {
						if r, ok := tls["reality"].(map[string]any); ok {
							if pub, ok := r["public_key"].(string); ok && pub != "" {
								a.realityPub = pub
								break
							}
						}
					}
				}
			}
		}
	}
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (a *app) saveLastArgs() {
	os.MkdirAll(filepath.Join(a.configDir, "conf"), 0o755)
	var b strings.Builder
	b.WriteString("# sing-box 最小状态（自动生成；协议/端口/凭证等从 conf/config.json 反推，此文件只存不可反推项，含 Argo 凭据勿外传）\n")
	sip := a.serverIP
	if sip == "" {
		sip = a.genServerIP
	}
	// quote=单引号转义（值可能含空格/特殊字符）；always=空也写（带默认值）
	rows := []struct {
		key, val string
		quote    bool
		always   bool
	}{
		{"SERVER_IP", sip, false, false},
		{"HY2_HOPPING", a.hy2Hopping, false, false},
		{"PORT_MAP", a.portMap, false, false},
		{"CDN", a.cdn, false, false},
		{"CDN_PORT", a.cdnPort, false, false},
		{"SUBSCRIBE", strOr(a.subscribe, "true"), false, true},
		{"SUBSCRIBE_ARGO", strOr(a.subscribeArgo, "true"), false, true},
		{"DYNAMIC_SUB", strOr(a.dynamicSub, "false"), false, true},
		{"AUTO_UPDATE", strOr(a.autoUpdate, "false"), false, true},
		{"ARGO", strOr(a.argo, "false"), false, true},
		{"ARGO_DOMAIN", a.argoDomain, false, false},
		{"ARGO_AUTH", a.argoAuth, true, false},
		{"NODE_NAME", a.nodeName, true, false},
		{"AGENT_URL", a.agentURL, true, false},
		{"CLIENT_TEMPLATE", a.clientTemplate, true, false},
	}
	for _, r := range rows {
		if r.val == "" && !r.always {
			continue
		}
		v := r.val
		if r.quote {
			v = shellQuote(v)
		}
		fmt.Fprintf(&b, "%s=%s\n", r.key, v)
	}
	os.WriteFile(filepath.Join(a.configDir, "conf/last-args.conf"), []byte(b.String()), 0o600)
}
func strOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func (a *app) loadLastArgs() {
	f := filepath.Join(a.configDir, "conf/last-args.conf")
	if _, err := os.Stat(f); err == nil {
		a.loadLastArgsFile(f)
		a.infof("已沿用上次参数 %s（--fresh 可忽略）", f)
	}
	a.deriveStateFromConfig()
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
