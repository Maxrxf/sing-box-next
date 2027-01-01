package main

// app 核心：版本/默认地址常量、app 状态结构、日志与输出。
// bash 只剩引导层（下载 agent 后 exec），sb 快捷指令直接指向 agent 二进制。

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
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
