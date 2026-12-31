// sb-agent：sing-box 安装脚本的 Go 守护进程（单进程替代原 python 多服务）。
//
// 职责（全部只听/只连 127.0.0.1，纯本地，不向第三方上报）：
//  1. 订阅 HTTP 服务：入口 /<token>/sub 按 UA 自动分格式
//     （sing-box 客户端得 JSON，Throne/浏览器/未知得 base64，
//     ?format=txt|sing-box 手动覆盖兜底；/<token>、/<token>/ 与其余子路径 404），
//     按 Host 动态渲染：请求 Host 非 trycloudflare 临时域名时，直连节点地址
//     替换为 Host（域名/IPv4/IPv6 入口得对应节点地址，ws Argo 链接不变；
//     --dynamic-sub 开启（默认关），--server-ip 告知当前服务器 IP），
//     行为与原 subscribe-server.py 一致（token 读 .subscribe-token，每请求现读，
//     重置 token 立即生效）。同时听 dispatch 端口（18080）与订阅端口（18082，
//     兼容固定隧道旧 ingress 直指订阅端口的配置）。
//  2. ws/订阅分流：dispatch 端口 18080 作为临时隧道唯一源站，ws path 反代到
//     sing-box 本机纯 WS 入站 18081（含 WebSocket 升级与长连接双向转发），
//     订阅路径内部处理，其余 404。临时隧道只起一个 cloudflared 指 18080，
//     ws 与订阅共用同一临时域名。
//  3. 临时域名 watcher：轮询 cloudflared metrics /quicktunnel，域名变化时刷新
//     subscription.txt、subscription-info.txt、sing-box.json 里的占位符/旧域名并重算
//     subscription.b64（与原 bash watcher 等价；临时模式 ws/sub 同域名，
//     Token 模式订阅固定、只刷 ws 临时域名）。
//  4. 流量统计采样：等价原 stats-sampler.py，读 clash_api /connections 聚合
//     总量与按协议流量，跨 sing-box 重启累计，状态 .stats-state.json 格式不变。
//     --once / --reset 供 sb -t 调用。
//  5. 日志轮转：周期检查 log/ 下 sing-box.log、argo.log、agent.log，
//     超 5MB 以 copytruncate 方式截断保留尾部 1MB，不重启服务。
//  6. 隧道健康自愈：周期检查 .argo-domain 临时域名 DNS 解析（系统解析器，
//     失败时 DoH 1.1.1.1 复核），连续 2 次失败判定坏域名（quick tunnel
//     偶发 NXDOMAIN），重启 cloudflared 服务换新域名（watcher 自动回填）。
//     两次自愈间隔至少 5 分钟，连续自愈失败 3 次停手；新域名解析正常后
//     计数清零。固定隧道（域名非 trycloudflare.com）不自愈；cloudflared
//     metrics 无响应（隧道被手动停/进程不在）时不自愈，避免违背 sb -a。
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const version = "sb-agent v2.0.0"

type config struct {
	configDir          string
	dispatchPort       int
	subscribePort      int
	wsOrigin           string
	wsPath             string
	metricsPort        int
	statsPort          int
	subscribe          bool
	wsProxy            bool
	watch              bool
	stats              bool
	once               bool
	reset              bool
	argoRestartCmd     string
	serverIP           string
	dynamicSub         bool
	tunnelHealthSec    int
	tunnelHealCooldown int
}

var cfg config

// daemonFlags：守护进程模式的标志前缀（服务定义以 --config-dir 开头）。
// 其余无参/子命令/短选项走 CLI（菜单/安装/管理，阶段 5 迁入）。
var daemonFlagPrefixes = []string{
	"--config-dir", "--dispatch-port", "--subscribe-port", "--ws-origin",
	"--ws-path", "--metrics-port", "--stats-port", "--subscribe=",
	"--ws-proxy", "--watch", "--stats=", "--argo-restart-cmd",
	"--server-ip=", "--dynamic-sub=", "--tunnel-health-interval",
	"--tunnel-heal-cooldown", "--once", "--reset", "--version",
}

func isDaemonInvocation(args []string) bool {
	if len(args) == 0 {
		return false
	}
	for _, p := range daemonFlagPrefixes {
		if strings.HasPrefix(args[0], p) {
			return true
		}
	}
	return false
}

func main() {
	if len(os.Args) > 1 {
		var err error
		switch os.Args[1] {
		case "gen":
			err = runGen(os.Args[2:])
		case "svc":
			err = runSvc(os.Args[2:])
		case "validate-template":
			err = runValidateTemplate(os.Args[2:])
		case "embedded-template":
			fmt.Fprint(os.Stdout, embeddedTemplate)
		default:
			if isDaemonInvocation(os.Args[1:]) {
				goto daemon
			}
			os.Exit(runCLI(os.Args[1:]))
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, os.Args[1]+":", err)
			os.Exit(1)
		}
		return
	}
	// 无参数：CLI 主菜单（sb 快捷指令指向本二进制）
	os.Exit(runCLI(nil))
daemon:
	var showVersion bool
	flag.StringVar(&cfg.configDir, "config-dir", "/etc/sing-box", "config directory")
	flag.IntVar(&cfg.dispatchPort, "dispatch-port", 18080, "ws/subscribe dispatch port (tunnel origin)")
	flag.IntVar(&cfg.subscribePort, "subscribe-port", 18082, "subscribe-only port (legacy ingress compat)")
	flag.StringVar(&cfg.wsOrigin, "ws-origin", "127.0.0.1:18081", "vless-ws origin host:port")
	flag.StringVar(&cfg.wsPath, "ws-path", "", "ws path override (default: read from config.json)")
	flag.IntVar(&cfg.metricsPort, "metrics-port", 18083, "cloudflared metrics port")
	flag.IntVar(&cfg.statsPort, "stats-port", 19090, "clash_api port")
	flag.BoolVar(&cfg.subscribe, "subscribe", true, "serve subscription paths")
	flag.BoolVar(&cfg.wsProxy, "ws-proxy", true, "proxy ws path to ws origin")
	flag.BoolVar(&cfg.watch, "watch", false, "watch temp tunnel domain via metrics")
	flag.BoolVar(&cfg.stats, "stats", false, "sample traffic stats")
	flag.StringVar(&cfg.argoRestartCmd, "argo-restart-cmd", "", "temp tunnel restart command, comma-separated argv (empty=self-heal off)")
	flag.StringVar(&cfg.serverIP, "server-ip", "", "current server IP in node links, for Host-based dynamic subscription rendering")
	flag.BoolVar(&cfg.dynamicSub, "dynamic-sub", false, "render subscription by request Host (default off)")
	flag.IntVar(&cfg.tunnelHealthSec, "tunnel-health-interval", 60, "temp tunnel domain DNS health check interval seconds")
	flag.IntVar(&cfg.tunnelHealCooldown, "tunnel-heal-cooldown", 300, "minimum seconds between tunnel self-heal restarts")
	flag.BoolVar(&cfg.once, "once", false, "sample stats once and exit")
	flag.BoolVar(&cfg.reset, "reset", false, "reset stats baseline and exit")
	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.Parse()

	if showVersion {
		fmt.Println(version)
		return
	}
	if cfg.reset {
		if err := statsReset(); err != nil {
			log.Fatalf("stats reset: %v", err)
		}
		return
	}
	if cfg.once {
		if err := statsSampleOnce(); err != nil {
			log.Fatalf("stats sample: %v", err)
		}
		return
	}

	log.SetFlags(log.LstdFlags)
	log.Printf("%s starting: config-dir=%s dispatch=127.0.0.1:%d subscribe-port=%d subscribe=%v ws-proxy=%v watch=%v stats=%v tunnel-heal=%v",
		version, cfg.configDir, cfg.dispatchPort, cfg.subscribePort, cfg.subscribe, cfg.wsProxy, cfg.watch, cfg.stats,
		cfg.argoRestartCmd != "")

	go logRotateLoop()
	if cfg.argoRestartCmd != "" {
		go tunnelHealthLoop()
	}
	if cfg.stats {
		go statsLoop()
	}
	if cfg.watch {
		go watchLoop()
	}

	// 订阅端口（18082）：只服务订阅路径，兼容旧固定隧道 ingress 直指此端口。
	// 与 dispatch 端口相同或为 0 时不重复监听。
	if cfg.subscribePort > 0 && cfg.subscribePort != cfg.dispatchPort {
		subSrv := &http.Server{
			Addr:              fmt.Sprintf("127.0.0.1:%d", cfg.subscribePort),
			Handler:           http.HandlerFunc(subscribeOnlyHandler),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			if err := subSrv.ListenAndServe(); err != nil {
				log.Printf("subscribe port %d: %v", cfg.subscribePort, err)
			}
		}()
	}

	srv := &http.Server{
		Addr:              fmt.Sprintf("127.0.0.1:%d", cfg.dispatchPort),
		Handler:           http.HandlerFunc(dispatchHandler),
		ReadHeaderTimeout: 10 * time.Second,
		// 不设 Read/WriteTimeout：ws 长连接不能被掐断。
	}
	log.Fatal(srv.ListenAndServe())
}

// ---------- 订阅服务 ----------

var subscribeRoutes = map[string]struct {
	file  string
	ctype string
}{
	"":         {"sub/subscription.b64", "text/plain; charset=utf-8"},
	"txt":      {"sub/subscription.txt", "text/plain; charset=utf-8"},
	"sing-box": {"sub/sing-box.json", "application/json; charset=utf-8"},
}

var singBoxUARe = regexp.MustCompile(`(?i)(sing-?box|^(sfa|sfi|sfm)([^a-z]|$))`)

func isSingBoxUA(ua string) bool { return singBoxUARe.MatchString(ua) }

func currentToken() string {
	data, err := os.ReadFile(filepath.Join(cfg.configDir, ".subscribe-token"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// serveSubscribe 处理 /<token>/<route>；命中返回 true（已写响应），未命中返回 false。
func serveSubscribe(w http.ResponseWriter, r *http.Request) bool {
	if !cfg.subscribe {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	path := r.URL.Path
	if strings.Contains(path, "..") {
		return false
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	token := currentToken()
	// 入口固定 /<token>/sub；/<token>、/<token>/ 与其余子路径 404。
	if token == "" || len(parts) != 2 || parts[0] != token || parts[1] != "sub" {
		return false
	}
	routeName := ""
	// ?format 手动覆盖优先于 UA；无 format 时按 UA 分发：
	// sing-box 官方客户端 UA 形如 "SFA (sing-box 1.14.3; ...)"（SFI/SFM 同理），
	// 含 sing-box/singbox 或以 sfa/sfi/sfm 开头得 JSON；Throne（Throne/<版本>）、
	// 浏览器、未知 UA 得 base64。
	if format := strings.ToLower(r.URL.Query().Get("format")); format != "" {
		switch format {
		case "txt", "sing-box":
			routeName = format
		default:
			return false
		}
	} else if isSingBoxUA(r.UserAgent()) {
		routeName = "sing-box"
	}
	route, ok := subscribeRoutes[routeName]
	if !ok {
		return false
	}
	// 按 Host 动态渲染：base64 需从明文链接现渲染再编码（文件里的 b64 是原 IP 版）
	srcFile := route.file
	if host := dynamicHost(r); host != "" && routeName == "" {
		srcFile = subscribeRoutes["txt"].file
	}
	data, err := os.ReadFile(filepath.Join(cfg.configDir, srcFile))
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "not found", http.StatusNotFound)
		return true
	}
	if host := dynamicHost(r); host != "" {
		switch routeName {
		case "":
			data = []byte(base64.StdEncoding.EncodeToString(renderLinks(data, host)))
		case "txt":
			data = renderLinks(data, host)
		case "sing-box":
			data = renderSingBoxJSON(data, host)
		}
	}
	w.Header().Set("Content-Type", route.ctype)
	w.Header().Set("Content-Length", fmt.Sprint(len(data)))
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
	return true
}

// ---------- 按 Host 动态订阅 ----------

var hostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

// requestHost 取请求 Host（去端口、去 IPv6 方括号、小写），非法返回空。
func requestHost(r *http.Request) string {
	h := strings.TrimSpace(r.Host)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	if net.ParseIP(h) != nil {
		return h
	}
	if len(h) <= 253 && hostnameRe.MatchString(h) {
		return h
	}
	return ""
}

// dynamicHost：需要按 Host 渲染时返回目标地址，否则空。
// Host 为空、等于当前服务器 IP、或 trycloudflare 临时域名时保持原样
// （临时域名访问时节点仍走公网 IP，ws 链接本来就是临时域名）。
func dynamicHost(r *http.Request) string {
	if !cfg.dynamicSub {
		return ""
	}
	serverIP := strings.Trim(strings.TrimSpace(cfg.serverIP), "[]")
	if serverIP == "" {
		return ""
	}
	host := requestHost(r)
	if host == "" || host == strings.ToLower(serverIP) {
		return ""
	}
	if host == "trycloudflare.com" || strings.HasSuffix(host, ".trycloudflare.com") {
		return ""
	}
	return host
}

// urlHost：链接里写地址的形态，IPv6 加方括号。
func urlHost(host string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

// renderLinks 把明文链接里直连节点的服务器 IP 换成 host。
// 直连链接形态 scheme://凭据@IP:端口；ws Argo/CDN 链接是域名，不受影响。
// snell 链接地址藏在 base64 里（method:psk@IP:端口），解码替换后重编码。
func renderLinks(data []byte, host string) []byte {
	serverIP := strings.Trim(strings.TrimSpace(cfg.serverIP), "[]")
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "snell://") {
			lines[i] = renderSnellLink(line, serverIP, host)
			continue
		}
		line = strings.ReplaceAll(line, "@["+serverIP+"]:", "@"+urlHost(host)+":")
		line = strings.ReplaceAll(line, "@"+serverIP+":", "@"+urlHost(host)+":")
		lines[i] = line
	}
	return []byte(strings.Join(lines, "\n"))
}

func renderSnellLink(line, serverIP, host string) string {
	rest := strings.TrimPrefix(line, "snell://")
	payload, suffix := rest, ""
	if idx := strings.IndexAny(rest, "?#"); idx >= 0 {
		payload, suffix = rest[:idx], rest[idx:]
	}
	decoded, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		if decoded, err = base64.RawStdEncoding.DecodeString(payload); err != nil {
			return line
		}
	}
	s := string(decoded)
	s = strings.ReplaceAll(s, "@["+serverIP+"]:", "@"+urlHost(host)+":")
	s = strings.ReplaceAll(s, "@"+serverIP+":", "@"+urlHost(host)+":")
	return "snell://" + base64.StdEncoding.EncodeToString([]byte(s)) + suffix
}

// renderSingBoxJSON 把 outbounds 里 server 等于当前服务器 IP 的字段换成 host
// （文本级替换保格式；ws Argo/CDN 出站 server 是域名、realm 无 server，不受影响；
// JSON 里 IPv6 不加方括号）。
func renderSingBoxJSON(data []byte, host string) []byte {
	serverIP := strings.Trim(strings.TrimSpace(cfg.serverIP), "[]")
	re := regexp.MustCompile(`"server"(\s*:\s*)"\[?` + regexp.QuoteMeta(serverIP) + `\]?"`)
	return re.ReplaceAll(data, []byte(`"server"$1"`+host+`"`))
}

func notFound(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNotFound)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, "not found\n")
	}
}

func subscribeOnlyHandler(w http.ResponseWriter, r *http.Request) {
	if serveSubscribe(w, r) {
		return
	}
	notFound(w, r)
}

// ---------- ws/订阅分流 ----------

var (
	wsPathMu     sync.Mutex
	wsPathCached string
	wsPathAt     time.Time
)

// currentWSPath：--ws-path 优先；否则从 config.json 找听 18081 的 ws 入站 path（5 秒缓存，
// 配置重生成后自动跟随新 UUID path）。
func currentWSPath() string {
	if cfg.wsPath != "" {
		return cfg.wsPath
	}
	wsPathMu.Lock()
	defer wsPathMu.Unlock()
	if time.Since(wsPathAt) < 5*time.Second {
		return wsPathCached
	}
	wsPathAt = time.Now()
	data, err := os.ReadFile(filepath.Join(cfg.configDir, "conf/config.json"))
	if err != nil {
		return wsPathCached
	}
	var conf struct {
		Inbounds []struct {
			ListenPort int `json:"listen_port"`
			Transport  *struct {
				Type string `json:"type"`
				Path string `json:"path"`
			} `json:"transport"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(data, &conf) != nil {
		return wsPathCached
	}
	for _, in := range conf.Inbounds {
		if in.Transport != nil && in.Transport.Type == "ws" && in.ListenPort == 18081 && in.Transport.Path != "" {
			wsPathCached = in.Transport.Path
			return wsPathCached
		}
	}
	return wsPathCached
}

var wsProxy = &httputil.ReverseProxy{
	Director: func(r *http.Request) {
		r.URL.Scheme = "http"
		r.URL.Host = cfg.wsOrigin
		r.Host = cfg.wsOrigin
	},
	FlushInterval: -1, // 立即 flush，ws 帧不攒批
	ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
		log.Printf("ws proxy %s: %v", r.URL.Path, err)
		http.Error(w, "bad gateway", http.StatusBadGateway)
	},
}

func dispatchHandler(w http.ResponseWriter, r *http.Request) {
	if serveSubscribe(w, r) {
		return
	}
	if cfg.wsProxy {
		if p := currentWSPath(); p != "" && r.URL.Path == p {
			wsProxy.ServeHTTP(w, r)
			return
		}
	}
	notFound(w, r)
}

// ---------- 临时域名 watcher ----------

var tempDomainRe = regexp.MustCompile(`[a-zA-Z0-9.-]+\.trycloudflare\.com`)

func fetchTempDomainFrom(port int) string {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/quicktunnel", port))
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return ""
	}
	// quicktunnel 返回 {"hostname":"xxx.trycloudflare.com"}，优先 JSON 解析
	var qt struct {
		Hostname string `json:"hostname"`
	}
	if json.Unmarshal(body, &qt) == nil && strings.HasSuffix(qt.Hostname, ".trycloudflare.com") {
		return qt.Hostname
	}
	return tempDomainRe.FindString(string(body))
}

func readStateFile(name string) string {
	data, err := os.ReadFile(filepath.Join(cfg.configDir, name))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// refreshTempDomain：把 ws 占位符与旧临时域名替换为新域名，状态文件统一
// .argo-domain，并重算 subscription.b64。临时隧道模式 ws/sub 同域名，订阅
// 占位符一并刷；Token 模式订阅为固定域名、无订阅占位符，只刷 ws 链接，
// 旧域名只可能是旧 ws 临时域名，不会碰固定订阅域名。等价原 bash watcher。
func refreshTempDomain(domain string) {
	old := readStateFile(".argo-domain")
	replacements := []string{
		"TRY_CLOUDFLARE_WS", domain,
		"TRY_CLOUDFLARE_SUB", domain,
	}
	if old != "" && old != domain {
		replacements = append(replacements, old, domain)
	}
	replacer := strings.NewReplacer(replacements...)
	for _, name := range []string{"sub/subscription.txt", "sub/subscription-info.txt", "sub/sing-box.json"} {
		path := filepath.Join(cfg.configDir, name)
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		updated := replacer.Replace(string(data))
		if updated == string(data) {
			continue
		}
		tmp := path + ".tmp"
		if os.WriteFile(tmp, []byte(updated), info.Mode().Perm()) == nil {
			_ = os.Chmod(tmp, info.Mode().Perm())
			_ = os.Rename(tmp, path)
		}
	}
	if data, err := os.ReadFile(filepath.Join(cfg.configDir, "sub/subscription.txt")); err == nil {
		encoded := base64.StdEncoding.EncodeToString(data)
		_ = os.WriteFile(filepath.Join(cfg.configDir, "sub/subscription.b64"), []byte(encoded), 0o644)
	}
	_ = os.WriteFile(filepath.Join(cfg.configDir, ".argo-domain"), []byte(domain), 0o644)
	log.Printf("Argo ws 临时隧道域名已刷新：%s", domain)
}

func watchLoop() {
	for {
		domain := fetchTempDomainFrom(cfg.metricsPort)
		if domain != "" && domain != readStateFile(".argo-domain") {
			refreshTempDomain(domain)
		}
		time.Sleep(10 * time.Second)
	}
}

// ---------- 流量统计采样（等价 stats-sampler.py，状态格式不变）----------

type connState struct {
	Tag  string `json:"tag"`
	Up   int64  `json:"up"`
	Down int64  `json:"down"`
}

type protoState struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

type statsState struct {
	Since      string                 `json:"since"`
	OffsetUp   int64                  `json:"offset_up"`
	OffsetDown int64                  `json:"offset_down"`
	LastUp     int64                  `json:"last_up"`
	LastDown   int64                  `json:"last_down"`
	Proto      map[string]*protoState `json:"proto"`
	Conns      map[string]*connState  `json:"conns"`
}

func newStatsState() *statsState {
	return &statsState{
		Since: time.Now().Format("2006-01-02 15:04:05"),
		Proto: map[string]*protoState{},
		Conns: map[string]*connState{},
	}
}

func statsStatePath() string { return filepath.Join(cfg.configDir, ".stats-state.json") }

func loadStatsState() *statsState {
	data, err := os.ReadFile(statsStatePath())
	if err != nil {
		return newStatsState()
	}
	st := newStatsState()
	if json.Unmarshal(data, st) != nil {
		return newStatsState()
	}
	if st.Proto == nil {
		st.Proto = map[string]*protoState{}
	}
	if st.Conns == nil {
		st.Conns = map[string]*connState{}
	}
	if st.Since == "" {
		st.Since = time.Now().Format("2006-01-02 15:04:05")
	}
	return st
}

func saveStatsState(st *statsState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := statsStatePath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	return os.Rename(tmp, statsStatePath())
}

type clashConnections struct {
	UploadTotal   int64 `json:"uploadTotal"`
	DownloadTotal int64 `json:"downloadTotal"`
	Connections   []struct {
		ID       string `json:"id"`
		Upload   int64  `json:"upload"`
		Download int64  `json:"download"`
		Metadata struct {
			Type string `json:"type"`
		} `json:"metadata"`
	} `json:"connections"`
}

func fetchConnections() (*clashConnections, error) {
	req, err := http.NewRequest(http.MethodGet,
		fmt.Sprintf("http://127.0.0.1:%d/connections", cfg.statsPort), nil)
	if err != nil {
		return nil, err
	}
	if secret := readStateFile(".stats-secret"); secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("clash_api status %d", resp.StatusCode)
	}
	var data clashConnections
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, err
	}
	return &data, nil
}

func connTag(typ string) string {
	if i := strings.Index(typ, "/"); i >= 0 {
		return typ[i+1:]
	}
	if typ == "" {
		return "unknown"
	}
	return typ
}

func sampleStats(st *statsState, data *clashConnections) {
	curUp, curDown := data.UploadTotal, data.DownloadTotal
	// 任一总量回落 = sing-box 重启过，把上次总量并入 offset 跨重启累计
	if curUp < st.LastUp || curDown < st.LastDown {
		st.OffsetUp += st.LastUp
		st.OffsetDown += st.LastDown
	}
	st.LastUp, st.LastDown = curUp, curDown
	newConns := map[string]*connState{}
	for _, conn := range data.Connections {
		tag := connTag(conn.Metadata.Type)
		var dUp, dDown int64
		if prev, ok := st.Conns[conn.ID]; ok {
			dUp = max64(0, conn.Upload-prev.Up)
			dDown = max64(0, conn.Download-prev.Down)
		} else {
			dUp, dDown = conn.Upload, conn.Download
		}
		proto := st.Proto[tag]
		if proto == nil {
			proto = &protoState{}
			st.Proto[tag] = proto
		}
		proto.Up += dUp
		proto.Down += dDown
		newConns[conn.ID] = &connState{Tag: tag, Up: conn.Upload, Down: conn.Download}
	}
	st.Conns = newConns
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func statsSampleOnce() error {
	data, err := fetchConnections()
	if err != nil {
		return err
	}
	st := loadStatsState()
	sampleStats(st, data)
	return saveStatsState(st)
}

func statsReset() error {
	st := newStatsState()
	if data, err := fetchConnections(); err == nil {
		st.OffsetUp = -data.UploadTotal
		st.OffsetDown = -data.DownloadTotal
		st.LastUp = data.UploadTotal
		st.LastDown = data.DownloadTotal
		for _, conn := range data.Connections {
			st.Conns[conn.ID] = &connState{
				Tag: connTag(conn.Metadata.Type), Up: conn.Upload, Down: conn.Download,
			}
		}
	}
	return saveStatsState(st)
}

func statsLoop() {
	for {
		_ = statsSampleOnce()
		time.Sleep(5 * time.Second)
	}
}

// ---------- 日志轮转（copytruncate，超 5MB 保留尾部 1MB）----------

const (
	logRotateMaxSize  = 5 * 1024 * 1024 // 触发阈值 5MB
	logRotateKeepSize = 1 * 1024 * 1024 // 截断后保留尾部 1MB
)

var logRotateFiles = []string{"log/sing-box.log", "log/argo.log", "log/agent.log"}

func logRotateLoop() {
	for {
		for _, name := range logRotateFiles {
			rotateLogFile(filepath.Join(cfg.configDir, name))
		}
		time.Sleep(60 * time.Second)
	}
}

// rotateLogFile：文件超阈值时把尾部 keep 字节搬到文件头再截断（copytruncate）。
// sing-box/cloudflared/agent 自身均以 O_APPEND（shell >> / OpenRC output_log）
// 写日志，每次写都定位到当前 EOF，截断后新日志紧接保留尾部之后，不产生
// 空洞（稀疏）文件，也不需要重启服务或通知写进程重开 fd。
// 轮转期间写进程新追加的内容（快照大小之后的部分）一并搬到保留尾部之后，
// 只丢弃被截掉的头部旧日志。
func rotateLogFile(path string) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return // 文件不存在等：跳过
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() <= logRotateMaxSize {
		return
	}
	size := info.Size()
	tail := make([]byte, logRotateKeepSize)
	if _, err := f.ReadAt(tail, size-logRotateKeepSize); err != nil {
		return
	}
	// 对齐到行边界：丢弃尾部第一行残缺部分
	if i := bytes.IndexByte(tail, '\n'); i >= 0 && i+1 < len(tail) {
		tail = tail[i+1:]
	}
	if _, err := f.WriteAt(tail, 0); err != nil {
		return
	}
	written := int64(len(tail))
	// 搬运轮转期间新追加的内容，避免截断时丢掉
	for {
		cur, err := f.Stat()
		if err != nil || cur.Size() <= size {
			break
		}
		extra := make([]byte, cur.Size()-size)
		if _, err := f.ReadAt(extra, size); err != nil {
			break
		}
		if _, err := f.WriteAt(extra, written); err != nil {
			break
		}
		written += int64(len(extra))
		size = cur.Size()
	}
	if err := f.Truncate(written); err != nil {
		return
	}
	log.Printf("日志轮转：%s %d -> %d 字节", path, info.Size(), written)
}

// ---------- 隧道健康自愈（临时域名 NXDOMAIN 自动重启换域名）----------

// dohEndpoint：系统解析失败时复核用的 DoH（Cloudflare 1.1.1.1 JSON API）。
// 变量而非 const，便于单元测试指向本地 mock。
var dohEndpoint = "https://1.1.1.1/dns-query"

// resolveDomainHealthy：系统解析器先查，成功即健康；失败再用 DoH 复核，
// DoH 有记录也算健康（本地解析故障不误判、不误重启）。
// 两边都失败（NXDOMAIN/无记录/网络不通）判定不健康。
func resolveDomainHealthy(domain string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if addrs, err := net.DefaultResolver.LookupHost(ctx, domain); err == nil && len(addrs) > 0 {
		return true
	}
	return dohResolveOK(domain)
}

// dohResolveOK：DoH 查 A，Status=0 且有 Answer 算健康；A 无记录再查 AAAA
// （防只有 AAAA 的域名误判）。NXDOMAIN（Status=3）/请求失败均不健康。
func dohResolveOK(domain string) bool {
	client := &http.Client{Timeout: 5 * time.Second}
	for _, qtype := range []string{"A", "AAAA"} {
		u := dohEndpoint + "?name=" + url.QueryEscape(domain) + "&type=" + qtype
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			return false
		}
		req.Header.Set("Accept", "application/dns-json")
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return false
		}
		var ans struct {
			Status int `json:"Status"`
			Answer []struct {
				Type int `json:"type"`
			} `json:"Answer"`
		}
		if json.Unmarshal(body, &ans) != nil {
			return false
		}
		if ans.Status == 3 { // NXDOMAIN，不用再查 AAAA
			return false
		}
		if ans.Status == 0 && len(ans.Answer) > 0 {
			return true
		}
	}
	return false
}

// runRestartCmd：执行重启命令（逗号分隔 argv，不经 shell，避免引号拆分问题）。
// 脚本传如 rc-service,sing-box-argo,restart 或 systemctl,restart,argo。
func runRestartCmd(cmdStr string) error {
	var parts []string
	for _, p := range strings.Split(cmdStr, ",") {
		if p = strings.TrimSpace(p); p != "" {
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 {
		return fmt.Errorf("empty restart command")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, parts[0], parts[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", strings.Join(parts, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// tunnelHealthState：自愈状态机。check/restart/now 可注入，便于 mock 测试。
type tunnelHealthState struct {
	cooldown time.Duration
	check    func(domain string) bool // true=解析健康
	restart  func() error
	now      func() time.Time

	domain           string
	consecutiveFails int
	healAttempts     int // 连续自愈次数（新域名解析正常后清零）
	lastHeal         time.Time
	cooldownLogged   bool
	gaveUpLogged     bool
}

const (
	tunnelHealFailThreshold = 2 // 连续解析失败几次判定坏域名
	tunnelHealMaxAttempts   = 3 // 连续自愈失败几次停手
)

// step 处理一次周期检查。domain 为 .argo-domain 当前值，metricsDomain 为
// cloudflared metrics 现查域名：两者不一致（含 metrics 无响应=隧道没在跑、
// 可能被 sb -a 手动停）时跳过，不自愈。固定隧道域名直接跳过。
func (s *tunnelHealthState) step(domain, metricsDomain string) {
	if domain == "" || !strings.HasSuffix(domain, ".trycloudflare.com") {
		s.consecutiveFails = 0
		return
	}
	if metricsDomain != domain {
		// 隧道没在跑或域名刚变 watcher 还没回填：不判定，等下一轮
		s.consecutiveFails = 0
		s.domain = domain
		return
	}
	if domain != s.domain {
		// 域名变了（重启换新/手动重启）：失败计数按新域名重新算，
		// 自愈次数与冷却保留，新域名解析正常后才清零
		s.domain = domain
		s.consecutiveFails = 0
	}
	if s.check(domain) {
		if s.healAttempts > 0 {
			log.Printf("隧道自愈：新域名 %s 解析正常，计数清零", domain)
		}
		s.consecutiveFails = 0
		s.healAttempts = 0
		s.lastHeal = time.Time{}
		s.cooldownLogged = false
		s.gaveUpLogged = false
		return
	}
	s.consecutiveFails++
	if !(s.healAttempts >= tunnelHealMaxAttempts && s.gaveUpLogged) {
		shown := s.consecutiveFails
		if shown > tunnelHealFailThreshold {
			shown = tunnelHealFailThreshold
		}
		log.Printf("隧道健康检查：%s 解析失败（连续 %d/%d）", domain, shown, tunnelHealFailThreshold)
	}
	if s.consecutiveFails < tunnelHealFailThreshold {
		return
	}
	if s.healAttempts >= tunnelHealMaxAttempts {
		if !s.gaveUpLogged {
			s.gaveUpLogged = true
			log.Printf("隧道自愈：已连续重启 %d 次域名仍解析失败，停手不再重启（手动排查：cloudflared 日志/网络，或改固定隧道）", s.healAttempts)
		}
		return
	}
	now := s.now()
	if !s.lastHeal.IsZero() && now.Sub(s.lastHeal) < s.cooldown {
		if !s.cooldownLogged {
			s.cooldownLogged = true
			log.Printf("隧道自愈：%s 仍解析失败，但距上次自愈不足 %s，冷却中暂不重启", domain, s.cooldown)
		}
		return
	}
	s.healAttempts++
	s.lastHeal = now
	s.cooldownLogged = false
	s.consecutiveFails = 0 // 重启后按新域名重新连续判定
	log.Printf("隧道自愈：%s 连续解析失败，重启 cloudflared 换新域名（第 %d/%d 次）", domain, s.healAttempts, tunnelHealMaxAttempts)
	if err := s.restart(); err != nil {
		log.Printf("隧道自愈：重启命令失败：%v", err)
	}
}

// tunnelHealthLoop：周期检查 ws 临时域名解析，坏域名自动重启 cloudflared。
// 重启命令由脚本注册服务时经 --argo-restart-cmd 传入：临时隧道模式重启主
// 隧道 argo，Token 模式（订阅固定、ws 临时）重启 ws 临时隧道 argo-ws；
// metrics 端口同为 ws 临时隧道 metrics。首轮延迟一个周期再查，给刚注册的
// 新域名留 DNS 传播时间。
func tunnelHealthLoop() {
	restartCmd, metricsPort := cfg.argoRestartCmd, cfg.metricsPort
	interval := time.Duration(cfg.tunnelHealthSec) * time.Second
	if interval < time.Second {
		interval = 60 * time.Second
	}
	cooldown := time.Duration(cfg.tunnelHealCooldown) * time.Second
	if cooldown < 0 {
		cooldown = 300 * time.Second
	}
	state := &tunnelHealthState{
		cooldown: cooldown,
		check:    resolveDomainHealthy,
		restart:  func() error { return runRestartCmd(restartCmd) },
		now:      time.Now,
	}
	log.Printf("隧道健康自愈已启用：每 %s 检查临时域名解析，连续 %d 次失败重启 cloudflared（冷却 %s，最多连续 %d 次）",
		interval, tunnelHealFailThreshold, cooldown, tunnelHealMaxAttempts)
	for {
		time.Sleep(interval)
		domain := readStateFile(".argo-domain")
		metricsDomain := ""
		if metricsPort > 0 {
			metricsDomain = fetchTempDomainFrom(metricsPort)
		}
		state.step(domain, metricsDomain)
	}
}
