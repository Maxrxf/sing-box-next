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
//     重置 token 立即生效）。只听 dispatch 端口（18080）。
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
//  5. 日志轮转：周期检查 log/ 下 sing-box.log、argo.log、argo-ws.log、agent.log，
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
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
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
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const version = "sb-agent v2.0.12"

type config struct {
	configDir          string
	dispatchPort       int
	wsOrigin           string
	metricsPort        int
	statsPort          int
	subscribe          bool
	wsProxy            bool
	watch              bool
	stats              bool
	argoRestartCmd     string
	serverIP           string
	dynamicSub         bool
	autoUpdate         bool
	tunnelHealthSec    int
	tunnelHealCooldown int
}

var cfg config

// ---------- 文件锁（防守护/CLI 并发写状态）----------
//
// stateLockName：守护与 CLI 子进程（--once/--reset、sb -n 刷新域名）
// 写共享状态文件（.stats-state.json、sub/*、.argo-domain）前短暂持有，
// 只包住实际写文件的那一小段，不包网络请求/服务重启。
// cliLockName：CLI 变更类命令全程持有（interact.go），与守护锁分开，
// 免得菜单/安装长时间占锁堵住守护采样与 watcher。
const (
	stateLockName = ".sb-agent.lock"
	cliLockName   = ".sb-cli.lock"
)

// tryFlockFile 打开锁文件并尝试 flock 独占锁；timeout 内重试，
// 超时返回错误。成功返回打开的 *os.File，调用方负责 unlockFlock。
// 锁文件不删除（删文件会让后开的进程锁到新 inode，互斥失效）。
func tryFlockFile(path string, timeout time.Duration) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || !time.Now().Before(deadline) {
			f.Close()
			return nil, err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func unlockFlock(f *os.File) {
	if f == nil {
		return
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	f.Close()
}

// acquireStateLock 守护写状态锁，最多等 2 秒；拿不到返回错误，
// 调用方跳过本周期/上报，下一周期重试，不阻塞守护主循环太久。
func acquireStateLock(dir string) (*os.File, error) {
	return tryFlockFile(filepath.Join(dir, stateLockName), 2*time.Second)
}

// isDaemonInvocation：服务定义恒以 --config-dir 开头，探活恒 --version；
// 其余无参/子命令/短选项走 CLI（菜单/安装/管理）。
func isDaemonInvocation(args []string) bool {
	return len(args) > 0 && (args[0] == "--config-dir" ||
		strings.HasPrefix(args[0], "--config-dir=") || args[0] == "--version")
}

func main() {
	if len(os.Args) > 1 && isDaemonInvocation(os.Args[1:]) {
		goto daemon
	}
	if len(os.Args) > 1 {
		os.Exit(runCLI(os.Args[1:]))
	}
	// 无参数：CLI 主菜单（sb 快捷指令指向本二进制）
	os.Exit(runCLI(nil))
daemon:
	var showVersion, once, reset bool
	flag.StringVar(&cfg.configDir, "config-dir", "/etc/sing-box", "config directory")
	flag.IntVar(&cfg.dispatchPort, "dispatch-port", agentPort, "ws/subscribe dispatch port (tunnel origin)")
	flag.StringVar(&cfg.wsOrigin, "ws-origin", fmt.Sprintf("127.0.0.1:%d", argoOriginPort), "vless-ws origin host:port")
	flag.IntVar(&cfg.metricsPort, "metrics-port", metricsPortWS, "cloudflared metrics port")
	flag.IntVar(&cfg.statsPort, "stats-port", statsPort, "clash_api port")
	flag.BoolVar(&cfg.subscribe, "subscribe", true, "serve subscription paths")
	flag.BoolVar(&cfg.wsProxy, "ws-proxy", true, "proxy ws path to ws origin")
	flag.BoolVar(&cfg.watch, "watch", false, "watch temp tunnel domain via metrics")
	flag.BoolVar(&cfg.stats, "stats", false, "sample traffic stats")
	flag.StringVar(&cfg.argoRestartCmd, "argo-restart-cmd", "", "temp tunnel restart command, comma-separated argv (empty=self-heal off)")
	flag.StringVar(&cfg.serverIP, "server-ip", "", "current server IP in node links, for Host-based dynamic subscription rendering")
	flag.BoolVar(&cfg.dynamicSub, "dynamic-sub", false, "render subscription by request Host (default off)")
	flag.BoolVar(&cfg.autoUpdate, "auto-update", false, "check agent updates daily and auto-update (default off)")
	flag.IntVar(&cfg.tunnelHealthSec, "tunnel-health-interval", 60, "temp tunnel domain DNS health check interval seconds")
	flag.IntVar(&cfg.tunnelHealCooldown, "tunnel-heal-cooldown", 300, "minimum seconds between tunnel self-heal restarts")
	flag.BoolVar(&once, "once", false, "sample stats once and exit")
	flag.BoolVar(&reset, "reset", false, "reset stats baseline and exit")
	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.Parse()

	if showVersion {
		fmt.Println(version)
		return
	}
	if !configDirSafe(cfg.configDir) {
		log.Fatalf("config-dir 不安全（须绝对路径、非系统目录）: %s", cfg.configDir)
	}
	if reset {
		if err := statsReset(); err != nil {
			log.Fatalf("stats reset: %v", err)
		}
		return
	}
	if once {
		if err := statsSampleOnce(); err != nil {
			log.Fatalf("stats sample: %v", err)
		}
		return
	}

	// 守护内存压榨（v7.4）：守护是低并发常驻进程，堆目标压小、GC 勤一点；
	// GOMAXPROCS 封顶 2（多核机上每 P 一份 mcache/线程栈，封顶省 RSS，
	// ws 转发与订阅渲染 2 核绰绰有余；用户已用环境变量设得更低时不抬高）。
	// SetMemoryLimit 为软上限：ws 连接多、缓冲在用时运行时可超限，不会 OOM，
	// 代价是堆接近上限时 GC 更勤。
	debug.SetGCPercent(30)
	debug.SetMemoryLimit(6 << 20)
	if runtime.GOMAXPROCS(0) > 2 {
		runtime.GOMAXPROCS(2)
	}

	log.Printf("%s starting: config-dir=%s dispatch=127.0.0.1:%d subscribe=%v ws-proxy=%v watch=%v stats=%v tunnel-heal=%v",
		version, cfg.configDir, cfg.dispatchPort, cfg.subscribe, cfg.wsProxy, cfg.watch, cfg.stats,
		cfg.argoRestartCmd != "")

	// SIGTERM/SIGINT 优雅退出：停调度器、关监听并等在途订阅请求收尾
	// （ws 升级后的劫持连接不受 Shutdown 管理，进程退出时随之断开，
	// 客户端靠隧道重连；服务管理器 stop 本来就会断 ws）。
	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stopSignals()
	go daemonScheduler(ctx)

	srv := &http.Server{
		Addr:              fmt.Sprintf("127.0.0.1:%d", cfg.dispatchPort),
		Handler:           http.HandlerFunc(dispatchHandler),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second, // 只回收空闲 keep-alive，ws 升级后劫持连接不受影响
		MaxHeaderBytes:    64 << 10,
		// 不设 Read/WriteTimeout：ws 长连接不能被掐断。
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.ListenAndServe() }()
	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	case <-ctx.Done():
		log.Printf("%s 收到退出信号，优雅关闭中", version)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("HTTP 关闭超时，强制关闭：%v", err)
			_ = srv.Close()
		}
		cancel()
		<-serveErr
		log.Printf("%s 已退出", version)
	}
}

// ---------- 守护周期任务（单 ticker 调度，v7.4）----------
//
// 原 logRotate/stats/watch/tunnelHealth 四个 goroutine 各自 Sleep 轮询，
// 合并为一个 1 秒 ticker 按到期时间串行执行，省 goroutine 栈与定时器。
// 各任务周期与首轮时机与合并前一致：轮转/统计/watcher 立即首跑，
// 健康检查首轮延迟一个周期（给新域名留 DNS 传播时间）。
// 串行代价：健康检查重启 cloudflared（罕见）期间其余任务顺延，
// 到期任务在重启返回后立即补跑；统计是增量聚合，顺延只放大一次采样间隔。
// 每 60 秒 FreeOSMemory：把订阅渲染/ws 转发突发后空闲的堆页还给 OS
// （默认 scavenger 用 MADV_FREE，页仍计 RSS 直到内核回收）。
func daemonScheduler(ctx context.Context) {
	now := time.Now()
	nextRotate := now
	nextStats := now
	nextWatch := now
	var health *tunnelHealthState
	healthInterval := time.Duration(cfg.tunnelHealthSec) * time.Second
	if healthInterval < time.Second {
		healthInterval = 60 * time.Second
	}
	nextHealth := now.Add(healthInterval)
	if cfg.argoRestartCmd != "" {
		cooldown := time.Duration(cfg.tunnelHealCooldown) * time.Second
		if cooldown < 0 {
			cooldown = 300 * time.Second
		}
		restartCmd := cfg.argoRestartCmd
		health = &tunnelHealthState{
			cooldown: cooldown,
			check:    resolveDomainHealthy,
			restart:  func() error { return runRestartCmd(restartCmd) },
			now:      time.Now,
		}
		log.Printf("隧道健康自愈已启用：每 %s 检查临时域名解析，连续 %d 次失败重启 cloudflared（冷却 %s，最多连续 %d 次）",
			healthInterval, tunnelHealFailThreshold, cooldown, tunnelHealMaxAttempts)
	}
	nextCert := now.Add(time.Hour) // naive cert_200 临期检查，之后每日
	nextFree := now.Add(60 * time.Second)
	nextUpdate := now.Add(time.Hour) // 首查延迟 1h，之后每 24h
	lastStatsErr := ""
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		now = time.Now()
		if !now.Before(nextRotate) {
			for _, name := range logRotateFiles {
				rotateLogFile(filepath.Join(cfg.configDir, name))
			}
			nextRotate = now.Add(60 * time.Second)
		}
		if cfg.stats && !now.Before(nextStats) {
			// 采样失败不吞错但也不刷屏：只在错误状态变化时记一行
			// （sing-box 停机时每 5 秒失败是常态），下周期照常重试。
			if err := statsSampleOnce(); err != nil {
				if err.Error() != lastStatsErr {
					log.Printf("流量统计采样失败（下周期重试）：%v", err)
					lastStatsErr = err.Error()
				}
			} else if lastStatsErr != "" {
				log.Printf("流量统计采样已恢复")
				lastStatsErr = ""
			}
			nextStats = now.Add(5 * time.Second)
		}
		if cfg.watch && !now.Before(nextWatch) {
			if domain := fetchTempDomainFrom(cfg.metricsPort); domain != "" &&
				domain != readStateFile(".argo-domain") {
				// 刷新失败时 .argo-domain 不更新（见 refreshTempDomainFiles），
				// 下一周期条件仍成立、自动重试；错误已在函数内记日志。
				_ = refreshTempDomain(domain)
			}
			nextWatch = now.Add(10 * time.Second)
		}
		if health != nil && !now.Before(nextHealth) {
			domain := readStateFile(".argo-domain")
			metricsDomain := ""
			if cfg.metricsPort > 0 {
				metricsDomain = fetchTempDomainFrom(cfg.metricsPort)
			}
			health.step(domain, metricsDomain)
			nextHealth = time.Now().Add(healthInterval)
		}
		if !now.Before(nextFree) {
			debug.FreeOSMemory()
			nextFree = now.Add(60 * time.Second)
		}
		if !now.Before(nextCert) {
			if _, err := renewCert200Checked(); err != nil {
				// 重签/同步/重启任一步失败：10 分钟后重试，不等到明天
				// （临期证书拖一天可能直接过期）。
				nextCert = now.Add(10 * time.Minute)
			} else {
				nextCert = now.Add(24 * time.Hour)
			}
		}
		if cfg.autoUpdate && !now.Before(nextUpdate) {
			nextUpdate = now.Add(24 * time.Hour)
			daemonAutoUpdate() // 有新版时替换二进制并重启本进程，不返回
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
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

// serveSubscribe 处理 /<token>/<route>；命中返回 true（已写响应），未命中返回 false。
func serveSubscribe(w http.ResponseWriter, r *http.Request) bool {
	if !cfg.subscribe {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	token := readStateFile(".subscribe-token")
	// 入口固定 /<token>/sub；/<token>、/<token>/ 与其余子路径 404。
	if token == "" || len(parts) != 2 || subtle.ConstantTimeCompare([]byte(parts[0]), []byte(token)) != 1 || parts[1] != "sub" {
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
	} else if singBoxUARe.MatchString(r.UserAgent()) {
		routeName = "sing-box"
	}
	route := subscribeRoutes[routeName]
	host := dynamicHost(r)
	// 按 Host 动态渲染：base64 需从明文链接现渲染再编码（文件里的 b64 是原 IP 版）
	srcFile := route.file
	if host != "" && routeName == "" {
		srcFile = subscribeRoutes["txt"].file
	}
	data, err := os.ReadFile(filepath.Join(cfg.configDir, srcFile))
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "not found", http.StatusNotFound)
		return true
	}
	if host != "" {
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
// Host 为空、等于当前服务器 IP、trycloudflare 临时域名、或固定隧道
// 域名时保持原样（隧道域名访问时节点仍走公网 IP，ws 链接本来就是
// 隧道域名；把直连节点地址换成隧道域名会让直连协议连到 Cloudflare）。
func dynamicHost(r *http.Request) string {
	if !cfg.dynamicSub {
		return ""
	}
	serverIP := normalizedServerIP()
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
	if fixed := fixedTunnelDomain(); fixed != "" && host == fixed {
		return ""
	}
	return host
}

// fixedTunnelDomain 现读固定隧道域名（守护参数里没有这一项）：
// conf/last-args.conf 的 ARGO_DOMAIN（Token/Json 模式都存），
// 退回 tunnel.yml 的 hostname（Json 模式）。读不到返回空。
// 只在动态订阅开启且 Host 是候选时调用，文件小、每请求现读跟随改名。
func fixedTunnelDomain() string {
	if data, err := os.ReadFile(filepath.Join(cfg.configDir, "conf/last-args.conf")); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ARGO_DOMAIN="); ok {
				if d := strings.ToLower(strings.Trim(strings.TrimSpace(v), `'"`)); d != "" {
					return d
				}
			}
		}
	}
	if data, err := os.ReadFile(filepath.Join(cfg.configDir, "tunnel.yml")); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "- hostname:"); ok {
				return strings.ToLower(strings.TrimSpace(v))
			}
		}
	}
	return ""
}

func normalizedServerIP() string {
	return strings.Trim(strings.TrimSpace(cfg.serverIP), "[]")
}

// replaceServerAddr 把 @IP: / @[IP]: 换成 @host:（IPv6 host 加方括号）
func replaceServerAddr(s, serverIP, host string) string {
	s = strings.ReplaceAll(s, "@["+serverIP+"]:", "@"+urlHost(host)+":")
	return strings.ReplaceAll(s, "@"+serverIP+":", "@"+urlHost(host)+":")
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
	serverIP := normalizedServerIP()
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "snell://") {
			lines[i] = renderSnellLink(line, serverIP, host)
			continue
		}
		lines[i] = replaceServerAddr(line, serverIP, host)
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
	s := replaceServerAddr(string(decoded), serverIP, host)
	return "snell://" + base64.StdEncoding.EncodeToString([]byte(s)) + suffix
}

// renderSingBoxJSON 把 outbounds 里 server 等于当前服务器 IP 的字段换成 host
// （文本级替换保格式；ws Argo/CDN 出站 server 是域名、realm 无 server，不受影响；
// JSON 里 IPv6 不加方括号）。
func renderSingBoxJSON(data []byte, host string) []byte {
	serverIP := normalizedServerIP()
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

// ---------- ws/订阅分流 ----------

var (
	wsPathMu     sync.Mutex
	wsPathCached string
	wsPathAt     time.Time
)

// currentWSPath：从 config.json 找听 18081 的 ws 入站 path（5 秒缓存，
// 配置重生成后自动跟随新 UUID path）。
func currentWSPath() string {
	wsPathMu.Lock()
	defer wsPathMu.Unlock()
	if time.Since(wsPathAt) < 5*time.Second {
		return wsPathCached
	}
	wsPathAt = time.Now()
	data, err := os.ReadFile(filepath.Join(cfg.configDir, "conf/config.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			wsPathCached = "" // 配置已删（卸载）：旧 path 立即失效
		}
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
		return wsPathCached // 配置写一半等瞬时损坏：保留旧值，下周期再读
	}
	for _, in := range conf.Inbounds {
		if in.Transport != nil && in.Transport.Type == "ws" && in.ListenPort == argoOriginPort && in.Transport.Path != "" {
			wsPathCached = in.Transport.Path
			return wsPathCached
		}
	}
	// 配置可读但已无 ws 入站（协议被删）：清缓存，旧 path 不再反代
	wsPathCached = ""
	return wsPathCached
}

// ws 转发缓冲池：ReverseProxy 默认每方向现分配 32KB，连接多时反复分配；
// 池化复用降堆峰值。ws 长连接占用期间缓冲不回池，断开后复用。
type bufferPool struct{ pool sync.Pool }

func (p *bufferPool) Get() []byte {
	if b, ok := p.pool.Get().(*[]byte); ok {
		return *b
	}
	return make([]byte, 32*1024)
}

func (p *bufferPool) Put(b []byte) { p.pool.Put(&b) }

var wsProxy = &httputil.ReverseProxy{
	BufferPool: &bufferPool{},
	Director: func(r *http.Request) {
		r.URL.Scheme = "http"
		r.URL.Host = cfg.wsOrigin
		r.Host = cfg.wsOrigin
	},
	FlushInterval: -1, // 立即 flush，ws 帧不攒批
	ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
		log.Printf("ws proxy: %v", err) // 不记 path（含 UUID）
		http.Error(w, "bad gateway", http.StatusBadGateway)
	},
}

// ---------- 守护限流（订阅/404 路径，ws 长连接不占）----------
//
// 订阅经 cloudflared 隧道进来时 RemoteAddr 恒为 127.0.0.1，按 IP
// 限流无意义，用全局令牌桶 + 并发上限：正常客户端拉订阅远低于此，
// 洪泛/token 猜测时保护文件 IO 与渲染 CPU。代价是洪泛期间正常
// 订阅也可能吃 429（隧道后无法区分来源），客户端重试即可。
type rateLimiter struct {
	mu     sync.Mutex
	tokens float64
	burst  float64
	rate   float64 // 每秒补充
	last   time.Time
}

func newRateLimiter(burst, rate float64) *rateLimiter {
	return &rateLimiter{tokens: burst, burst: burst, rate: rate, last: time.Now()}
}

func (l *rateLimiter) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.tokens += now.Sub(l.last).Seconds() * l.rate
	if l.tokens > l.burst {
		l.tokens = l.burst
	}
	l.last = now
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

var (
	dispatchLimiter = newRateLimiter(60, 30)  // 突发 60，持续 30/s
	dispatchSem     = make(chan struct{}, 32) // 非 ws 并发上限
)

func dispatchHandler(w http.ResponseWriter, r *http.Request) {
	if cfg.wsProxy {
		if p := currentWSPath(); p != "" && r.URL.Path == p {
			wsProxy.ServeHTTP(w, r)
			return
		}
	}
	if !dispatchLimiter.allow() {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	select {
	case dispatchSem <- struct{}{}:
		defer func() { <-dispatchSem }()
	default:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	if serveSubscribe(w, r) {
		return
	}
	notFound(w, r)
}

// ---------- 临时域名 watcher ----------

// tempDomainRe 严格形态：单标签小写字母/数字/连字符（cloudflared
// quick tunnel 实际形态如 abc-def-ghi.trycloudflare.com），
// 拒绝多级子域、空标签、连字符开头/结尾、大写与尾随点等伪造形态。
var tempDomainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.trycloudflare\.com$`)

func validTempDomain(domain string) bool {
	return len(domain) <= 253 && tempDomainRe.MatchString(domain)
}

var tempDomainCandidateRe = regexp.MustCompile(`[A-Za-z0-9-]+\.trycloudflare\.com`)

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
	// quicktunnel 返回 {"hostname":"xxx.trycloudflare.com"}，优先 JSON 解析；
	// JSON 里有 hostname 但形态不合法时直接拒绝，不退回正文扫描捡别的域名。
	var qt struct {
		Hostname string `json:"hostname"`
	}
	if json.Unmarshal(body, &qt) == nil && qt.Hostname != "" {
		if validTempDomain(qt.Hostname) {
			return qt.Hostname
		}
		log.Printf("metrics 返回的临时域名形态不合法，已拒绝：%q", qt.Hostname)
		return ""
	}
	for _, cand := range tempDomainCandidateRe.FindAllString(string(body), -1) {
		if validTempDomain(cand) {
			return cand
		}
	}
	return ""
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
func refreshTempDomain(domain string) error {
	return refreshTempDomainFiles(cfg.configDir, domain)
}

// refreshTempDomainFiles 共享实现（守护 watcher 与 CLI applyTempDomain 共用）。
// 任一文件写失败都返回错误且不更新 .argo-domain：watcher 下一周期
// 见域名仍不一致会自动重试（替换本身幂等），不再吞错假装刷新成功。
func refreshTempDomainFiles(configDir, domain string) error {
	if !validTempDomain(domain) {
		err := fmt.Errorf("临时域名形态不合法，拒绝刷新：%q", domain)
		log.Printf("Argo 临时域名刷新失败（下周期重试）：%v", err)
		return err
	}
	lock, err := acquireStateLock(configDir)
	if err != nil {
		log.Printf("Argo 临时域名刷新失败（拿不到状态锁，下周期重试）：%v", err)
		return err
	}
	defer unlockFlock(lock)
	oldB, _ := os.ReadFile(filepath.Join(configDir, ".argo-domain"))
	old := strings.TrimSpace(string(oldB))
	replacements := []string{
		"TRY_CLOUDFLARE_WS", domain,
		"TRY_CLOUDFLARE_SUB", domain,
	}
	if old != "" && old != domain {
		replacements = append(replacements, old, domain)
	}
	replacer := strings.NewReplacer(replacements...)
	var firstErr error
	for _, name := range []string{"sub/subscription.txt", "sub/subscription-info.txt", "sub/sing-box.json"} {
		path := filepath.Join(configDir, name)
		info, err := os.Stat(path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && firstErr == nil {
				firstErr = err
			}
			continue // 文件不存在（未生成订阅等）跳过
		}
		data, err := os.ReadFile(path)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		updated := replacer.Replace(string(data))
		if updated == string(data) {
			continue
		}
		if err := writeFileAtomic(path, []byte(updated), info.Mode().Perm()); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if data, err := os.ReadFile(filepath.Join(configDir, "sub/subscription.txt")); err == nil {
		encoded := base64.StdEncoding.EncodeToString(data)
		if err := writeFileAtomic(filepath.Join(configDir, "sub/subscription.b64"), []byte(encoded), 0o600); err != nil && firstErr == nil {
			firstErr = err
		}
	} else if !errors.Is(err, os.ErrNotExist) && firstErr == nil {
		firstErr = err
	}
	if firstErr != nil {
		log.Printf("Argo 临时域名刷新失败（.argo-domain 未更新，下周期重试）：%v", firstErr)
		return firstErr
	}
	if err := writeFileAtomic(filepath.Join(configDir, ".argo-domain"), []byte(domain), 0o644); err != nil {
		log.Printf("Argo 临时域名刷新失败（写 .argo-domain，下周期重试）：%v", err)
		return err
	}
	log.Printf("Argo ws 临时隧道域名已刷新：%s", domain)
	return nil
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
	st, _ := loadStatsStateEx()
	return st
}

// loadStatsStateEx 返回状态与 dirty（文件缺失/损坏/被清洗过，
// 调用方应落盘一次，即使本轮采样数值无变化）。
// 损坏文件不静默清零：先改名备份为 .stats-state.json.corrupt
// （已有备份则加时间戳，不覆盖旧备份）并记日志，再从零累计。
func loadStatsStateEx() (*statsState, bool) {
	data, err := os.ReadFile(statsStatePath())
	if err != nil {
		return newStatsState(), true
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return newStatsState(), true
	}
	st := newStatsState()
	if err := json.Unmarshal(data, st); err != nil {
		backup := statsStatePath() + ".corrupt"
		if _, err := os.Stat(backup); err == nil {
			backup += "-" + time.Now().Format("20060102150405")
		}
		if rerr := os.Rename(statsStatePath(), backup); rerr != nil {
			log.Printf("流量统计状态损坏（%v）且备份失败（%v），将从零累计", err, rerr)
		} else {
			log.Printf("流量统计状态损坏（%v），已备份到 %s 并从零累计", err, backup)
		}
		return newStatsState(), true
	}
	dirty := false
	if st.Proto == nil {
		st.Proto = map[string]*protoState{}
		dirty = true
	}
	if st.Conns == nil {
		st.Conns = map[string]*connState{}
		dirty = true
	}
	// null 值防御：{"proto":{"x":null}} 之类不能让采样/展示 panic
	for k, v := range st.Proto {
		if v == nil {
			st.Proto[k] = &protoState{}
			dirty = true
		} else if v.Up < 0 || v.Down < 0 {
			v.Up, v.Down = max(0, v.Up), max(0, v.Down)
			dirty = true
		}
	}
	for k, v := range st.Conns {
		if v == nil {
			st.Conns[k] = &connState{}
			dirty = true
		} else if v.Up < 0 || v.Down < 0 {
			v.Up, v.Down = max(0, v.Up), max(0, v.Down)
			dirty = true
		}
	}
	if st.LastUp < 0 || st.LastDown < 0 {
		st.LastUp, st.LastDown = max(0, st.LastUp), max(0, st.LastDown)
		dirty = true
	}
	// Offset 允许为负（reset 时记 -当前总量），不钳制
	if st.Since == "" {
		st.Since = time.Now().Format("2006-01-02 15:04:05")
		dirty = true
	}
	return st, dirty
}

func saveStatsState(st *statsState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileAtomic(statsStatePath(), data, 0o600)
}

// writeFileAtomic tmp+chmod+rename（chmod 不能省：tmp 预存时 WriteFile 不改权限）
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	return writeFileAtomicSys(path, data, perm)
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

// statsResponseLimit clash_api 响应上限：连接再多也远小于此，
// 防 127.0.0.1:19090 被其他进程抢占后用超大响应打爆守护内存。
const statsResponseLimit = 8 << 20

// verifyStatsPortOwner 尽力核对监听 port 的进程是不是 sing-box：
// /proc/net/tcp{,6} 找 LISTEN socket inode，再扫 /proc/*/fd 找属主。
// 找到属主且 exe 不是 sing-box 时报错（拒绝把 stats secret 发给冒充者）；
// 找不到/无权限（非 root、hidepid、非 Linux 形态）时放行，靠响应
// 限长+结构校验兜底——核对是纵深防御，不能反过来打断正常统计。
// 变量形式便于测试替身。
var verifyStatsPortOwner = func(port int) error {
	inodes := map[string]bool{}
	for _, procNet := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(procNet)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) < 10 || fields[3] != "0A" { // 0A = LISTEN
				continue
			}
			local := fields[1]
			colon := strings.LastIndex(local, ":")
			if colon < 0 {
				continue
			}
			p, err := strconv.ParseInt(local[colon+1:], 16, 32)
			if err == nil && int(p) == port {
				inodes[fields[9]] = true
			}
		}
	}
	if len(inodes) == 0 {
		return nil // 查不到监听者：不判定
	}
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	for _, proc := range procs {
		if !proc.IsDir() || !isAllDigits(proc.Name()) {
			continue
		}
		fds, err := os.ReadDir(filepath.Join("/proc", proc.Name(), "fd"))
		if err != nil {
			continue // 无权限看别的进程 fd：跳过
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join("/proc", proc.Name(), "fd", fd.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
			if !inodes[inode] {
				continue
			}
			exe, err := os.Readlink(filepath.Join("/proc", proc.Name(), "exe"))
			if err != nil {
				return nil // 属主在但 exe 读不到：不判定
			}
			if strings.Contains(filepath.Base(exe), "sing-box") {
				return nil
			}
			return fmt.Errorf("127.0.0.1:%d 监听进程是 %s 而非 sing-box，拒绝发送统计 secret（端口可能被其他进程抢占）", port, filepath.Base(exe))
		}
	}
	return nil // 属主不可见：不判定
}

func fetchConnections(port int, secret string) (*clashConnections, error) {
	if err := verifyStatsPortOwner(port); err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodGet,
		fmt.Sprintf("http://127.0.0.1:%d/connections", port), nil)
	if err != nil {
		return nil, err
	}
	if secret != "" {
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
	dec := json.NewDecoder(io.LimitReader(resp.Body, statsResponseLimit))
	if err := dec.Decode(&data); err != nil {
		return nil, fmt.Errorf("clash_api 响应解析失败（限长 %d 字节）：%w", statsResponseLimit, err)
	}
	if err := validateConnections(&data); err != nil {
		return nil, err
	}
	return &data, nil
}

// validateConnections 响应结构校验：冒充/损坏响应不进统计聚合。
func validateConnections(data *clashConnections) error {
	if data.UploadTotal < 0 || data.DownloadTotal < 0 {
		return fmt.Errorf("clash_api 总量为负（up=%d down=%d），拒绝采样", data.UploadTotal, data.DownloadTotal)
	}
	if len(data.Connections) > 100000 {
		return fmt.Errorf("clash_api 连接数异常（%d），拒绝采样", len(data.Connections))
	}
	for _, conn := range data.Connections {
		if conn.Upload < 0 || conn.Download < 0 {
			return fmt.Errorf("clash_api 连接流量为负（id=%q），拒绝采样", conn.ID)
		}
		if len(conn.ID) > 128 || len(conn.Metadata.Type) > 256 {
			return fmt.Errorf("clash_api 连接字段超长，拒绝采样")
		}
	}
	return nil
}

// connTag 取 metadata.type 的入站 tag（最后一段）；剥掉空白后缀，
// 防旧状态里 "tag\tup\tdown" 形态的键污染按协议统计。
func connTag(typ string) string {
	if i := strings.LastIndex(typ, "/"); i >= 0 {
		typ = typ[i+1:]
	}
	if fields := strings.Fields(typ); len(fields) > 0 {
		return fields[0]
	}
	return "unknown"
}

// normalizeProtoKey 修复旧状态键 "tag\tup\tdown"（值为空时取键内数字）
func normalizeProtoKey(key string, up, down int64) (string, int64, int64) {
	fields := strings.Fields(key)
	if len(fields) == 0 {
		return "unknown", up, down
	}
	if len(fields) >= 3 && up == 0 && down == 0 {
		var ku, kd int64
		if _, err := fmt.Sscan(fields[1], &ku); err == nil {
			if _, err := fmt.Sscan(fields[2], &kd); err == nil {
				up, down = ku, kd
			}
		}
	}
	return fields[0], up, down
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
		if prev, ok := st.Conns[conn.ID]; ok && prev != nil {
			dUp = max(0, conn.Upload-prev.Up)
			dDown = max(0, conn.Download-prev.Down)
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

func statsSampleOnce() error {
	data, err := fetchConnections(cfg.statsPort, readStateFile(".stats-secret"))
	if err != nil {
		return err
	}
	// 锁只包 load-改-save：与 --once/--reset 子进程互斥，防互相覆盖累计
	lock, err := acquireStateLock(cfg.configDir)
	if err != nil {
		return fmt.Errorf("统计状态锁：%w", err)
	}
	defer unlockFlock(lock)
	st, dirty := loadStatsStateEx()
	before, _ := json.Marshal(st)
	sampleStats(st, data)
	after, _ := json.Marshal(st)
	if !dirty && bytes.Equal(before, after) {
		return nil // 无变化跳过落盘（空闲时每 5 秒不再写盘）
	}
	return saveStatsState(st)
}

func statsReset() error {
	st := newStatsState()
	if data, err := fetchConnections(cfg.statsPort, readStateFile(".stats-secret")); err == nil {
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
	lock, err := acquireStateLock(cfg.configDir)
	if err != nil {
		return fmt.Errorf("统计状态锁：%w", err)
	}
	defer unlockFlock(lock)
	return saveStatsState(st)
}

// ---------- 日志轮转（copytruncate，超 5MB 保留尾部 1MB）----------

const (
	logRotateMaxSize  = 5 * 1024 * 1024 // 触发阈值 5MB
	logRotateKeepSize = 1 * 1024 * 1024 // 截断后保留尾部 1MB
)

var logRotateFiles = []string{"log/sing-box.log", "log/argo.log", "log/argo-ws.log", "log/agent.log"}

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
	if !validTempDomain(domain) {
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

// ---------- naive cert_200 临期自动重签 ----------
// cert_200 是 200 天自签且整证钉进 naive 链接/outbound；临期（<7 天）或已过期时
// 用原 key 重签同 SAN 证书，同步替换 sub/ 产物里的旧证书（PEM 行、链接内
// tls_certificate 编码形态），重算 b64，再重启 sing-box 使新证书生效。
// certPending 重签后未完成的同步/重启：同步或重启失败时保留旧/新 PEM，
// 下一周期（调度器 10 分钟后）重试，不因新证书已不临期而把失败吞掉。
// 只存内存：守护重启后若仍未同步，订阅里旧证书与服务端新证书不一致，
// 需重跑 generate-config（日志里已提示）。
var certPending *struct {
	oldPEM, newPEM []byte
	synced         bool // sub/ 产物已同步，只剩重启 sing-box
}

func renewCert200IfNeeded() bool {
	renewed, _ := renewCert200Checked()
	return renewed
}

// renewCert200Checked 返回 (本次是否新重签, 错误)；错误非空时调度器
// 缩短到 10 分钟重试。没装 naive/未临期是 (false, nil) 正常路径。
func renewCert200Checked() (bool, error) {
	certPath := filepath.Join(cfg.configDir, "cert/cert_200.pem")
	if certPending != nil {
		if err := finishCertRenew(certPath); err != nil {
			return false, err
		}
		return false, nil
	}
	keyPath := filepath.Join(cfg.configDir, "cert/key.pem")
	old := parseCertFile(certPath)
	if old == nil {
		return false, nil // 没装 naive 或证书不存在，生成流程负责
	}
	if time.Until(old.NotAfter) > 7*24*time.Hour {
		return false, nil
	}
	sni := ""
	if len(old.DNSNames) > 0 {
		sni = old.DNSNames[0]
	} else {
		sni = old.Subject.CommonName
	}
	if sni == "" {
		err := fmt.Errorf("cert_200 临期但读不到 SAN/CN，无法自动重签，请重跑 generate-config")
		log.Printf("%v", err)
		return false, err
	}
	oldPEM, err := os.ReadFile(certPath)
	if err != nil {
		log.Printf("cert_200 自动重签失败（读旧证书，下周期重试）：%v", err)
		return false, err
	}
	tmp := certPath + ".tmp"
	out, err := exec.Command("openssl", "req", "-x509", "-new", "-key", keyPath, "-out", tmp,
		"-days", "200", "-nodes", "-subj", "/CN="+sni, "-addext", "subjectAltName=DNS:"+sni).CombinedOutput()
	if err != nil {
		os.Remove(tmp)
		log.Printf("cert_200 自动重签失败（下周期重试）：%v %s", err, strings.TrimSpace(string(out)))
		return false, err
	}
	newPEM, err := os.ReadFile(tmp)
	if err != nil {
		os.Remove(tmp)
		log.Printf("cert_200 自动重签失败（读新证书，下周期重试）：%v", err)
		return false, err
	}
	if err := os.Rename(tmp, certPath); err != nil {
		os.Remove(tmp)
		log.Printf("cert_200 自动重签失败（替换证书文件，下周期重试）：%v", err)
		return false, err
	}
	os.Chmod(certPath, 0o644)
	certPending = &struct {
		oldPEM, newPEM []byte
		synced         bool
	}{oldPEM: oldPEM, newPEM: newPEM}
	if err := finishCertRenew(certPath); err != nil {
		return true, err // 已重签但同步/重启未完成，下周期凭 certPending 重试
	}
	log.Printf("cert_200 临期已自动重签并重启 sing-box（SAN=%s，新到期 %s），订阅产物已同步新证书", sni, parseCertFile(certPath).NotAfter.Format("2006-01-02"))
	return true, nil
}

// finishCertRenew 同步订阅产物里的旧证书并重启 sing-box；任一步失败
// 保留 certPending 返回错误。锁只包文件同步段，不包重启命令。
func finishCertRenew(certPath string) error {
	if !certPending.synced {
		lock, err := acquireStateLock(cfg.configDir)
		if err != nil {
			log.Printf("cert_200 同步失败（拿不到状态锁，下周期重试）：%v", err)
			return err
		}
		oldPEM, newPEM := certPending.oldPEM, certPending.newPEM
		var firstErr error
		for _, name := range []string{"sub/subscription.txt", "sub/sing-box.json", "sub/subscription-info.txt"} {
			fp := filepath.Join(cfg.configDir, name)
			data, err := os.ReadFile(fp)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) && firstErr == nil {
					firstErr = err
				}
				continue
			}
			s := string(data)
			s = strings.ReplaceAll(s, string(oldPEM), string(newPEM))
			s = strings.ReplaceAll(s, jqURI(string(oldPEM)), jqURI(string(newPEM)))
			oldLines := strings.Split(strings.TrimSpace(string(oldPEM)), "\n")
			newLines := strings.Split(strings.TrimSpace(string(newPEM)), "\n")
			for i, ol := range oldLines {
				if i < len(newLines) && ol != "" {
					s = strings.ReplaceAll(s, ol, newLines[i])
				}
			}
			if s != string(data) {
				if err := writeFileAtomic(fp, []byte(s), 0o600); err != nil && firstErr == nil {
					firstErr = err
				}
			}
		}
		if txt, err := os.ReadFile(filepath.Join(cfg.configDir, "sub/subscription.txt")); err == nil {
			if err := writeFileAtomic(filepath.Join(cfg.configDir, "sub/subscription.b64"),
				[]byte(base64.StdEncoding.EncodeToString(txt)), 0o600); err != nil && firstErr == nil {
				firstErr = err
			}
		} else if !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
		unlockFlock(lock)
		if firstErr != nil {
			log.Printf("cert_200 已重签但订阅产物同步失败（下周期重试）：%v", firstErr)
			return firstErr
		}
		certPending.synced = true
	}
	restart := "systemctl,restart,sing-box"
	if _, err := os.Stat("/etc/init.d/sing-box"); err == nil {
		restart = "rc-service,sing-box,restart"
	}
	if err := runRestartCmd(restart); err != nil {
		expiry := ""
		if c := parseCertFile(certPath); c != nil {
			expiry = c.NotAfter.Format("2006-01-02")
		}
		log.Printf("cert_200 已重签（新到期 %s）但 sing-box 重启失败（下周期重试，也可手动重启）：%v", expiry, err)
		return err
	}
	certPending = nil
	return nil
}
