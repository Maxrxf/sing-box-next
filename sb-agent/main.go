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
	"crypto/tls"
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

const version = "sb-agent v2.0.23"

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

// 包级共享 http.Client（Client 本身并发安全）：本地回环请求
// （metrics/统计）3s、DoH 复核 5s 两档，超时语义与原逐次新建
// 一致，省重复分配并复用连接池。
var (
	localHTTPClient = &http.Client{Timeout: 3 * time.Second}
	dohHTTPClient   = &http.Client{Timeout: 5 * time.Second}
)

// ---------- 文件锁（防守护/CLI 并发写状态）----------
//
// stateLockName：守护与 CLI 子进程（--once/--reset、sb -n 刷新域名）
// 写共享状态文件（.stats-state.json、sub/*、.argo-domain）前短暂持有，
// 只包住实际写文件的那一小段，不包网络请求/服务重启。
// CLI 锁在 /run（interact.go），与守护 state 锁分开。
const (
	stateLockName = ".sb-agent.lock"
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

	// 守护内存压榨（v7.4 起，v7.18 放宽软上限）：守护是低并发常驻进程，
	// 堆目标压小、GC 勤一点；GOMAXPROCS 封顶 2（多核机上每 P 一份
	// mcache/线程栈，封顶省 RSS，ws 转发与订阅渲染 2 核绰绰有余；
	// 用户已用环境变量设得更低时不抬高）。
	// SetMemoryLimit 16MB 为软上限（原 6MB）：ws 并发上限内每连接
	// 双向 32KB 缓冲、统计响应限长 8MB、订阅渲染整文件在内存，
	// 6MB 下突发时 GC 过勤；16MB 仍远低于小机余量，超限时运行时
	// 可继续分配不会 OOM，代价只是堆接近上限时 GC 更勤。GOGC 保留 30。
	debug.SetGCPercent(30)
	debug.SetMemoryLimit(16 << 20)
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

// serverFieldRe 缓存 renderSingBoxJSON 的正则：模式含 serverIP
// 不能纯包级静态，按 IP 缓存一份，IP 变了才重编译（原每请求
// MustCompile）。Regexp 并发安全，锁只护缓存槽位。
var (
	serverFieldReMu sync.Mutex
	serverFieldReIP string
	serverFieldRe   *regexp.Regexp
)

func cachedServerFieldRe(serverIP string) *regexp.Regexp {
	serverFieldReMu.Lock()
	defer serverFieldReMu.Unlock()
	if serverFieldRe == nil || serverFieldReIP != serverIP {
		serverFieldRe = regexp.MustCompile(`"server"(\s*:\s*)"\[?` + regexp.QuoteMeta(serverIP) + `\]?"`)
		serverFieldReIP = serverIP
	}
	return serverFieldRe
}

// renderSingBoxJSON 把 outbounds 里 server 等于当前服务器 IP 的字段换成 host
// （文本级替换保格式；ws Argo/CDN 出站 server 是域名、realm 无 server，不受影响；
// JSON 里 IPv6 不加方括号）。
func renderSingBoxJSON(data []byte, host string) []byte {
	re := cachedServerFieldRe(normalizedServerIP())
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
	// 只约束拨号与升级响应头（本机 sing-box 应立即 101）；升级后的
	// 劫持长连接不受这两个超时影响，不会被掐断。
	Transport: &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		ResponseHeaderTimeout: 10 * time.Second,
		// ws 升级连接劫持后不回连接池，空闲连接只留少量即可
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
	},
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

// wsSem ws 并发上限：每条连接占双向缓冲+两个 fd，慢读/半开连接
// 不设上限可被洪泛占满守护；64 条对单户多设备绰绰有余，超限 503
// 让客户端重试（长连接本身不设写 deadline，靠上限兜底）。
var wsSem = make(chan struct{}, 64)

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

// dispatchWriteTimeout 非 ws 响应写 deadline：服务端整体不设
// WriteTimeout（会掐 ws 长连接），订阅/404/429 单独设限，慢读
// 客户端最多占 dispatchSem 槽位这么久，不会把并发槽占满不放。
// 变量形式便于测试调小。订阅文件几十 KB 经隧道 30 秒绰绰有余。
var dispatchWriteTimeout = 30 * time.Second

func dispatchHandler(w http.ResponseWriter, r *http.Request) {
	if cfg.wsProxy {
		if p := currentWSPath(); p != "" && r.URL.Path == p {
			select {
			case wsSem <- struct{}{}:
				defer func() { <-wsSem }()
			default:
				_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(dispatchWriteTimeout))
				w.Header().Set("Retry-After", "1")
				http.Error(w, "too many ws connections", http.StatusServiceUnavailable)
				return
			}
			wsProxy.ServeHTTP(w, r)
			return
		}
	}
	// 非 ws 路径写 deadline（ResponseController 不支持时忽略，
	// 如测试 Recorder；真实连接必支持）
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(dispatchWriteTimeout))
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
	// 属主精确判定 fail-closed：metrics 口（18083）监听者不是
	// uid=0 的 cloudflared（basename 精确匹配）、或有监听但属主
	// 不明时，不发请求、不采信其返回的域名（冒充者可把订阅/ws
	// 链接指向自己控制的临时域名）。无监听同样返回空，watcher
	// 下周期重试。
	if err := verifyMetricsPortOwner(port); err != nil {
		logPortOwnerReject(port, err)
		return ""
	}
	resp, err := localHTTPClient.Get(fmt.Sprintf("http://127.0.0.1:%d/quicktunnel", port))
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

// errCollector firstErr 模式收敛：只记第一个错误，后续错误不覆盖
// （refreshTempDomainFiles 与 syncCertRenewLocked 共用；两处都是
// 逐文件尽力处理、任一失败整体报首错待下周期重试）。
type errCollector struct{ err error }

func (c *errCollector) add(err error) {
	if c.err == nil {
		c.err = err
	}
}

// addUnlessNotExist 文件不存在是正常跳过（未生成订阅等），不记错。
func (c *errCollector) addUnlessNotExist(err error) {
	if !errors.Is(err, os.ErrNotExist) {
		c.add(err)
	}
}

// recomputeB64 由 subscription.txt 字节重算 subscription.b64。
// txtBytes 非 nil 时直接用调用方已持有的、与磁盘一致的 txt 字节
// （写成功的新内容/未改动或写失败时磁盘上的旧内容），省重读；
// nil 时现读 txt（调用方没读到/没处理 txt 的路径）：txt 不存在
// 是正常跳过返回 nil，其余读错与 b64 写错原样返回（与原两处
// 内联逻辑逐字等价，写错不做 NotExist 过滤）。
func recomputeB64(dir string, txtBytes []byte) error {
	if txtBytes == nil {
		data, err := os.ReadFile(filepath.Join(dir, "sub/subscription.txt"))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		txtBytes = data
	}
	encoded := base64.StdEncoding.EncodeToString(txtBytes)
	return writeFileAtomic(filepath.Join(dir, "sub/subscription.b64"), []byte(encoded), 0o600)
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
	// 旧域名清扫：.argo-domain 丢失/与产物不一致时，产物里残留的
	// 任意旧临时域名也要换掉，否则只换占位符、旧域名留着却报
	// 成功且 .argo-domain 已更新，watcher 再也不会重试（假成功）。
	// sub/ 产物里出现的 *.trycloudflare.com 只可能是本隧道旧域名
	// （固定订阅域名不是 trycloudflare），整批替换安全。
	sweepStale := func(s string) string {
		return tempDomainCandidateRe.ReplaceAllStringFunc(s, func(cand string) string {
			if cand != domain && validTempDomain(cand) {
				return domain
			}
			return cand
		})
	}
	var errs errCollector
	// txtBytes 恒为与磁盘一致的 subscription.txt 字节（写成功取
	// 新内容，未改动/占位符未清/写失败取磁盘旧内容），供
	// recomputeB64 省重读且失败时 b64 不超前于 txt；txt 没读到
	// 时保持 nil，recomputeB64 现读兜底（与原重读语义一致）。
	var txtBytes []byte
	for _, name := range []string{"sub/subscription.txt", "sub/subscription-info.txt", "sub/sing-box.json"} {
		path := filepath.Join(configDir, name)
		info, err := os.Stat(path)
		if err != nil {
			errs.addUnlessNotExist(err)
			continue // 文件不存在（未生成订阅等）跳过
		}
		data, err := os.ReadFile(path)
		if err != nil {
			errs.add(err)
			continue
		}
		if name == "sub/subscription.txt" {
			txtBytes = data
		}
		updated := sweepStale(replacer.Replace(string(data)))
		if strings.Contains(updated, "TRY_CLOUDFLARE_WS") ||
			strings.Contains(updated, "TRY_CLOUDFLARE_SUB") {
			// 占位符没换干净不报成功：不更新 .argo-domain，下周期重试
			errs.add(fmt.Errorf("%s 仍含临时域名占位符，拒绝确认刷新", name))
			continue
		}
		if updated == string(data) {
			continue
		}
		if err := writeFileAtomic(path, []byte(updated), info.Mode().Perm()); err != nil {
			errs.add(err)
		} else if name == "sub/subscription.txt" {
			txtBytes = []byte(updated)
		}
	}
	errs.add(recomputeB64(configDir, txtBytes))
	if errs.err != nil {
		log.Printf("Argo 临时域名刷新失败（.argo-domain 未更新，下周期重试）：%v", errs.err)
		return errs.err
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

// ---------- 本机端口属主精确判定（metrics/统计，fail-closed）----------
//
// 18083（cloudflared metrics）与 19090（sing-box clash_api）都是
// 回环口，但本机任意进程都能抢先绑定冒充：metrics 冒充可喂假临时
// 域名把订阅/ws 链接指向攻击者，统计冒充可骗走 Bearer secret。
// 发请求前核对监听属主：/proc/net/tcp{,6} 找该端口全部 LISTEN
// socket（inode+uid），再扫 /proc/*/fd 找属主进程，要求每个监听
// socket 的 uid=0 且属主 exe basename 与期望精确相等
// （cloudflared / sing-box，不做子串匹配，sing-box-evil 不算）。
// fail-closed：无监听、/proc 不可读、有监听但属主进程找不到/
// exe 读不到/uid 非 0/名称不符，一律报错——统计不发 secret、
// metrics 不采信域名。正常部署 sing-box/cloudflared 均以 root
// 运行且二进制名固定，不受影响；服务没起时本来也连不上，报错
// 只是把 connection refused 换成属主不明，周期重试照常。
// 残余 TOCTOU：核对与发请求之间属主退出、冒充者抢绑的窗口
// 极小（需 root 服务恰好重启且冒充者已在抢绑），无法用普通
// HTTP 客户端消除，靠响应限长/结构校验与域名形态校验兜底。

type listenSocket struct {
	inode string
	uid   int
}

// parseListenSockets 解析 /proc/net/tcp{,6} 内容，取指定端口的
// LISTEN（state 0A）socket。字段：sl local rem st tx:rx tr:tm
// retrnsmt uid timeout inode ...
func parseListenSockets(data []byte, port int) []listenSocket {
	var out []listenSocket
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
		if err != nil || int(p) != port {
			continue
		}
		uid, err := strconv.Atoi(fields[7])
		if err != nil {
			uid = -1 // uid 解析不了按非 0 处理，fail-closed
		}
		out = append(out, listenSocket{inode: fields[9], uid: uid})
	}
	return out
}

// exactExeName exe 路径 basename 与期望精确相等。运行中二进制被
// 原子替换后 exe 带 " (deleted)" 后缀，剥掉再比（名称仍须精确）。
func exactExeName(exe, want string) bool {
	exe = strings.TrimSuffix(exe, " (deleted)")
	return filepath.Base(exe) == want
}

// procEffectiveUID 读 /proc/<pid>/status 的 Uid 有效 uid（第二列）。
func procEffectiveUID(pid string) (int, error) {
	data, err := os.ReadFile(filepath.Join("/proc", pid, "status"))
	if err != nil {
		return -1, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "Uid:"); ok {
			fields := strings.Fields(v)
			if len(fields) >= 2 {
				return strconv.Atoi(fields[1])
			}
		}
	}
	return -1, fmt.Errorf("/proc/%s/status 无 Uid 行", pid)
}

// checkPortOwner 核对 port 全部监听属主是否为 uid=0 的 wantBase。
// 返回 (是否有监听, 错误)：无监听时 listener=false 且 err 非空
// （fail-closed 的一部分）；调用方做纯警告预检时可据 listener
// 区分"服务还没起"与"被冒充"。
func checkPortOwner(port int, wantBase string) (bool, error) {
	var socks []listenSocket
	readAny := false
	for _, procNet := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(procNet)
		if err != nil {
			continue
		}
		readAny = true
		socks = append(socks, parseListenSockets(data, port)...)
	}
	if !readAny {
		return false, fmt.Errorf("127.0.0.1:%d 属主不明（/proc/net/tcp 不可读），拒绝信任该端口", port)
	}
	if len(socks) == 0 {
		return false, fmt.Errorf("127.0.0.1:%d 无监听（%s 未运行或端口被占后已退出），拒绝信任该端口", port, wantBase)
	}
	want := map[string]bool{}
	for _, sock := range socks {
		if sock.uid != 0 {
			return true, fmt.Errorf("127.0.0.1:%d 监听 socket uid=%d 而非 0，拒绝信任该端口（可能被其他进程抢占）", port, sock.uid)
		}
		want[sock.inode] = true
	}
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return true, fmt.Errorf("127.0.0.1:%d 属主不明（/proc 不可读：%v），拒绝信任该端口", port, err)
	}
	matched := map[string]bool{}
	for _, proc := range procs {
		if len(matched) == len(want) {
			break
		}
		if !proc.IsDir() || !isAllDigits(proc.Name()) {
			continue
		}
		fds, err := os.ReadDir(filepath.Join("/proc", proc.Name(), "fd"))
		if err != nil {
			continue // 看不到的进程若是属主，最终 unmatched 判定 fail-closed
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join("/proc", proc.Name(), "fd", fd.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
			if !want[inode] || matched[inode] {
				continue
			}
			exe, err := os.Readlink(filepath.Join("/proc", proc.Name(), "exe"))
			if err != nil {
				return true, fmt.Errorf("127.0.0.1:%d 属主进程 %s 的 exe 不可读，拒绝信任该端口", port, proc.Name())
			}
			if !exactExeName(exe, wantBase) {
				return true, fmt.Errorf("127.0.0.1:%d 监听进程是 %s 而非 %s，拒绝信任该端口（端口可能被其他进程抢占）", port, filepath.Base(strings.TrimSuffix(exe, " (deleted)")), wantBase)
			}
			if euid, err := procEffectiveUID(proc.Name()); err != nil || euid != 0 {
				return true, fmt.Errorf("127.0.0.1:%d 属主进程 %s 有效 uid 非 0（%d, %v），拒绝信任该端口", port, proc.Name(), euid, err)
			}
			matched[inode] = true
		}
	}
	if len(matched) != len(want) {
		return true, fmt.Errorf("127.0.0.1:%d 有监听但属主进程不可见（%d/%d 个 socket 找到属主），拒绝信任该端口", port, len(matched), len(want))
	}
	return true, nil
}

// verifyStatsPortOwner / verifyMetricsPortOwner 变量形式便于测试替身。
var verifyStatsPortOwner = func(port int) error {
	_, err := checkPortOwner(port, "sing-box")
	return err
}

var verifyMetricsPortOwner = func(port int) error {
	_, err := checkPortOwner(port, "cloudflared")
	return err
}

// logPortOwnerReject metrics 属主拒绝日志限频：watcher 每 10 秒
// 查一次，冒充/服务未起时不刷屏，同一端口 5 分钟最多一行。
var (
	ownerRejectMu   sync.Mutex
	ownerRejectLast = map[int]time.Time{}
)

func logPortOwnerReject(port int, err error) {
	ownerRejectMu.Lock()
	defer ownerRejectMu.Unlock()
	if time.Since(ownerRejectLast[port]) < 5*time.Minute {
		return
	}
	ownerRejectLast[port] = time.Now()
	log.Printf("临时域名未采信：%v", err)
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
	resp, err := localHTTPClient.Do(req)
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
	after, afterErr := json.Marshal(st)
	if !dirty && bytes.Equal(before, after) {
		return nil // 无变化跳过落盘（空闲时每 5 秒不再写盘）
	}
	if afterErr != nil {
		return afterErr
	}
	// 复用 after 落盘，省 saveStatsState 再 Marshal 一遍（同字节、
	// 同 0600 原子写，零语义变化）
	return writeFileAtomic(statsStatePath(), after, 0o600)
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
	logRotateChunk    = 64 * 1024       // 分块搬运上限，不整段分配尾部/追加量
)

// copyRangeChunked 把 [src, src+n) 分块（每块 ≤len(buf)）搬到 dst。
func copyRangeChunked(f *os.File, src, dst, n int64, buf []byte) bool {
	for n > 0 {
		chunk := min(int64(len(buf)), n)
		if _, err := f.ReadAt(buf[:chunk], src); err != nil {
			return false
		}
		if _, err := f.WriteAt(buf[:chunk], dst); err != nil {
			return false
		}
		src += chunk
		dst += chunk
		n -= chunk
	}
	return true
}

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
	buf := make([]byte, logRotateChunk)
	// 先分块扫一遍尾部：找首个换行对齐行边界（丢弃尾部第一行
	// 残缺部分），同时验整段可读——读失败在动笔前返回，文件
	// 原样不动（与原整段 ReadAt 失败语义一致）。
	tailStart := size - logRotateKeepSize
	newlineAt := int64(-1)
	for off := tailStart; off < size; {
		chunk := min(int64(len(buf)), size-off)
		if _, err := f.ReadAt(buf[:chunk], off); err != nil {
			return
		}
		if newlineAt < 0 {
			if i := bytes.IndexByte(buf[:chunk], '\n'); i >= 0 {
				newlineAt = off - tailStart + int64(i)
			}
		}
		off += chunk
	}
	if newlineAt >= 0 && newlineAt+1 < logRotateKeepSize {
		tailStart += newlineAt + 1
	}
	written := size - tailStart
	if !copyRangeChunked(f, tailStart, 0, written, buf) {
		return
	}
	// 搬运轮转期间新追加的内容，避免截断时丢掉。追加量再大也
	// 分块搬；中途失败 written 不前进，下面的 Truncate 会把
	// 已搬的半截一并切掉（与原整段搬失败语义一致）。
	for {
		cur, err := f.Stat()
		if err != nil || cur.Size() <= size {
			break
		}
		extra := cur.Size() - size
		if !copyRangeChunked(f, size, written, extra, buf) {
			break
		}
		written += extra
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
	for _, qtype := range []string{"A", "AAAA"} {
		u := dohEndpoint + "?name=" + url.QueryEscape(domain) + "&type=" + qtype
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			return false
		}
		req.Header.Set("Accept", "application/dns-json")
		resp, err := dohHTTPClient.Do(req)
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
// 重签同 SAN 证书，同步替换 sub/ 产物里的旧证书（PEM 行、链接内
// tls_certificate 编码形态），重算 b64，再重启 sing-box 使新证书生效。
// 重签复用 system.go 的 ensureCert200（随机 tmp 生成、验新证与私钥
// 配对/SAN/有效期后才 rename 替换，不再在守护里另拼 openssl 与
// 可预测 tmp）；守护以旧证书 SAN 为 SNI 构造 app 调用。
// certPending 重签后未完成的同步/重启：同步或重启失败时保留旧/新 PEM，
// 下一周期（调度器 10 分钟后）重试，不因新证书已不临期而把失败吞掉。
// 只存内存：守护重启后若仍未同步，订阅里旧证书与服务端新证书不一致，
// 需重跑 generate-config（日志里已提示）。
var certPending *struct {
	oldPEM, newPEM []byte
	synced         bool // sub/ 产物已同步，只剩重启 sing-box
}

// renewCert200Checked 返回 (本次是否新重签, 错误)；错误非空时调度器
// 缩短到 10 分钟重试。没装 naive/未临期是 (false, nil) 正常路径。
// 重签+同步全程持 state 锁，与 generate 落盘段、watcher 互斥
// （守护只拿 state 锁、永不拿 CLI 锁，锁序恒 CLI->state 不死锁）；
// sing-box 重启在锁外做，不堵 generate 落盘。
func renewCert200Checked() (bool, error) {
	certPath := filepath.Join(cfg.configDir, "cert/cert_200.pem")
	lock, err := acquireStateLock(cfg.configDir)
	if err != nil {
		log.Printf("cert_200 检查失败（拿不到状态锁，下周期重试）：%v", err)
		return false, err
	}
	renewed, sni, err := renewCert200Locked(certPath)
	unlockFlock(lock)
	if err != nil {
		return renewed, err
	}
	if certPending == nil {
		return renewed, nil // 未临期/没装 naive，无待办
	}
	if err := restartSingBoxForCert(certPath); err != nil {
		return renewed, err
	}
	if renewed {
		expiry := ""
		if c := parseCertFile(certPath); c != nil {
			expiry = c.NotAfter.Format("2006-01-02")
		}
		log.Printf("cert_200 临期已自动重签并重启 sing-box（SAN=%s，新到期 %s），订阅产物已同步新证书", sni, expiry)
	}
	return renewed, nil
}

// renewCert200Locked 持 state 锁执行：处理 pending 同步，或临期
// 重签+同步。返回 (本次是否新重签, SNI, 错误)；同步成功后
// certPending.synced=true，待锁外重启 sing-box 后清 pending。
func renewCert200Locked(certPath string) (bool, string, error) {
	if certPending != nil {
		if err := syncCertRenewLocked(); err != nil {
			return false, "", err
		}
		return false, "", nil
	}
	old := parseCertFile(certPath)
	if old == nil {
		return false, "", nil // 没装 naive 或证书不存在，生成流程负责
	}
	if time.Until(old.NotAfter) > 7*24*time.Hour {
		return false, "", nil
	}
	sni := ""
	if len(old.DNSNames) > 0 {
		sni = old.DNSNames[0]
	} else {
		sni = old.Subject.CommonName
	}
	if sni == "" || !validDomainName(sni) {
		err := fmt.Errorf("cert_200 临期但读不到合法 SAN/CN，无法自动重签，请重跑 generate-config")
		log.Printf("%v", err)
		return false, "", err
	}
	keyPath := filepath.Join(cfg.configDir, "cert/key.pem")
	if _, err := os.Stat(keyPath); err != nil {
		err := fmt.Errorf("cert_200 临期但私钥 %s 不存在，无法自动重签，请重跑 generate-config", keyPath)
		log.Printf("%v", err)
		return false, "", err
	}
	oldPEM, err := os.ReadFile(certPath)
	if err != nil {
		log.Printf("cert_200 自动重签失败（读旧证书，下周期重试）：%v", err)
		return false, "", err
	}
	// 复用 ensureCert200：以旧 SAN 为 SNI，它负责随机 tmp 生成、
	// 验新证（配对/SAN/有效期）后 rename 替换。失败时它走
	// certFatal 退出进程，服务管理器 respawn 后下周期再查；
	// 上面已预检 SNI/私钥存在，正常路径不会触发。
	a := &app{
		configDir: cfg.configDir,
		sni:       sni,
		out:       os.Stderr,
		errOut:    os.Stderr,
		logFile:   filepath.Join(cfg.configDir, "log/agent.log"),
	}
	a.ensureCert200()
	newPEM, err := os.ReadFile(certPath)
	if err != nil {
		log.Printf("cert_200 自动重签失败（读新证书，下周期重试）：%v", err)
		return false, "", err
	}
	if bytes.Equal(oldPEM, newPEM) {
		// ensureCert200 判定无需重签（如刚被 generate 换过新证）：
		// 证书未变则无同步待办，不报假成功也不误重启
		if c := parseCertFile(certPath); c != nil && time.Until(c.NotAfter) > 7*24*time.Hour {
			return false, sni, nil
		}
		err := fmt.Errorf("cert_200 临期但重签未产生新证书，请重跑 generate-config")
		log.Printf("%v", err)
		return false, "", err
	}
	// 同步/重启前再验新证：SAN 须含原 SNI、有效期须脱离临期、
	// 须与私钥配对；验不过不把坏证书同步进订阅（ensureCert200
	// 已在 rename 前验过，这里是守护侧最后一道闸）。
	if err := verifyRenewedCert200(certPath, keyPath, sni); err != nil {
		log.Printf("cert_200 新证书校验不通过，未同步订阅（下周期重试，也可重跑 generate-config）：%v", err)
		return true, sni, err
	}
	certPending = &struct {
		oldPEM, newPEM []byte
		synced         bool
	}{oldPEM: oldPEM, newPEM: newPEM}
	if err := syncCertRenewLocked(); err != nil {
		return true, sni, err // 已重签但同步未完成，下周期凭 certPending 重试
	}
	return true, sni, nil
}

// verifyRenewedCert200 守护侧复核重签结果：可解析、SAN 含 SNI、
// 有效期 >7 天、与私钥配对。
func verifyRenewedCert200(certPath, keyPath, sni string) error {
	c := parseCertFile(certPath)
	if c == nil {
		return fmt.Errorf("新 cert_200 不可解析")
	}
	sanOK := false
	for _, d := range c.DNSNames {
		if d == sni {
			sanOK = true
		}
	}
	if !sanOK {
		return fmt.Errorf("新 cert_200 SAN %v 不含 %s", c.DNSNames, sni)
	}
	if time.Until(c.NotAfter) <= 7*24*time.Hour {
		return fmt.Errorf("新 cert_200 仍临期（到期 %s）", c.NotAfter.Format("2006-01-02"))
	}
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		return fmt.Errorf("新 cert_200 与私钥不配对：%w", err)
	}
	return nil
}

// syncCertRenewLocked 持 state 锁把 sub/ 产物里的旧证书换成新证书
// 并重算 b64；任一步失败保留 certPending 未同步状态返回错误。
func syncCertRenewLocked() error {
	if certPending == nil || certPending.synced {
		return nil
	}
	oldPEM, newPEM := certPending.oldPEM, certPending.newPEM
	// 循环外预算三种形态（整 PEM / jqURI 编码 / 逐行）并拼成
	// 单趟 Replacer：pair 顺序即原逐趟 ReplaceAll 顺序（整 PEM
	// 先于 jqURI 先于逐行），同位置多形态可匹配时 Replacer 按
	// pair 顺序优先，整 PEM/jqURI 形态起始更早而整段消费，
	// 内含的旧行不会被二次替换——与原顺序等价。原逐文件重复
	// 算 jqURI/切行一并省掉。
	oldStr, newStr := string(oldPEM), string(newPEM)
	var pairs []string
	if oldStr != "" {
		pairs = append(pairs, oldStr, newStr, jqURI(oldStr), jqURI(newStr))
	}
	oldLines := strings.Split(strings.TrimSpace(oldStr), "\n")
	newLines := strings.Split(strings.TrimSpace(newStr), "\n")
	for i, ol := range oldLines {
		if i < len(newLines) && ol != "" {
			pairs = append(pairs, ol, newLines[i])
		}
	}
	replacer := strings.NewReplacer(pairs...)
	var errs errCollector
	var txtBytes []byte // 与磁盘一致的 txt 字节，同 refreshTempDomainFiles
	for _, name := range []string{"sub/subscription.txt", "sub/sing-box.json", "sub/subscription-info.txt"} {
		fp := filepath.Join(cfg.configDir, name)
		data, err := os.ReadFile(fp)
		if err != nil {
			errs.addUnlessNotExist(err)
			continue
		}
		if name == "sub/subscription.txt" {
			txtBytes = data
		}
		s := replacer.Replace(string(data))
		if s != string(data) {
			if err := writeFileAtomic(fp, []byte(s), 0o600); err != nil {
				errs.add(err)
			} else if name == "sub/subscription.txt" {
				txtBytes = []byte(s)
			}
		}
	}
	errs.add(recomputeB64(cfg.configDir, txtBytes))
	if errs.err != nil {
		log.Printf("cert_200 已重签但订阅产物同步失败（下周期重试）：%v", errs.err)
		return errs.err
	}
	certPending.synced = true
	return nil
}

// restartSingBoxForCert 同步完成后（锁外）重启 sing-box 使新证书
// 生效；失败保留 certPending，下周期只重试重启不清同步进度。
func restartSingBoxForCert(certPath string) error {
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
