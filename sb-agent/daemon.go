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
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
)

const version = "sb-agent v2.0.24"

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
// CLI 锁在 /run（entry.go），与守护 state 锁分开。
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
