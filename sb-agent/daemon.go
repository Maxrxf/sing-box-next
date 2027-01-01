package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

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

const agentVersion = "sb-agent v2.0.37"

// daemon 守护进程全部状态：flag 参数（paths 内嵌 configDir 与
// 全部固定路径）+ 运行时缓存/限流/待办。单进程单实例，main 构造
// 后传参给调度器与 HTTP handler，不再用包级全局（测试可独立构造
// 多个实例互不污染）。测试注入缝（dohEndpoint、verify*PortOwner、
// dispatchWriteTimeout）仍是包级变量，见各自注释。
type daemon struct {
	paths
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

	certPending *certPendingState // cert_200 重签后未完成的同步/重启待办

	wsPathMu     sync.Mutex // ws path 缓存（currentWSPath）
	wsPathCached string
	wsPathAt     time.Time

	limiter     *rateLimiter  // 非 ws 路径令牌桶
	dispatchSem chan struct{} // 非 ws 并发上限
	wsSem       chan struct{} // ws 并发上限
	wsReverse   *httputil.ReverseProxy
}

// certPendingState cert_200 重签后未完成的同步/重启：同步或重启
// 失败时保留旧/新 PEM，下周期重试，不因新证书已不临期而吞掉失败。
// 旧 PEM 在重签落盘前先持久化到 .cert-pending，守护重启后凭它与
// 当前 cert_200 对比恢复待办；同步+重启都完成才删标记。
type certPendingState struct {
	oldPEM, newPEM []byte
	synced         bool // sub/ 产物已同步，只剩重启 sing-box
}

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
// CLI 锁在 /run（install.go），与守护 state 锁分开。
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
func acquireStateLock(p paths) (*os.File, error) {
	return tryFlockFile(p.stateLockFile(), 2*time.Second)
}

// isDaemonInvocation：服务定义恒以 --config-dir 开头，探活恒 --version；
// 其余无参/子命令/短选项走 CLI（菜单/安装/管理）。
func isDaemonInvocation(args []string) bool {
	return len(args) > 0 && (args[0] == "--config-dir" ||
		strings.HasPrefix(args[0], "--config-dir=") || args[0] == "--version")
}

// tuneDaemonRuntime 守护运行时平衡调优（v7.4 起，v7.18 放宽软
// 上限，v7.35 环境变量优先）：守护是低并发常驻进程，默认堆目标
// 压小（GOGC 30）、软上限 16MB（ws 并发上限内每连接双向 32KB
// 缓冲、统计响应限长 8MB、订阅渲染整文件在内存，6MB 下突发时
// GC 过勤；16MB 仍远低于小机余量，超限运行时可继续分配不会
// OOM）、GOMAXPROCS 封顶 2（多核机每 P 一份 mcache/线程栈，
// 封顶省 RSS，ws 转发与订阅渲染 2 核绰绰有余）。
// 用户显式设了 GOGC/GOMEMLIMIT/GOMAXPROCS 时不覆盖：大机器可
// GOGC=100 换 GC CPU，小机器可 GOMEMLIMIT=8MiB 压 RSS，平衡点
// 交回部署者；未设时用上述实测默认值，行为与旧版一致。
func tuneDaemonRuntime() {
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(30)
	}
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(16 << 20)
	}
	if os.Getenv("GOMAXPROCS") == "" && runtime.GOMAXPROCS(0) > 2 {
		runtime.GOMAXPROCS(2)
	}
}

// daemonUsage 守护参数表（手工解析替 flag 包，省 10KB；服务定义
// 恒 --name value / --name=value 两形，bool 可裸写或 =true/false）。
const daemonUsage = "usage: sb-agent --config-dir DIR [--dispatch-port N] [--ws-origin HOST:PORT] " +
	"[--metrics-port N] [--stats-port N] [--subscribe] [--ws-proxy] [--watch] [--stats] " +
	"[--argo-restart-cmd CMD] [--server-ip IP] [--dynamic-sub] [--auto-update] " +
	"[--tunnel-health-interval SEC] [--tunnel-heal-cooldown SEC] [--once] [--reset] [--version]"

func (d *daemon) parseDaemonFlags(args []string, showVersion, once, reset *bool) error {
	d.configDir, d.dispatchPort = "/etc/sing-box", agentPort
	d.wsOrigin = fmt.Sprintf("127.0.0.1:%d", argoOriginPort)
	d.metricsPort, d.statsPort = metricsPortWS, statsPort
	d.subscribe, d.wsProxy = true, true
	d.tunnelHealthSec, d.tunnelHealCooldown = 60, 300
	strs := map[string]*string{
		"config-dir": &d.configDir, "ws-origin": &d.wsOrigin,
		"argo-restart-cmd": &d.argoRestartCmd, "server-ip": &d.serverIP,
	}
	ints := map[string]*int{
		"dispatch-port": &d.dispatchPort, "metrics-port": &d.metricsPort,
		"stats-port": &d.statsPort, "tunnel-health-interval": &d.tunnelHealthSec,
		"tunnel-heal-cooldown": &d.tunnelHealCooldown,
	}
	bools := map[string]*bool{
		"subscribe": &d.subscribe, "ws-proxy": &d.wsProxy, "watch": &d.watch,
		"stats": &d.stats, "dynamic-sub": &d.dynamicSub, "auto-update": &d.autoUpdate,
		"once": once, "reset": reset, "version": showVersion,
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || !strings.HasPrefix(arg, "-") || arg == "-" {
			break // 与 flag 包一致：首个非 flag 后全是位置参数，忽略
		}
		name := strings.TrimLeft(arg, "-")
		val, hasVal := "", false
		if j := strings.IndexByte(name, '='); j >= 0 {
			name, val, hasVal = name[:j], name[j+1:], true
		}
		if name == "h" || name == "help" {
			fmt.Println(daemonUsage)
			os.Exit(0)
		}
		if dst, ok := bools[name]; ok {
			if !hasVal {
				*dst = true
				continue
			}
			v, err := strconv.ParseBool(val)
			if err != nil {
				return fmt.Errorf("invalid boolean value %q for --%s", val, name)
			}
			*dst = v
			continue
		}
		_, isStr := strs[name]
		_, isInt := ints[name]
		if !isStr && !isInt {
			return fmt.Errorf("flag provided but not defined: --%s", name)
		}
		if !hasVal {
			if i+1 >= len(args) {
				return fmt.Errorf("flag needs an argument: --%s", name)
			}
			i++
			val = args[i]
		}
		if isStr {
			*strs[name] = val
		} else {
			v, err := strconv.Atoi(val)
			if err != nil {
				return fmt.Errorf("invalid value %q for --%s", val, name)
			}
			*ints[name] = v
		}
	}
	return nil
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
	d := newDaemon()
	var showVersion, once, reset bool
	if err := d.parseDaemonFlags(os.Args[1:], &showVersion, &once, &reset); err != nil {
		fmt.Fprintln(os.Stderr, err)
		fmt.Fprintln(os.Stderr, daemonUsage)
		os.Exit(2)
	}

	if showVersion {
		fmt.Println(agentVersion)
		return
	}
	if !configDirSafe(d.configDir) {
		log.Fatalf("config-dir 不安全（须绝对路径、非系统目录）: %s", d.configDir)
	}
	if reset {
		if err := d.statsReset(); err != nil {
			log.Fatalf("stats reset: %v", err)
		}
		return
	}
	if once {
		if err := d.statsSampleOnce(); err != nil {
			log.Fatalf("stats sample: %v", err)
		}
		return
	}

	tuneDaemonRuntime()

	log.Printf("%s starting: config-dir=%s dispatch=127.0.0.1:%d subscribe=%v ws-proxy=%v watch=%v stats=%v tunnel-heal=%v",
		agentVersion, d.configDir, d.dispatchPort, d.subscribe, d.wsProxy, d.watch, d.stats,
		d.argoRestartCmd != "")

	// SIGTERM/SIGINT 优雅退出：停调度器、关监听并等在途订阅请求收尾
	// （ws 升级后的劫持连接不受 Shutdown 管理，进程退出时随之断开，
	// 客户端靠隧道重连；服务管理器 stop 本来就会断 ws）。
	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stopSignals()
	schedulerDone := make(chan struct{})
	go func() {
		defer close(schedulerDone)
		d.scheduler(ctx)
	}()

	srv := &http.Server{
		Addr:              fmt.Sprintf("127.0.0.1:%d", d.dispatchPort),
		Handler:           http.HandlerFunc(d.dispatchHandler),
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
		log.Printf("%s 收到退出信号，优雅关闭中", agentVersion)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("HTTP 关闭超时，强制关闭：%v", err)
			_ = srv.Close()
		}
		cancel()
		<-serveErr
		// 等调度器收尾（在途域名刷新/cert 同步不被截断），
		// 上限 5 秒：长任务（自动更新 goroutine）不阻塞退出，
		// 服务管理器 stop 的宽限期也不能无限拖。
		select {
		case <-schedulerDone:
		case <-time.After(5 * time.Second):
			log.Printf("调度器收尾超时，直接退出")
		}
		log.Printf("%s 已退出", agentVersion)
	}
}

// ---------- 守护周期任务（单 ticker 调度，v7.4）----------
//
// 原 logRotate/stats/watch/tunnelHealth 四个 goroutine 各自 Sleep 轮询，
// 合并为一个 1 秒 ticker 按到期时间串行执行，省 goroutine 栈与定时器。
// 任务表驱动：表序即同 tick 执行序，enabled 构建时定（flag 解析后
// 不再变），run 返回下次到期时刻。各任务周期与首轮时机与合并前
// 一致：轮转/统计/watcher 立即首跑，健康检查首轮延迟一个周期
// （给新域名留 DNS 传播时间），cert/自动更新首查延迟 1 小时
// （cert 有未完成重签待办时例外，重启后立即恢复同步）。
// 串行代价：健康检查重启 cloudflared（罕见）期间其余任务顺延，
// 到期任务在重启返回后立即补跑；统计是增量聚合，顺延只放大一次采样间隔。
// 每 60 秒查空闲堆：订阅渲染/ws 转发突发后空闲页超阈值才
// FreeOSMemory 还给 OS（默认 scavenger 用 MADV_FREE，页仍计 RSS
// 直到内核回收）；空闲常驻时不强制 GC，省周期 CPU 唤醒。
type daemonTask struct {
	enabled bool
	next    time.Time
	run     func(now time.Time) time.Time // 返回下次到期时刻
}

// runDaemonTask 执行单个调度任务。cert 重签链复用 CLI 的
// ensureCert200，其 certFatal 现以 exitError 冒泡（v7.30）；
// 守护侧语义不变——文案已打印、进程以该码退出、服务管理器
// respawn 后下周期再查（state 锁靠进程死亡释放，故 recover
// 必须在 renewCert200Checked 手工解锁之外，即此处）。
// 非 exitError 的 panic 原样崩溃，不吞真 bug。
func runDaemonTask(run func(time.Time) time.Time, now time.Time) (next time.Time) {
	defer func() {
		if r := recover(); r != nil {
			if e, ok := r.(exitError); ok {
				os.Exit(e.code)
			}
			panic(r)
		}
	}()
	return run(now)
}

func (d *daemon) scheduler(ctx context.Context) {
	now := time.Now()
	var health *tunnelHealthState
	healthInterval := time.Duration(d.tunnelHealthSec) * time.Second
	if healthInterval < time.Second {
		healthInterval = 60 * time.Second
	}
	if d.argoRestartCmd != "" {
		cooldown := time.Duration(d.tunnelHealCooldown) * time.Second
		if cooldown < 0 {
			cooldown = 300 * time.Second
		}
		restartCmd := d.argoRestartCmd
		health = &tunnelHealthState{
			cooldown: cooldown,
			check:    resolveDomainHealthy,
			restart:  func() error { return runRestartCmd(restartCmd) },
			now:      time.Now,
		}
		log.Printf("隧道健康自愈已启用：每 %s 检查临时域名解析，连续 %d 次失败重启 cloudflared（冷却 %s，最多连续 %d 次）",
			healthInterval, tunnelHealFailThreshold, cooldown, tunnelHealMaxAttempts)
	}
	lastStatsErr := ""
	var autoUpdateRunning atomic.Bool
	certCheck := now.Add(time.Hour)
	if oldPEM, err := os.ReadFile(d.certPendingFile()); err == nil {
		if newPEM, err := os.ReadFile(d.cert200File()); err == nil && !bytes.Equal(oldPEM, newPEM) {
			certCheck = now // 新证已落盘待同步：立即恢复，不等首查 1 小时
		}
	}
	tasks := []daemonTask{
		{true, now, func(now time.Time) time.Time { // 日志轮转
			for _, logFile := range logRotateFiles {
				rotateLogFile(logFile(d.paths))
			}
			return now.Add(60 * time.Second)
		}},
		{d.stats, now, func(now time.Time) time.Time { // 流量统计采样
			// 采样失败不吞错但也不刷屏：只在错误状态变化时记一行
			// （sing-box 停机时每 5 秒失败是常态），下周期照常重试。
			if err := d.statsSampleOnce(); err != nil {
				if err.Error() != lastStatsErr {
					log.Printf("流量统计采样失败（下周期重试）：%v", err)
					lastStatsErr = err.Error()
				}
			} else if lastStatsErr != "" {
				log.Printf("流量统计采样已恢复")
				lastStatsErr = ""
			}
			return now.Add(5 * time.Second)
		}},
		{d.watch, now, func(now time.Time) time.Time { // 临时域名 watcher
			if domain := fetchTempDomainFrom(d.metricsPort); domain != "" &&
				domain != d.readStateFile(d.argoDomainFile()) {
				// 刷新失败时 .argo-domain 不更新（见 refreshTempDomainFiles），
				// 下一周期条件仍成立、自动重试；错误已在函数内记日志。
				_ = d.refreshTempDomain(domain)
			}
			return now.Add(10 * time.Second)
		}},
		{health != nil, now.Add(healthInterval), func(time.Time) time.Time { // 隧道健康自愈
			domain := d.readStateFile(d.argoDomainFile())
			metricsDomain := ""
			if d.metricsPort > 0 {
				metricsDomain = fetchTempDomainFrom(d.metricsPort)
			}
			health.step(domain, metricsDomain)
			return time.Now().Add(healthInterval) // 下次到期从本轮完成时刻起算（与旧实现一致）
		}},
		{true, now.Add(60 * time.Second), func(now time.Time) time.Time { // 归还空闲堆页
			releaseIdleHeap()
			return now.Add(60 * time.Second)
		}},
		{true, certCheck, func(now time.Time) time.Time { // naive cert_200 临期检查，之后每日
			if _, err := d.renewCert200Checked(); err != nil {
				// 重签/同步/重启任一步失败：10 分钟后重试，不等到明天
				// （临期证书拖一天可能直接过期）。
				return now.Add(10 * time.Minute)
			}
			return now.Add(24 * time.Hour)
		}},
		{d.autoUpdate, now.Add(time.Hour), func(now time.Time) time.Time { // agent 自动更新，首查延迟 1h 后每 24h
			// 独立 goroutine + single-flight：查版/下载最坏数十
			// 分钟，不能串行堵住统计采样/watcher/自愈（它只碰
			// 二进制与更新锁，与其余任务无共享状态）。有新版时
			// 替换二进制并重启本进程，不返回。
			if autoUpdateRunning.CompareAndSwap(false, true) {
				go func() {
					defer autoUpdateRunning.Store(false)
					d.daemonAutoUpdate()
				}()
			}
			return now.Add(24 * time.Hour)
		}},
	}
	// 到期 timer 而非 1 秒 ticker：最短任务周期 5 秒（统计），
	// 无统计/watch 时最近到期 60 秒，空闲唤醒从 60 次/分降到
	// 与任务周期一致；到期时刻不变，任务不再被 ticker 量化迟跑。
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		now = time.Now()
		for i := range tasks {
			if tasks[i].enabled && !now.Before(tasks[i].next) {
				tasks[i].next = runDaemonTask(tasks[i].run, now)
			}
		}
		timer.Reset(nextTaskWait(tasks, time.Now()))
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}

// nextTaskWait 距最近启用任务到期的等待时长；已到期返回 0
// （立即再跑一轮），无启用任务返回 1 小时兜底（实际恒有
// 日志轮转启用）。下限不设：任务返回过去时刻时靠其自身周期
// 推进，不会忙循环（各 run 恒返回未来时刻）。
func nextTaskWait(tasks []daemonTask, now time.Time) time.Duration {
	wait := time.Hour
	for i := range tasks {
		if !tasks[i].enabled {
			continue
		}
		if d := tasks[i].next.Sub(now); d < wait {
			wait = d
		}
	}
	if wait < 0 {
		return 0
	}
	return wait
}

// releaseIdleHeap 空闲未归还堆页超 2MB 才 FreeOSMemory：
// FreeOSMemory 强制一轮 GC，空闲常驻时每分钟白跑；突发后
// HeapIdle-HeapReleased 明显抬高时才值得归还压 RSS。
func releaseIdleHeap() {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	if ms.HeapIdle > ms.HeapReleased+2<<20 {
		debug.FreeOSMemory()
	}
}

// 守护维护任务：日志轮转、隧道健康自愈、naive cert_200 临期重签。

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

// logRotateFiles 轮转日志表（paths 方法引用，守护与 CLI 共用）。
var logRotateFiles = []func(paths) string{
	paths.singBoxLogFile, paths.argoLogFile, paths.argoWSLogFile, paths.agentLogFile,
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
	for rounds := 0; rounds < 16; rounds++ { // 追加搬运上限，日志洪泛不饿死调度器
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
		log.Printf("日志轮转截断失败 %s：%v", path, err)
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
	out, err := cmdCombined(60*time.Second, parts[0], parts[1:]...)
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
// 配对/SAN/有效期后才 rename 替换，不再在守护里另拼证书生成与
// 可预测 tmp）；守护以旧证书 SAN 为 SNI 构造 app 调用。旧证先落
// .cert-pending 标记，同步+重启完成才删，守护重启不丢待办。
// renewCert200Checked 返回 (本次是否新重签, 错误)；错误非空时调度器
// 缩短到 10 分钟重试。没装 naive/未临期是 (false, nil) 正常路径。
// 重签+同步全程持 state 锁，与 generate 落盘段、watcher 互斥
// （守护只拿 state 锁、永不拿 CLI 锁，锁序恒 CLI->state 不死锁）；
// sing-box 重启在锁外做，不堵 generate 落盘。
func (d *daemon) renewCert200Checked() (renewed bool, err error) {
	certPath := d.cert200File()
	lock, err := acquireStateLock(d.paths)
	if err != nil {
		log.Printf("cert_200 检查失败（拿不到状态锁，下周期重试）：%v", err)
		return false, err
	}
	// cert 失败不杀守护：ensureCert200 的 exitError 转 error，
	// 调度器 10 分钟重试，订阅/ws/watcher 不陪葬。locked 标记
	// 保证 panic 路径也解锁、正常路径只解一次。
	locked := true
	defer func() {
		if locked {
			unlockFlock(lock)
		}
		if r := recover(); r != nil {
			if e, ok := r.(exitError); ok {
				renewed, err = false, fmt.Errorf("cert 重签失败 %d，重试", e.code)
				return
			}
			panic(r)
		}
	}()
	var sni string
	renewed, sni, err = d.renewCert200Locked(certPath)
	// 同步完成即解锁：sing-box 重启最坏 60 秒（runRestartCmd
	// 超时），持 state 锁等重启曾把 generate 落盘段堵满锁等待
	// 上限。重启在锁外做，pending 保留到重启成功才清（失败
	// 下周期只重试重启，synced 进度不丢）。
	unlockFlock(lock)
	locked = false
	if err != nil {
		return renewed, err
	}
	if d.certPending == nil {
		return renewed, nil // 未临期/没装 naive，无待办
	}
	if err := d.restartSingBoxForCert(certPath); err != nil {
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
func (d *daemon) renewCert200Locked(certPath string) (bool, string, error) {
	if d.certPending != nil {
		if err := d.syncCertRenewLocked(); err != nil {
			return false, "", err
		}
		return false, "", nil
	}
	// 守护重启恢复：标记在 = 上次重签可能已落盘但同步/重启未完成，
	// 新证已不临期也不能跳过。标记与当前证相同/当前证已删 = 新证
	// 未落盘，标记过期删掉后落到下面的临期判定照常重签。
	if oldPEM, err := os.ReadFile(d.certPendingFile()); err == nil && len(bytes.TrimSpace(oldPEM)) > 0 {
		newPEM, err := os.ReadFile(certPath)
		if err != nil && !os.IsNotExist(err) {
			log.Printf("cert_200 待办恢复失败（读当前证书，下周期重试）：%v", err)
			return false, "", err
		}
		if err == nil && !bytes.Equal(oldPEM, newPEM) {
			d.certPending = &certPendingState{oldPEM: oldPEM, newPEM: newPEM}
			if err := d.syncCertRenewLocked(); err != nil {
				return false, "", err
			}
			return false, "", nil // 待锁外重启 sing-box 后清标记
		}
		os.Remove(d.certPendingFile())
	} else if err != nil && !os.IsNotExist(err) {
		log.Printf("cert_200 待办标记读取失败（下周期重试）：%v", err)
		return false, "", err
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
	keyPath := d.keyFile()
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
	// 新证落盘前先持久化旧证为待办标记：落盘后校验/同步失败或
	// 守护重启，旧证信息都不丢，下周期凭标记恢复同步。标记写
	// 失败就不重签，避免换了证却无从同步订阅里的旧证。
	if err := writeFileAtomic(d.certPendingFile(), oldPEM, 0o600); err != nil {
		log.Printf("cert_200 自动重签失败（写待办标记，下周期重试）：%v", err)
		return false, "", err
	}
	// 复用 ensureCert200：以旧 SAN 为 SNI，它负责随机 tmp 生成、
	// 验新证（配对/SAN/有效期）后 rename 替换。失败时它走
	// certFatal 以 exitError 冒泡经 runDaemonTask 守卫退出进程，
	// 服务管理器 respawn 后凭标记恢复/再查；
	// 上面已预检 SNI/私钥存在，正常路径不会触发。
	a := &app{
		paths:        d.paths,
		settings:     settings{sni: sni},
		runtimeState: runtimeState{out: os.Stderr, errOut: os.Stderr, logFile: d.agentLogFile()},
	}
	a.ensureCert200()
	newPEM, err := os.ReadFile(certPath)
	if err != nil {
		log.Printf("cert_200 自动重签失败（读新证书，下周期重试）：%v", err)
		return false, "", err
	}
	if bytes.Equal(oldPEM, newPEM) {
		// ensureCert200 判定无需重签（如刚被 generate 换过新证）：
		// 证书未变则无同步待办，删标记，不报假成功也不误重启
		os.Remove(d.certPendingFile())
		if c := parseCertFile(certPath); c != nil && time.Until(c.NotAfter) > 7*24*time.Hour {
			return false, sni, nil
		}
		err := fmt.Errorf("cert_200 临期但重签未产生新证书，请重跑 generate-config")
		log.Printf("%v", err)
		return false, "", err
	}
	// 新证已落盘即置 pending（ensureCert200 已在 rename 前验过
	// 配对/SAN/有效期，不再复核）：此后同步/重启失败或守护重启
	// 都凭 pending/标记重试，订阅旧证不会永不同步。
	d.certPending = &certPendingState{oldPEM: oldPEM, newPEM: newPEM}
	if err := d.syncCertRenewLocked(); err != nil {
		return true, sni, err // 已重签但同步未完成，下周期凭 certPending 重试
	}
	return true, sni, nil
}

// replaceCertJSONLines 把 JSON 字符串数组形态的旧证逐行序列整段
// 换成新证序列：元素间空白/缩进不限，新序列沿用首个间隔样式。
// PEM 行只含 base64 与连字符，引号包裹即字面匹配、无需转义。
func replaceCertJSONLines(s string, oldLines, newLines []string) string {
	if len(oldLines) < 2 || len(newLines) == 0 {
		return s
	}
	needle := `"` + oldLines[0] + `"`
	for off := 0; ; {
		i := strings.Index(s[off:], needle)
		if i < 0 {
			return s
		}
		i += off
		pos, sep, ok := i+len(needle), "", true
		for _, line := range oldLines[1:] {
			rest := s[pos:]
			j := 0
			for j < len(rest) && (rest[j] == ' ' || rest[j] == '\t' || rest[j] == '\r' || rest[j] == '\n') {
				j++
			}
			if j >= len(rest) || rest[j] != ',' {
				ok = false
				break
			}
			j++
			for j < len(rest) && (rest[j] == ' ' || rest[j] == '\t' || rest[j] == '\r' || rest[j] == '\n') {
				j++
			}
			if !strings.HasPrefix(rest[j:], `"`+line+`"`) {
				ok = false
				break
			}
			if sep == "" {
				sep = rest[:j]
			}
			pos += j + len(line) + 2
		}
		if !ok {
			off = i + len(needle)
			continue
		}
		repl := `"` + strings.Join(newLines, `"`+sep+`"`) + `"`
		s, off = s[:i]+repl+s[pos:], i+len(repl)
	}
}

// syncCertRenewLocked 持 state 锁把 sub/ 产物里的旧证书换成新证书
// 并重算 b64；任一步失败保留 certPending 未同步状态返回错误。
func (d *daemon) syncCertRenewLocked() error {
	if d.certPending == nil || d.certPending.synced {
		return nil
	}
	oldPEM, newPEM := d.certPending.oldPEM, d.certPending.newPEM
	// 三种形态：整 PEM / jqURI 编码走单趟 Replacer（整段消费，
	// 内含旧行不二次替换）；client JSON 的逐行字符串数组走
	// replaceCertJSONLines 整段换（行数增减时逐行同位替换会
	// 残留旧行或吞掉 END 行，损坏证书）。
	oldStr, newStr := string(oldPEM), string(newPEM)
	var pairs []string
	if oldStr != "" {
		pairs = append(pairs, oldStr, newStr, jqURI(oldStr), jqURI(newStr))
	}
	oldLines := strings.Split(strings.TrimSpace(oldStr), "\n")
	newLines := strings.Split(strings.TrimSpace(newStr), "\n")
	replacer := strings.NewReplacer(pairs...)
	var errs errCollector
	var txtBytes []byte // 与磁盘一致的 txt 字节，同 refreshTempDomainFiles
	for _, fp := range []string{d.subTxtFile(), d.clientConfigFile(), d.subInfoFile()} {
		data, err := os.ReadFile(fp)
		if err != nil {
			errs.addUnlessNotExist(err)
			continue
		}
		if fp == d.subTxtFile() {
			txtBytes = data
		}
		s := replaceCertJSONLines(replacer.Replace(string(data)), oldLines, newLines)
		if s != string(data) {
			if err := writeFileAtomic(fp, []byte(s), 0o600); err != nil {
				errs.add(err)
			} else if fp == d.subTxtFile() {
				txtBytes = []byte(s)
			}
		}
	}
	errs.add(recomputeB64(d.paths, txtBytes))
	if errs.err != nil {
		log.Printf("cert_200 已重签但订阅产物同步失败（下周期重试）：%v", errs.err)
		return errs.err
	}
	d.certPending.synced = true
	return nil
}

// restartSingBoxForCert 同步完成后（锁外）重启 sing-box 使新证书
// 生效；失败保留 certPending，下周期只重试重启不清同步进度。
func (d *daemon) restartSingBoxForCert(certPath string) error {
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
	d.certPending = nil
	os.Remove(d.certPendingFile())
	return nil
}

// 临时隧道域名 watcher：轮询 metrics、域名变化刷新订阅产物。

// ---------- 临时域名 watcher ----------

// validTempDomain 严格形态：单标签小写字母/数字/连字符（cloudflared
// quick tunnel 实际形态如 abc-def-ghi.trycloudflare.com），
// 拒绝多级子域、空标签、连字符开头/结尾、大写与尾随点等伪造形态。
// 原正则 ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.trycloudflare\.com$：
// 标签 1 字符，或 2-63 字符且首尾为小写字母/数字。
func validTempDomain(domain string) bool {
	const suffix = ".trycloudflare.com"
	if len(domain) > 253 || !strings.HasSuffix(domain, suffix) {
		return false
	}
	label := domain[:len(domain)-len(suffix)]
	if label == "" || len(label) > 63 {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if isDigitB(c) || c >= 'a' && c <= 'z' {
			continue
		}
		if c == '-' && i > 0 && i < len(label)-1 {
			continue
		}
		return false
	}
	return true
}

// tempCandidateSpans [A-Za-z0-9-]+\.trycloudflare\.com 全部匹配区间
// （左most：后缀前字符集串取最长；匹配间不重叠）。
func tempCandidateSpans(s string) [][2]int {
	const suffix = ".trycloudflare.com"
	var spans [][2]int
	for from := 0; ; {
		j := strings.Index(s[from:], suffix)
		if j < 0 {
			return spans
		}
		j += from
		start := j
		for start > from && (isAlnumB(s[start-1]) || s[start-1] == '-') {
			start--
		}
		if start == j {
			from = j + 1
			continue
		}
		end := j + len(suffix)
		spans = append(spans, [2]int{start, end})
		from = end
	}
}

func tempDomainCandidates(s string) []string {
	var res []string
	for _, sp := range tempCandidateSpans(s) {
		res = append(res, s[sp[0]:sp[1]])
	}
	return res
}

// replaceTempDomainCandidates 原 ReplaceAllStringFunc 语义
func replaceTempDomainCandidates(s string, f func(string) string) string {
	spans := tempCandidateSpans(s)
	if len(spans) == 0 {
		return s
	}
	var b strings.Builder
	prev := 0
	for _, sp := range spans {
		b.WriteString(s[prev:sp[0]])
		b.WriteString(f(s[sp[0]:sp[1]]))
		prev = sp[1]
	}
	b.WriteString(s[prev:])
	return b.String()
}

func fetchTempDomainFrom(port int) string {
	// 属主精确判定 fail-closed：metrics 口（18083）监听者不是
	// uid=0 的 cloudflared（basename 精确匹配）、或有监听但属主
	// 不明时，不发请求、不采信其返回的域名（冒充者可把订阅/ws
	// 链接指向自己控制的临时域名）。无监听同样返回空，watcher
	// 下周期重试。
	if err := verifyMetricsPortOwner(port); err != nil {
		logPortOwnerReject(err)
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
	for _, cand := range tempDomainCandidates(string(body)) {
		if validTempDomain(cand) {
			return cand
		}
	}
	return ""
}

// readStateFile 现读状态文件全文并 TrimSpace（token/域名/secret
// 每请求/每周期现读，重置立即生效）；path 由 paths 表给出。
func (d *daemon) readStateFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// refreshTempDomain：把 ws 占位符与旧临时域名替换为新域名，状态文件统一
// .argo-domain，并重算 subscription.b64。临时隧道模式 ws/sub 同域名，订阅
// 占位符一并刷；Token 模式订阅为固定域名、无订阅占位符，只刷 ws 链接，
// 旧域名只可能是旧 ws 临时域名，不会碰固定订阅域名。等价原 bash watcher。
func (d *daemon) refreshTempDomain(domain string) error {
	return refreshTempDomainFiles(d.paths, domain)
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
func recomputeB64(p paths, txtBytes []byte) error {
	if txtBytes == nil {
		data, err := os.ReadFile(p.subTxtFile())
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		txtBytes = data
	}
	encoded := base64.StdEncoding.EncodeToString(txtBytes)
	return writeFileAtomic(p.subB64File(), []byte(encoded), 0o600)
}

// refreshTempDomainFiles 共享实现（守护 watcher 与 CLI applyTempDomain 共用）。
// 任一文件写失败都返回错误且不更新 .argo-domain：watcher 下一周期
// 见域名仍不一致会自动重试（替换本身幂等），不再吞错假装刷新成功。
func refreshTempDomainFiles(p paths, domain string) error {
	if !validTempDomain(domain) {
		err := fmt.Errorf("临时域名形态不合法，拒绝刷新：%q", domain)
		log.Printf("Argo 临时域名刷新失败（下周期重试）：%v", err)
		return err
	}
	lock, err := acquireStateLock(p)
	if err != nil {
		log.Printf("Argo 临时域名刷新失败（拿不到状态锁，下周期重试）：%v", err)
		return err
	}
	defer unlockFlock(lock)
	oldB, _ := os.ReadFile(p.argoDomainFile())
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
		return replaceTempDomainCandidates(s, func(cand string) string {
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
	for _, f := range []struct{ rel, path string }{
		{"sub/subscription.txt", p.subTxtFile()},
		{"sub/subscription-info.txt", p.subInfoFile()},
		{"sub/sing-box.json", p.clientConfigFile()},
	} {
		name, path := f.rel, f.path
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
	errs.add(recomputeB64(p, txtBytes))
	if errs.err != nil {
		log.Printf("Argo 临时域名刷新失败（.argo-domain 未更新，下周期重试）：%v", errs.err)
		return errs.err
	}
	if err := writeFileAtomic(p.argoDomainFile(), []byte(domain), 0o644); err != nil {
		log.Printf("Argo 临时域名刷新失败（写 .argo-domain，下周期重试）：%v", err)
		return err
	}
	log.Printf("Argo ws 临时隧道域名已刷新：%s", domain)
	return nil
}
