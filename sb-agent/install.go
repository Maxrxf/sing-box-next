package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// CLI 入口：命令判定、CLI 锁、runCLI 分发。

func cliMutatingCmd(cmd, statsAction string) bool {
	switch cmd {
	case "menu", "fast", "change", "protocols", "toggle-singbox", "toggle-argo",
		"install", "update", "update-agent", "uninstall", "setup", "generate-config":
		return true
	case "stats":
		return statsAction == "reset"
	}
	return false
}

// peekCLICommand 只看 argv 首词定命令（不 load、不改状态）：runCLI 先据此
// 拿锁，再 parseArgs 在锁内 load/derive，防 parse 前读到旧状态、
// 拿锁后另一进程已改完配置还按旧状态生成。别名映射与 parseArgs 共用。
func peekCLICommand(args []string) (string, string) {
	if len(args) == 0 {
		return "menu", ""
	}
	cmd := args[0]
	switch cmd {
	case "-l":
		cmd = "fast"
	case "-n":
		cmd = "nodes"
	case "-d":
		cmd = "change"
	case "-r":
		cmd = "protocols"
	case "-s":
		cmd = "toggle-singbox"
	case "-a":
		cmd = "toggle-argo"
	case "-t":
		cmd = "stats"
	case "-v":
		cmd = "update"
	case "-u":
		cmd = "uninstall"
	}
	if cmd == "stats" && len(args) > 1 && args[1] == "reset" {
		return cmd, "reset"
	}
	return cmd, ""
}

// cliLockPathIn CLI 锁文件路径：放 /run（a.runDir，SB_RUN_DIR 可改）而非
// configDir——卸载 RemoveAll(configDir) 不再删掉正持有的锁文件、
// 菜单卸载后也不用重锁；文件名带 configDir 哈希区分多实例。
func (a *app) cliLockPathIn(dir string) string {
	abs, err := filepath.Abs(a.configDir)
	if err != nil {
		abs = a.configDir
	}
	sum := sha256.Sum256([]byte(filepath.Clean(abs)))
	return filepath.Join(dir, "sb-cli-"+hex.EncodeToString(sum[:8])+".lock")
}

// acquireCLILock CLI 入口锁：变更类命令全程独占 /run/sb-cli-<哈希>.lock，
// 防两个 sb 同时安装/改参/卸载互相踩。返回 (锁文件, 是否可继续)。
// /run 不可写（非 root/容器无 /run）时回退 os.TempDir：回退锁与 /run 锁
// 互不互斥，但能写 /run 的是 root、回退的多为非 root，其变更操作会被
// checkRoot 挡下，实际并发改配置的窗口不存在。两处都打不开只警告放行，
// 后续 checkRoot 等会给出真正的失败原因。守护的 .sb-agent.lock 是另一把
// 短锁（configDir 内），互不阻塞。
func (a *app) acquireCLILock(cmd, statsAction string) (*os.File, bool) {
	if !cliMutatingCmd(cmd, statsAction) {
		return nil, true
	}
	dirs := []string{a.runDir}
	if tmp := os.TempDir(); tmp != a.runDir {
		dirs = append(dirs, tmp)
	}
	var lastErr error
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		lock, err := tryFlockFile(a.cliLockPathIn(dir), 0)
		if err == nil {
			return lock, true
		}
		if errors.Is(err, syscall.EWOULDBLOCK) {
			a.errf("另一个 sb 正在运行（菜单/安装/改参数），为防并发改坏配置已中止")
			a.fixf("等它结束或退出那个菜单后重跑")
			return nil, false
		}
		lastErr = err // 打不开（/run 不可写等）：试下一个目录回退
	}
	if errors.Is(lastErr, os.ErrPermission) {
		return nil, true // 非 root 看菜单等：静默放行，变更操作自有 checkRoot
	}
	a.warnf("并发锁获取失败，继续执行：%v", lastErr)
	return nil, true
}

// runCLI 入口分发，返回退出码
// runCLI CLI 统一出口：深层 fatalf/genFatal/裸退出点以
// exitError 冒泡到此 recover 转退出码（文案已打印，不补打）；
// 非 exitError 的 panic 原样 re-panic。菜单内 fatal 同样整
// 进程退出、不回菜单，与 v7.29 前 os.Exit 语义一致。
func runCLI(args []string) (code int) {
	defer func() {
		if r := recover(); r != nil {
			if e, ok := r.(exitError); ok {
				code = e.code
				return
			}
			panic(r)
		}
	}()
	a := newApp()
	// 先 peek 命令拿锁、再 parseArgs：load/derive 在锁内刷新状态，
	// 不再 parse 时读旧状态、拿锁后按过期状态生成
	cmd, statsAction := peekCLICommand(args)
	lock, ok := a.acquireCLILock(cmd, statsAction)
	if !ok {
		return 1
	}
	defer unlockFlock(lock)
	cmd, statsAction = a.parseArgs(args)
	a.trimTokenFields()
	switch cmd {
	case "menu":
		a.mainMenu()
	case "fast":
		return a.fastInstall(true)
	case "nodes":
		return a.showNodes()
	case "stats":
		if statsAction == "reset" && !a.confirmStatsReset() {
			return 0
		}
		return a.showStats(statsAction)
	case "change":
		return a.changeParams()
	case "protocols":
		return a.changeProtocols()
	case "toggle-singbox":
		if a.requireInstalled() {
			return a.toggleService("sing-box", "Sing-box")
		}
		return 1
	case "toggle-argo":
		return a.toggleService("argo", "Argo")
	case "install":
		return a.doInstall()
	case "update":
		return a.doUpdate()
	case "update-agent":
		return a.doUpdateAgent()
	case "uninstall":
		return a.doUninstall()
	case "status":
		a.doStatus()
	case "port-map":
		return a.portMapWizard()
	case "setup":
		return a.customInstall()
	case "generate-config":
		a.checkRoot()
		a.detectOS()
		a.detectArch()
		if !a.generateAndStart(false) {
			return a.partialFail("")
		}
	default:
		a.errf("未知指令：%s，用法：无参数=菜单 | -l 极速 | setup 自定义 | install | generate-config | port-map | update | uninstall | status | -t 流量统计", cmd)
		return 1
	}
	return 0
}

// partialFail 子项聚合失败统一收尾：明说未完全成功并返回 1
// （what 为空=改参/generate-config，否则"安装/更新"）。
func (a *app) partialFail(what string) int {
	a.errf("%s未完全成功：部分子项失败（见上方警告），服务/隧道/订阅可能未完全生效", what)
	a.fixf("按上方修复指引处理后重跑 generate-config")
	return 1
}

// 安装/更新流程编排：doInstall 全流程与 sing-box 版本更新。

// doInstall 全流程聚合各子项返回值：任一失败结尾明说未完全成功
// 并返回 1，不再子项只警告、结尾报完成退出 0。
func (a *app) doInstall() int {
	a.checkRoot()
	if a.argo == triUnset {
		a.argo = triTrue
	}
	a.trimTokenFields()
	a.detectOS()
	a.detectArch()
	ok := a.installDeps()
	version := a.getLatestStable()
	if !a.installSingbox(version) {
		a.fatalf("检查网络/磁盘空间后重跑 install", "sing-box v%s 安装失败，已中止（现有配置未改动）", version)
	}
	// 服务定义已存在也刷新（覆盖 deb 包自带/旧版定义）
	ok = a.registerService("sing-box", "sing-box", a.singboxCmd()) && ok
	ok = a.optimizeSystem() && ok
	needGen := false
	if _, err := os.Stat(a.configFile()); err != nil {
		needGen = true
	}
	if a.forceConfig || a.argo.or(false) || a.nodeManual || a.nodeForceAuto {
		needGen = true
	}
	if a.stats.or(false) {
		if data, err := os.ReadFile(a.configFile()); err != nil || !strings.Contains(string(data), `"clash_api"`) {
			needGen = true
		}
	}
	if needGen {
		ok = a.generateConfig() && ok
	} else {
		a.infof("已保留现有配置 %s（想重建可用 generate-config）", a.configFile())
		if err := runCmd(a.binPath, "check", "-c", a.configFile()); err != nil {
			exitNow(1)
		}
		ok = a.clearStaleArgoFiles() && ok
		a.ensureSubscribeToken()
		a.resolveAgentMode()
		a.detectArgoType(strOr(a.protocols, defaultProtocols()))
	}
	a.startService()
	ok = a.setupServices() && ok
	ok = a.installSbShortcut() && ok
	if a.argo.or(false) && a.argoAuth == "" {
		a.println("Argo 临时隧道已默认开启（ws 与订阅靠它对外，域名重启会变、自动刷新）；不想开：重跑 install --argo false，或 sb -a 停、sb -d 关。")
	} else if !a.argo.or(false) {
		a.println("Argo 已关闭（沿用你的设置）；想开：sb -d 选 Argo，或重跑 install --argo true。")
	}
	if a.isAlpine() {
		fmt.Fprint(a.out, a.alpineNote())
	}
	if a.showNodes() != 0 {
		ok = false
	}
	if !ok {
		return a.partialFail("安装")
	}
	a.logf("完成！客户端信息：%s/sub/subscription-info.txt（之后用 sb 进菜单，sb -n 看节点与订阅链接）", a.configDir)
	return 0
}

func (a *app) doUpdate() int {
	a.checkRoot()
	a.detectOS()
	a.detectArch()
	stable := a.getLatestStable()
	latest := a.getLatestAny()
	if latest == "" {
		latest = stable
	}
	installed := a.installedVersion()
	updated := false
	bak := ""
	keepBak := false
	defer func() {
		if bak != "" && !keepBak {
			os.Remove(bak)
		}
	}()
	restoreBak := func(msg string) {
		if bak == "" {
			return
		}
		if err := os.Rename(bak, a.binPath); err != nil {
			keepBak = true
			a.errf("恢复失败：%v；备份 %s，手动 mv 回 %s", err, bak, a.binPath)
			return
		}
		syncDir(filepath.Dir(a.binPath))
		bak = ""
		a.warnf(msg, strOr(installed, "未知"))
	}
	if installed != "" && versionCompare(installed, latest) >= 0 {
		a.logf("当前 sing-box v%s 无需更新（最新 v%s）", installed, latest)
	} else {
		if _, err := os.Stat(a.binPath); err == nil {
			bak = atomicTmpPath(a.binPath + ".bak")
			if err := copyFileAtomicSys(a.binPath, bak, 0o755); err != nil {
				bak = ""
				a.warnf("更新前二进制备份失败，本次更新无回退保障")
			}
		}
		kind := "稳定版"
		if strings.Contains(latest, "-") {
			kind = "预发布版"
		}
		a.infof("尝试更新 sing-box 到最新%s v%s（当前 %s，最新稳定版 v%s）", kind, latest, strOr(installed, "未安装"), stable)
		if a.installSingbox(latest) {
			updated = true
		} else if latest != stable && a.installSingbox(stable) {
			updated = true
			a.logf("已回退到 sing-box 稳定版 v%s", a.installedVersion())
		} else {
			restoreBak("已恢复更新前的二进制 v%s")
			a.errf("sing-box 更新失败")
			a.fixf("检查网络后重跑 sb -v")
			return 1
		}
		if updated {
			a.logf("sing-box 已更新到 v%s", a.installedVersion())
			// 新版先过现有配置 check，旧进程仍跑旧 inode，零停机发现不兼容
			if _, err := os.Stat(a.configFile()); err == nil {
				if out, okc := a.checkConfig(a.configFile()); !okc {
					a.printCheckOut(out, true)
					restoreBak("新版与现有配置不兼容，已恢复更新前的二进制 v%s")
					return 1
				}
			}
		}
	}
	// cloudflared 同步更新（digest 等值跳过不重启隧道）
	cfChanged, cfOK := false, true
	if _, err := os.Stat(a.lastArgsFile()); err == nil {
		a.loadLastArgs()
		a.ensureSubscribeToken()
		a.resolveAgentMode()
		a.detectArgoType(strOr(a.protocols, defaultProtocols()))
		cfChanged, cfOK = a.updateCloudflared()
	}
	if !updated && !cfChanged {
		if !a.installSbShortcut() || !cfOK {
			return 1
		}
		return 0 // 无变化不重启，临时隧道域名不白变
	}
	ok := cfOK
	if lookPath("systemctl") && !a.isAlpine() && !cmdOK("systemctl", "daemon-reload") {
		a.warnf("systemctl daemon-reload 失败，新定义可能未被 systemd 读到")
		ok = false
	}
	if updated {
		if started, code := a.tryStartSingBox(); !started {
			a.printStartFailure(code)
			restoreBak("新版启动失败，已恢复更新前的二进制 v%s")
			a.tryStartSingBox()
			return 1
		}
	}
	if _, err := os.Stat(a.lastArgsFile()); err == nil {
		ok = a.setupServices() && ok
		if a.stats.or(false) {
			if data, err := os.ReadFile(a.configFile()); err != nil || !strings.Contains(string(data), `"clash_api"`) {
				a.warnf("当前配置还没有流量统计段，重跑一次 generate-config 即可开启（凭证不变）")
				ok = false
			}
		}
	}
	ok = a.installSbShortcut() && ok
	if !ok {
		keepBak = bak != "" // 部分失败保留备份供手动回退
		if keepBak {
			a.warnf("更新前二进制备份保留在 %s", bak)
		}
		return a.partialFail("更新")
	}
	return 0
}

// uninstallSvcs 卸载要停的服务：openrc key 与 systemd unit 同表
// （含旧版遗留名），两条路径共用同一验死逻辑。

// 卸载：停服务并确认进程死亡、恢复 sysctl/防火墙、清 /etc/sing-box。

var uninstallSvcs = []struct{ openrc, unit string }{
	{"argo-ws-temp-watch", "argo-ws-temp-watch"},
	{"argo-sub-temp-watch", "argo-sub-temp-watch"},
	{"argo", "argo"},
	{"argo-ws", "argo-ws"},
	{"argo-subscribe", "argo-subscribe"},
	{"subscribe", "sing-box-subscribe"},
	{"stats", "sing-box-stats"},
	{"agent", "sing-box-agent"},
	{"sing-box", "sing-box"},
	{"", "argo-temp-watch"}, // 仅 systemd 旧名
}

// waitConfigProcessesDead 统一验死：/proc 里不再有指向本 configDir 的
// sing-box/cloudflared/sb-agent 进程（最多等约 5 秒）。systemd 与
// OpenRC 停完都走这里，防停命令报成功但进程被 supervisor 拉起/孤儿残留
// 时就删配置、二进制被占或凭证文件被进程重写。
func (a *app) waitConfigProcessesDead() bool {
	for i := 0; i < 50; i++ {
		if len(a.configDirProcesses()) == 0 {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return len(a.configDirProcesses()) == 0
}

// stopServicesForUninstall 停全部服务并验死；任一 stop 失败且进程仍活
// 返回 false 中止卸载（不删配置、不宣称清除）。
func (a *app) stopServicesForUninstall() bool {
	if a.isAlpine() {
		for _, svc := range uninstallSvcs {
			if svc.openrc == "" {
				continue
			}
			a.manualStop(svc.openrc, svc.openrc)
			if a.manualRunning(svc.openrc) || a.pidfileRunning(svc.openrc) {
				a.errf("卸载中止：%s 停止失败、进程仍存活（pid %s），配置未删除", openrcSvcName(svc.openrc), a.manualPID(svc.openrc))
				a.fixf("手动 rc-service %s stop 并确认进程已死后重跑卸载", openrcSvcName(svc.openrc))
				return false
			}
		}
	} else if lookPath("systemctl") {
		for _, svc := range uninstallSvcs {
			unit := svc.unit
			if unit == "" {
				continue
			}
			_, statErr := os.Stat(filepath.Join(a.systemdDir, unit+".service"))
			if statErr != nil && !a.serviceActive(unit) {
				continue // 没装过这个 unit
			}
			if !cmdOK("systemctl", "stop", unit) && a.serviceActive(unit) {
				a.errf("卸载中止：systemctl stop %s 失败且服务仍在运行，配置未删除", unit)
				a.fixf("手动 systemctl stop %s 并确认进程已死后重跑卸载", unit)
				return false
			}
			for i := 0; i < 50 && a.serviceActive(unit); i++ {
				if i == 20 {
					cmdOK("systemctl", "kill", "-s", "SIGKILL", unit)
				}
				time.Sleep(100 * time.Millisecond)
			}
			if a.serviceActive(unit) {
				a.errf("卸载中止：%s 停止后仍在运行，配置未删除", unit)
				a.fixf("手动 systemctl kill %s 确认进程已死后重跑卸载", unit)
				return false
			}
			cmdOK("systemctl", "disable", unit)
		}
	}
	if !a.waitConfigProcessesDead() {
		a.errf("卸载中止：仍有指向 %s 的进程存活（pid %v），配置未删除", a.configDir, a.configDirProcesses())
		a.fixf("手动 kill 上述进程并确认已死后重跑卸载")
		return false
	}
	return true
}

// doUninstall 返回退出码：0=已卸载或用户取消，1=停服务/删除失败中止
// （失败时不宣称已清除，配置保留可重试）。
func (a *app) doUninstall() int {
	a.checkRoot()
	a.detectOS()
	a.dangerf("卸载将停止全部服务并完全清除 %s（配置、凭证、订阅 token、流量统计、证书），恢复 sysctl/防火墙；重装为全新凭证，旧节点与订阅链接全部失效，不可恢复", a.configDir)
	ans, _ := a.readLine("确认卸载 sing-box？[y/N] ")
	if ans != "y" && ans != "Y" {
		a.infof("已取消")
		return 0 // 菜单里取消回菜单，不整进程退出；CLI sb -u 取消同样返回 0
	}
	// residual 收集删不掉/验仍在的残留，结尾如实报告并返回 1，
	// 不恒报完全清除。
	var residual []string
	resid := func(format string, args ...any) {
		residual = append(residual, fmt.Sprintf(format, args...))
	}
	if !a.clearHoppingRedirect() {
		resid("hy2 端口跳跃 nat 规则可能残留")
	}
	if !a.stopServicesForUninstall() {
		return 1
	}
	if a.isAlpine() {
		for _, svc := range uninstallSvcs {
			if svc.openrc != "" && !a.openrcRemove(svc.openrc) {
				resid("OpenRC 服务 %s 未完全移除", openrcSvcName(svc.openrc))
			}
		}
	}
	switch a.pkg {
	case "deb":
		if err := runCmd("apt-get", "purge", "-y", "sing-box"); err != nil {
			a.warnf("apt-get purge sing-box 失败：%v", err)
		}
	case "rpm":
		if runCmd("dnf", "remove", "-y", "sing-box") != nil {
			if err := runCmd("yum", "remove", "-y", "sing-box"); err != nil {
				a.warnf("dnf/yum remove sing-box 失败：%v", err)
			}
		}
	}
	// binPath 副本（deb/rpm 从 /usr/bin 拷贝、tar 直装）所有分支
	// 都删；删净与否结尾统一验残留（含包内 /usr/bin/sing-box）。
	os.Remove(a.binPath)
	unitRemoved := false
	for _, svc := range uninstallSvcs {
		if svc.unit == "" {
			continue
		}
		unitFile := filepath.Join(a.systemdDir, svc.unit+".service")
		if _, err := os.Stat(unitFile); err == nil {
			unitRemoved = true
		}
		if err := os.Remove(unitFile); err != nil && !os.IsNotExist(err) {
			resid("systemd unit %s 删除失败：%v", unitFile, err)
		}
	}
	// 完全清除在下方 RemoveAll configDir 一并完成（含旧清单文件）
	if data, err := os.ReadFile("/etc/local.d/sing-box.start"); err == nil && strings.Contains(string(data), "sing-box-manual-autostart") {
		if err := os.Remove("/etc/local.d/sing-box.start"); err != nil {
			resid("/etc/local.d/sing-box.start 删除失败：%v", err)
		}
	}
	a.removeSbShortcut()
	if target, err := os.Readlink(a.sbPath); err == nil {
		if strings.HasPrefix(target, a.configDir+"/") {
			resid("sb 快捷方式 %s 残留", a.sbPath)
		}
	} else if agentVersionOf(a.sbPath) != "" {
		resid("sb 快捷方式 %s 残留", a.sbPath)
	}
	if unitRemoved && lookPath("systemctl") && !cmdOK("systemctl", "daemon-reload") {
		resid("systemctl daemon-reload 失败，systemd 可能仍记得已删 unit")
	}
	if err := os.RemoveAll(filepath.Join(a.systemdDir, "sing-box.service.d")); err != nil {
		a.errf("卸载中止：删除 %s 失败：%v，配置未清除", filepath.Join(a.systemdDir, "sing-box.service.d"), err)
		a.fixf("手动删除该目录后重跑卸载")
		return 1
	}
	// 删服务定义后进程可能被 supervisor 拉起：删配置前再验一次死
	if !a.waitConfigProcessesDead() {
		a.errf("卸载中止：服务定义删除后仍有指向 %s 的进程存活（pid %v），配置未清除", a.configDir, a.configDirProcesses())
		a.fixf("手动 kill 上述进程并确认已死后重跑卸载")
		return 1
	}
	stateF := a.installStateFile()
	fwReload, fwOffline := false, false
	if data, err := os.ReadFile(stateF); err == nil {
		sysctlContent, _ := os.ReadFile(a.sysctlConf)
		lines := strings.Split(string(sysctlContent), "\n")
		changed := false
		for _, line := range strings.Split(string(data), "\n") {
			parts := strings.Split(line, "|")
			if len(parts) < 4 {
				continue
			}
			switch parts[0] {
			case "sysctl":
				key, existed, orig := parts[1], parts[2], parts[3]
				optVal := ""
				for _, kv := range sysctlPairs {
					if kv.key == key {
						optVal = kv.val
					}
				}
				if existed == "1" && orig == optVal {
					continue
				}
				if optVal != "" {
					re := regexp.MustCompile(`^\s*` + regexp.QuoteMeta(key) + `=` + regexp.QuoteMeta(optVal) + `$`)
					var kept []string
					for _, l := range lines {
						if re.MatchString(l) {
							changed = true
							continue
						}
						kept = append(kept, l)
					}
					lines = kept
				}
			case "fw":
				if len(parts) < 5 || parts[4] == "1" {
					continue
				}
				backend, proto, port := parts[1], parts[2], parts[3]
				switch backend {
				case "iptables", "ip6tables":
					cmdOK(backend, "-D", "INPUT", "-p", proto, "--dport", port, "-j", "ACCEPT")
					for i := 0; i < 10 && fwRuleExists(backend, proto, port); i++ {
						if !cmdOK(backend, "-D", "INPUT", "-p", proto, "--dport", port, "-j", "ACCEPT") {
							break
						}
					}
					if fwRuleExists(backend, proto, port) {
						resid("%s 放行规则 %s/%s 残留", backend, port, proto)
					}
					// 同步删持久化文件自有行，重启不复活（只删自有行）
					if !stripPersistedFW(proto, port) {
						resid("防火墙持久化文件中的 %s/%s 放行行删除失败", port, proto)
					}
				case "ufw":
					cmdOK("ufw", "delete", "allow", port+"/"+proto)
					if fwRuleExists("ufw", proto, port) ||
						ufwPrefixRuleExists(cmdOut("ufw", "status"), port+"/"+proto+" (v6)") {
						resid("ufw 放行规则 %s/%s 残留", port, proto)
					}
				case "firewalld":
					if !lookPath("firewall-cmd") {
						// 后端已不存在（旧状态记录残留/包已卸）：
						// 无运行时规则可残留，不 reload、不误报；
						// 配置目录仍在才如实报永久规则可能复活。
						if _, err := os.Stat(fwFirewalldDir); err == nil {
							resid("firewalld 配置目录 %s 仍在但无 firewall-cmd，永久放行规则 %s/%s 可能残留", fwFirewalldDir, port, proto)
						}
						break
					}
					cmdOK("firewall-cmd", "--permanent", "--remove-port="+port+"/"+proto)
					if fwRuleExists("firewalld", proto, port) {
						resid("firewalld 放行规则 %s/%s 残留", port, proto)
					}
					if firewalldRunning() {
						fwReload = true
					} else {
						// 未运行时 --permanent 删改/查询均不可靠，
						// 永久规则可能在下次启动时复活，如实报。
						fwOffline = true
					}
				}
			}
		}
		if changed {
			if err := writeFileAtomicSys(a.sysctlConf, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
				resid("sysctl 恢复写回失败 %s：%v", a.sysctlConf, err)
			}
		}
		cmdOK("sysctl", "-p")
		if fwOffline {
			resid("firewalld 未运行，永久放行规则未能核对删除，启动后可能复活")
		}
		if fwReload && !cmdOK("firewall-cmd", "--reload") {
			resid("firewalld reload 失败，运行时放行可能残留")
		}
	} else {
		resid("无安装状态记录（旧版本安装），为避免误伤未恢复 sysctl 优化项与防火墙放行，请手动核对 /etc/sysctl.conf 与防火墙规则")
	}
	// 自有标记的 hopping 持久化行无状态记录也清（重启不复活）
	if !stripPersistedFW("", "") {
		resid("防火墙持久化文件中的 hy2 端口跳跃行删除失败")
	}
	if err := os.RemoveAll(a.configDir); err != nil {
		a.errf("卸载未完成：删除 %s 失败：%v，未宣称清除（残留文件仍在）", a.configDir, err)
		a.fixf("手动 rm -rf %s 后确认，或修好权限后重跑卸载", a.configDir)
		return 1
	}
	if _, err := os.Stat(a.configDir); err == nil {
		a.errf("卸载未完成：%s 删除后仍存在，未宣称清除", a.configDir)
		return 1
	}
	if _, err := os.Stat(a.binPath); err == nil {
		resid("sing-box 二进制 %s 残留", a.binPath)
	}
	if (a.pkg == "deb" || a.pkg == "rpm") && a.binPath != "/usr/bin/sing-box" {
		if _, err := os.Stat("/usr/bin/sing-box"); err == nil {
			resid("包内二进制 /usr/bin/sing-box 残留")
		}
	}
	// B2：菜单保留但内存状态重置，旧 token/协议/Argo 不带进下一次安装
	a.resetAppAfterUninstall()
	if len(residual) > 0 {
		a.errf("卸载未完全清除：%s 已删除，但有残留：%s", a.configDir, strings.Join(residual, "；"))
		a.fixf("手动处理上述残留后确认；重装为全新凭证和参数")
		return 1
	}
	a.logf("已卸载并完全清除 %s，sysctl 与防火墙放行已恢复（重装为全新凭证和参数）", a.configDir)
	return 0
}
