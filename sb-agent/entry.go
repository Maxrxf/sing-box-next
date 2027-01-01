package main

// CLI 入口：命令判定、CLI 锁、runCLI 分发。

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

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
func runCLI(args []string) int {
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
		a.fastInstall(true)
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
		a.doInstall()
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
		a.customInstall()
	case "generate-config":
		a.checkRoot()
		a.detectOS()
		a.detectArch()
		a.clearStaleArgoFiles()
		a.generateConfig()
		a.startService()
		a.setupArgo()
		a.setupStatsService()
	default:
		a.errf("未知指令：%s，用法：无参数=菜单 | -l 极速 | setup 自定义 | install | generate-config | port-map | update | uninstall | status | -t 流量统计", cmd)
		return 1
	}
	return 0
}
