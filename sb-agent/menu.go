package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// 主菜单：状态行（协议数/隧道域名/流量/版本）与菜单分发。

func isTTY(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// menuStatusLine 主菜单顶部一行状态：协议数 | 隧道域名 | 累计流量 | 版本
func (a *app) menuStatusLine(sbVer string) string {
	protoCount := 0
	if data, err := os.ReadFile(a.configFile()); err == nil {
		var cfg struct {
			Inbounds []json.RawMessage `json:"inbounds"`
		}
		if json.Unmarshal(data, &cfg) == nil {
			protoCount = len(cfg.Inbounds)
		}
	}
	domain := "无隧道"
	if b, err := os.ReadFile(a.argoDomainFile()); err == nil && strings.TrimSpace(string(b)) != "" {
		domain = strings.TrimSpace(string(b))
	}
	traffic := "流量 -"
	if data, err := os.ReadFile(a.statsStateFile()); err == nil {
		var state statsState
		if json.Unmarshal(data, &state) == nil {
			traffic = "累计 " + fmtBytes(float64(state.OffsetUp+state.LastUp+state.OffsetDown+state.LastDown))
		}
	}
	ver := "sing-box 未装"
	if sbVer != "" {
		ver = "sing-box v" + sbVer
	}
	return fmt.Sprintf(" 状态: %d 协议 | %s | %s | %s / %s", protoCount, domain, traffic, ver, agentVersion)
}

// ---------- 菜单状态轻量判定（减少每轮 fork）----------
// 静态系统信息进程内只探一次；sing-box 版本按二进制 mtime/size 缓存
// （菜单内更新/重装换了二进制会自动失效）；运行状态先看 pidfile、
// 再扫 /proc（exe 名 + exe/cmdline 属 configDir），都不 fork，
// /proc 不可用时才退回 serviceActive 的 systemctl/rc-service。

type menuStaticInfo struct{ osPretty, kernel, arch, virt string }

var menuStatic *menuStaticInfo

// osReleasePretty (?m)^PRETTY_NAME="([^"]+)" 捕获（[^"] 含换行）；
// 无匹配返回 ""（捕获非空，故可区分）。
func osReleasePretty(data []byte) string {
	s := string(data)
	const prefix = `PRETTY_NAME="`
	for from := 0; from <= len(s); {
		if strings.HasPrefix(s[from:], prefix) {
			start := from + len(prefix)
			if k := strings.IndexByte(s[start:], '"'); k > 0 {
				return s[start : start+k]
			}
		}
		i := strings.IndexByte(s[from:], '\n')
		if i < 0 {
			return ""
		}
		from += i + 1
	}
	return ""
}

func menuStaticInfoCached() menuStaticInfo {
	if menuStatic != nil {
		return *menuStatic
	}
	info := menuStaticInfo{
		osPretty: strings.TrimSpace(cmdOut("uname", "-s")),
		kernel:   strings.TrimSpace(cmdOut("uname", "-r")),
		arch:     strings.TrimSpace(cmdOut("uname", "-m")),
		virt:     strings.TrimSpace(cmdOut("systemd-detect-virt")),
	}
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		if v := osReleasePretty(data); v != "" {
			info.osPretty = v
		}
	}
	if info.virt == "" {
		info.virt = "未知"
	}
	menuStatic = &info
	return info
}

var menuVerCache struct {
	path string
	mod  time.Time
	size int64
	ver  string
}

func (a *app) menuInstalledVersion() string {
	st, err := os.Stat(a.binPath)
	if err != nil {
		return ""
	}
	if menuVerCache.path == a.binPath && menuVerCache.mod.Equal(st.ModTime()) && menuVerCache.size == st.Size() {
		return menuVerCache.ver
	}
	ver := a.installedVersion()
	menuVerCache.path, menuVerCache.mod, menuVerCache.size, menuVerCache.ver = a.binPath, st.ModTime(), st.Size(), ver
	return ver
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func procCmdline(pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return ""
	}
	return strings.ReplaceAll(string(b), "\x00", " ")
}

// procOurs 进程是否属本 configDir：exe 在 configDir 下
// （cloudflared/sb-agent；临时隧道 argv 不含 configDir，只认 exe
// 否则菜单恒显未运行、卸载验死漏孤儿）或 cmdline 指向 configDir
// （sing-box -c <configDir>/conf/config.json，exe 在系统路径）。
func (a *app) procOurs(pid int, exe string) bool {
	if strings.HasPrefix(strings.TrimSuffix(exe, " (deleted)"), a.configDir+"/") {
		return true
	}
	cmd := procCmdline(pid)
	return strings.Contains(cmd, a.configDir+"/") || strings.Contains(cmd, a.configDir+" ")
}

// configDirProcesses 扫 /proc 找 exe 为 sing-box/cloudflared/sb-agent 且
// 属本 configDir 的进程（排除自身）。卸载验死与菜单运行判定共用，
// 不 fork。/proc 不可读返回 nil（调用方靠服务管理器判定兜底）。
func (a *app) configDirProcesses() []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		if err != nil {
			continue
		}
		switch strings.TrimSuffix(filepath.Base(exe), " (deleted)") {
		case "sing-box", "cloudflared", "sb-agent":
		default:
			continue
		}
		if a.procOurs(pid, exe) {
			pids = append(pids, pid)
		}
	}
	return pids
}

// pidfileRunning OpenRC pidfile 判定：pid 活、exe 属本服务且进程
// 属本 configDir 才算运行（防 pid 复用/多实例误判）。
func (a *app) pidfileRunning(name string) bool {
	pidStr := a.manualPID(name)
	pid, err := strconv.Atoi(pidStr)
	if err != nil || !pidAlive(pid) {
		return false
	}
	if exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil {
		switch strings.TrimSuffix(filepath.Base(exe), " (deleted)") {
		case "sing-box", "cloudflared", "sb-agent":
		default:
			return false // pid 已被无关进程复用，pidfile 过期
		}
		if a.procOurs(pid, exe) {
			return true
		}
	}
	cmd := procCmdline(pid)
	return strings.Contains(cmd, a.configDir) || strings.Contains(cmd, openrcSvcName(name))
}

// menuServiceRunning 菜单显示用轻量判定（启停操作仍走 serviceActive 权威判定）。
func (a *app) menuServiceRunning(name string) bool {
	if a.pidfileRunning(name) || (name == "argo" && a.pidfileRunning("argo-ws")) {
		return true
	}
	if _, err := os.Stat("/proc/self"); err == nil {
		// /proc 可用：扫不到就是没运行（systemd/OpenRC 进程都在 /proc 里）
		for _, pid := range a.configDirProcesses() {
			exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
			switch name {
			case "sing-box":
				if strings.TrimSuffix(filepath.Base(exe), " (deleted)") == "sing-box" {
					return true
				}
			case "argo", "argo-ws":
				if strings.TrimSuffix(filepath.Base(exe), " (deleted)") == "cloudflared" {
					return true
				}
			}
		}
		if os.Geteuid() == 0 {
			return false
		}
		// 非 root 读不到 root 服务进程的 /proc/exe，扫不到不算数，退回权威判定
	}
	return a.serviceActive(name)
}

func (a *app) mainMenu() {
	for {
		if isTTY(os.Stdout) {
			fmt.Fprint(a.out, "\033[H\033[2J")
		}
		static := menuStaticInfoCached()
		sbVer := a.menuInstalledVersion()
		sbState := "未安装"
		if a.isInstalled() {
			if a.menuServiceRunning("sing-box") {
				sbState = "运行中"
			} else {
				sbState = "已安装，未运行"
			}
		}
		argoState := "未配置"
		if a.menuServiceRunning("argo") {
			argoState = "运行中"
		} else if _, err := os.Stat(filepath.Join(a.systemdDir, "argo.service")); err == nil || a.serviceConfigured("argo") || a.serviceConfigured("argo-ws") {
			argoState = "已配置，未运行"
		}
		a.println("======================================================================================================================")
		a.println("")
		a.printf(" 版本: %s（七协议）\n", scriptVersion)
		a.println(a.menuStatusLine(sbVer))
		a.println(" 系统信息:")
		a.printf("\t 操作系统: %s\n", static.osPretty)
		a.printf("\t 内核: %s\n", static.kernel)
		a.printf("\t 处理器架构: %s\n", static.arch)
		a.printf("\t 虚拟化: %s\n", static.virt)
		verSuffix := ""
		if sbVer != "" {
			verSuffix = "（v" + sbVer + "）"
		}
		a.printf("\t Sing-box: %s%s\n", sbState, verSuffix)
		a.printf("\t Argo: %s\n", argoState)
		a.println("")
		a.println("======================================================================================================================")
		a.println("")
		a.hint(" 1. 极速安装（全选七协议 + CF443系端口 + Argo 临时隧道）(sb -l) ")
		a.hint(" 2. 自定义安装（分步向导） ")
		a.hint(" 3. 查看节点信息 (sb -n) ")
		a.hint(" 4. 修改参数 (sb -d) ")
		a.hint(" 5. 增加 / 删除协议 (sb -r) ")
		a.hint(" 6. 停止 / 启动 Sing-box (sb -s) ")
		a.hint(" 7. 停止 / 启动 Argo (sb -a) ")
		a.hint(" 8. 更新 Sing-box（尝试最新版含预发布，失败回退稳定版）(sb -v) ")
		a.hint(" 9. 流量统计 (sb -t) ")
		a.hint(" 10. 卸载 (sb -u) ")
		a.hint(" 0. 退出 ")
		var choice string
		for {
			c, ok := a.readLine("\n 请选择: ")
			if !ok {
				a.println("")
				return
			}
			if n, err := strconv.Atoi(c); err == nil && n >= 0 && n <= 10 {
				choice = c
				break
			}
			a.noteInputError("请输入正确数字 [0-10]")
		}
		switch choice {
		case "1":
			a.fastInstall(false)
		case "2":
			a.customInstall()
		case "3":
			a.showNodes()
		case "4":
			a.changeParams()
		case "5":
			a.changeProtocols()
		case "6":
			if a.requireInstalled() {
				a.toggleService("sing-box", "Sing-box")
			}
		case "7":
			a.toggleService("argo", "Argo")
		case "8":
			a.doUpdate()
		case "9":
			a.showStats("")
		case "10":
			a.doUninstall() // CLI 锁在 /run，不随 configDir 删除，无需重锁
		case "0":
			return
		}
		a.inputErrs = 0
		a.println("")
		if isTTY(os.Stdin) {
			if _, ok := a.readLine("按回车返回菜单..."); !ok {
				return
			}
		}
	}
}
