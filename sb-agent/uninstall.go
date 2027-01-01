package main

// 卸载：停服务并确认进程死亡、恢复 sysctl/防火墙、清 /etc/sing-box。

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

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
	a.clearHoppingRedirect()
	if !a.stopServicesForUninstall() {
		return 1
	}
	if a.isAlpine() {
		for _, svc := range uninstallSvcs {
			if svc.openrc != "" {
				a.openrcRemove(svc.openrc)
			}
		}
	}
	switch a.pkg {
	case "deb":
		if err := exec.Command("apt-get", "remove", "-y", "sing-box").Run(); err != nil {
			a.warnf("apt-get remove sing-box 失败：%v（二进制可能残留，请手动移除）", err)
		}
	case "rpm":
		if exec.Command("dnf", "remove", "-y", "sing-box").Run() != nil {
			if err := exec.Command("yum", "remove", "-y", "sing-box").Run(); err != nil {
				a.warnf("dnf/yum remove sing-box 失败：%v（二进制可能残留，请手动移除）", err)
			}
		}
	default:
		if err := os.Remove(a.binPath); err != nil && !os.IsNotExist(err) {
			a.warnf("移除 sing-box 二进制 %s 失败：%v", a.binPath, err)
		}
	}
	for _, svc := range uninstallSvcs {
		if svc.unit == "" {
			continue
		}
		unitFile := filepath.Join(a.systemdDir, svc.unit+".service")
		if err := os.Remove(unitFile); err != nil && !os.IsNotExist(err) {
			a.warnf("移除 systemd unit 失败 %s：%v", unitFile, err)
		}
	}
	// 完全清除在下方 RemoveAll configDir 一并完成（含旧清单文件）
	if data, err := os.ReadFile("/etc/local.d/sing-box.start"); err == nil && strings.Contains(string(data), "sing-box-manual-autostart") {
		os.Remove("/etc/local.d/sing-box.start")
	}
	a.removeSbShortcut()
	if lookPath("systemctl") {
		cmdOK("systemctl", "daemon-reload")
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
				case "ufw":
					cmdOK("ufw", "delete", "allow", port+"/"+proto)
				case "firewalld":
					cmdOK("firewall-cmd", "--permanent", "--remove-port="+port+"/"+proto)
				}
			}
		}
		if changed {
			os.WriteFile(a.sysctlConf, []byte(strings.Join(lines, "\n")), 0o644)
		}
		cmdOK("sysctl", "-p")
		cmdOK("firewall-cmd", "--reload")
	} else {
		a.warnf("无安装状态记录（旧版本安装）：为避免误伤，未删除 sysctl 优化项与防火墙放行，请手动核对 /etc/sysctl.conf 与防火墙规则")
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
	a.logf("已卸载并完全清除 %s，sysctl 与防火墙放行已恢复（重装为全新凭证和参数）", a.configDir)
	// B2：菜单保留但内存状态重置，旧 token/协议/Argo 不带进下一次安装
	a.resetAppAfterUninstall()
	return 0
}
