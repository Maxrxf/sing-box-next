package main

// 安装状态记录：sysctl/防火墙原值记录与系统优化，卸载据此恢复。

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// ---------- 安装状态记录 ----------
var sysctlPairs = []struct{ key, val string }{
	{"net.core.default_qdisc", "fq"}, {"net.ipv4.tcp_congestion_control", "bbr"},
	{"net.ipv4.tcp_fastopen", "3"}, {"net.core.rmem_max", "16777216"},
	{"net.core.wmem_max", "16777216"}, {"fs.file-max", "1000000"},
}

// sysctlKeyRes/sysctlPairRes 与 sysctlPairs 一一对应，包级预编译：
// recordSysctlState/optimizeSystem 循环内不再逐项 MustCompile。
var (
	sysctlKeyRes = func() []*regexp.Regexp {
		res := make([]*regexp.Regexp, len(sysctlPairs))
		for i, kv := range sysctlPairs {
			res[i] = regexp.MustCompile(`^\s*` + regexp.QuoteMeta(kv.key) + `=`)
		}
		return res
	}()
	sysctlPairRes = func() []*regexp.Regexp {
		res := make([]*regexp.Regexp, len(sysctlPairs))
		for i, kv := range sysctlPairs {
			res[i] = regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(kv.key) + `=` + regexp.QuoteMeta(kv.val) + `$`)
		}
		return res
	}()
)

func (a *app) installStateFile() string { return filepath.Join(a.configDir, ".install-state") }
func (a *app) stateRecorded(prefix string) bool {
	data, err := os.ReadFile(a.installStateFile())
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}
func (a *app) stateAppend(line string) {
	a.ensureDirs()
	f, err := os.OpenFile(a.installStateFile(), os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		a.warnf("安装状态记录写入失败（%s）：%v，卸载时可能无法精确恢复 sysctl/防火墙", a.installStateFile(), err)
		return
	}
	if _, err := fmt.Fprintln(f, line); err != nil {
		a.warnf("安装状态记录写入失败（%s）：%v，卸载时可能无法精确恢复 sysctl/防火墙", a.installStateFile(), err)
	}
	f.Close()
	os.Chmod(a.installStateFile(), 0o600)
}
func (a *app) recordSysctlState() {
	if a.stateRecorded("sysctl|") {
		return
	}
	data, _ := os.ReadFile(a.sysctlConf)
	lines := strings.Split(string(data), "\n")
	for i, kv := range sysctlPairs {
		key := kv.key
		val, found := "", false
		for _, line := range lines {
			if sysctlKeyRes[i].MatchString(line) {
				val = strings.Join(strings.Fields(strings.SplitN(line, "=", 2)[1]), "")
				found = true
			}
		}
		if found {
			a.stateAppend(fmt.Sprintf("sysctl|%s|1|%s", key, val))
		} else {
			a.stateAppend(fmt.Sprintf("sysctl|%s|0|", key))
		}
	}
}
func fwRuleExists(backend, proto, port string) bool {
	switch backend {
	case "iptables", "ip6tables":
		return lookPath(backend) && cmdOK(backend, "-C", "INPUT", "-p", proto, "--dport", port, "-j", "ACCEPT")
	case "ufw":
		if !lookPath("ufw") {
			return false
		}
		return regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(port) + `/` + proto + `\s+ALLOW`).MatchString(cmdOut("ufw", "status"))
	case "firewalld":
		return lookPath("firewall-cmd") && cmdOK("firewall-cmd", "--permanent", "--query-port="+port+"/"+proto)
	}
	return false
}
func (a *app) recordFWState(proto, port string) {
	for _, backend := range []string{"iptables", "ip6tables", "ufw", "firewalld"} {
		if a.stateRecorded(fmt.Sprintf("fw|%s|%s|%s|", backend, proto, port)) {
			continue
		}
		existed := 0
		if fwRuleExists(backend, proto, port) {
			existed = 1
		}
		a.stateAppend(fmt.Sprintf("fw|%s|%s|%s|%d", backend, proto, port, existed))
	}
}

func (a *app) optimizeSystem() {
	a.infof("优化系统：BBR + 文件上限...")
	a.recordSysctlState()
	data, _ := os.ReadFile(a.sysctlConf)
	content := string(data)
	if !strings.Contains(content, "net.core.default_qdisc=fq") {
		var add strings.Builder
		for i, kv := range sysctlPairs {
			if !sysctlPairRes[i].MatchString(content) {
				fmt.Fprintf(&add, "%s=%s\n", kv.key, kv.val)
			}
		}
		if f, err := os.OpenFile(a.sysctlConf, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o644); err == nil {
			if _, err := f.WriteString(add.String()); err != nil {
				a.warnf("写入 %s 失败：%v，BBR 等优化项可能未生效", a.sysctlConf, err)
			}
			f.Close()
		} else {
			a.warnf("打开 %s 失败：%v，BBR 等优化项未写入", a.sysctlConf, err)
		}
	}
	cmdOK("sysctl", "-p")
	if !a.isAlpine() {
		dir := filepath.Join(a.systemdDir, "sing-box.service.d")
		if err := writeFileAtomicSys(filepath.Join(dir, "limits.conf"), []byte("[Service]\nLimitNOFILE=1000000\nLimitNPROC=100000\n"), 0o644); err != nil {
			a.warnf("写入 systemd limits drop-in 失败：%v，文件上限可能不生效", err)
		}
	}
	if strings.Contains(cmdOut("sysctl", "net.ipv4.tcp_congestion_control"), "bbr") {
		a.logf("BBR 已启用")
	} else {
		a.warnf("BBR 未生效（可能 VPS 内核不支持，不影响 sing-box 运行）")
	}
}
