package main

// 防火墙：协议端口放行、hy2 端口跳跃 REDIRECT。

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// ---------- 防火墙 ----------
// addIptablesRule 给单个后端（iptables/ip6tables）加放行规则，
// 返回是否已放行（已有规则也算成功）；失败由调用方上报。
func addIptablesRule(backend, proto, dport string) bool {
	if !lookPath(backend) {
		return false
	}
	if cmdOK(backend, "-C", "INPUT", "-p", proto, "--dport", dport, "-j", "ACCEPT") {
		return true
	}
	line := ""
	for _, l := range strings.Split(cmdOut(backend, "-L", "INPUT", "--line-numbers", "-n"), "\n") {
		if strings.Contains(l, "REJECT") || strings.Contains(l, "DROP") {
			fields := strings.Fields(l)
			if len(fields) > 0 {
				line = fields[0]
			}
			break
		}
	}
	if line != "" && cmdOK(backend, "-I", "INPUT", line, "-p", proto, "--dport", dport, "-j", "ACCEPT") {
		return true
	}
	return cmdOK(backend, "-A", "INPUT", "-p", proto, "--dport", dport, "-j", "ACCEPT")
}
func (a *app) openFirewall(port, proto string) {
	a.recordFWState(proto, port)
	fwOK := false
	if lookPath("ufw") && strings.Contains(cmdOut("ufw", "status"), "Status: active") {
		if cmdOK("ufw", "allow", port+"/"+proto) {
			a.infof("ufw 已放行 %s/%s", port, proto)
			fwOK = true
		} else {
			a.warnf("ufw 放行 %s/%s 失败，改走 iptables/ip6tables 直插", port, proto)
		}
	} else if lookPath("firewall-cmd") && strings.Contains(cmdOut("firewall-cmd", "--state"), "running") {
		if cmdOK("firewall-cmd", "--permanent", "--add-port="+port+"/"+proto) && cmdOK("firewall-cmd", "--reload") {
			a.infof("firewalld 已放行 %s/%s", port, proto)
			fwOK = true
		} else {
			a.warnf("firewalld 放行 %s/%s 失败（add-port/reload 任一失败），改走 iptables/ip6tables 直插", port, proto)
		}
	} else {
		a.infof("未检测到启用中的防火墙，尝试 iptables/ip6tables 直插")
	}
	// iptables 与 ip6tables 同步放行（v6 入站不漏），逐后端查结果
	v4 := addIptablesRule("iptables", proto, port)
	v6 := addIptablesRule("ip6tables", proto, port)
	if lookPath("iptables") && !v4 {
		a.warnf("iptables 放行 %s/%s 失败，IPv4 入站可能被拦（手动：iptables -I INPUT -p %s --dport %s -j ACCEPT）", port, proto, proto, port)
	}
	if lookPath("ip6tables") && !v6 {
		a.warnf("ip6tables 放行 %s/%s 失败，IPv6 入站可能被拦（手动：ip6tables -I INPUT -p %s --dport %s -j ACCEPT）", port, proto, proto, port)
	}
	if !fwOK && !v4 && !v6 {
		a.warnf("端口 %s/%s 未能通过任何防火墙后端放行，节点可能连不通；确认云厂商安全组与本机防火墙后重跑 generate-config", port, proto)
	}
}
func (a *app) openProtocolFirewall(proto string, port int) {
	if proto == "vless-ws-tls" {
		return // ws 只走 Argo 回环 18081，不占公网端口、不开防火墙
	}
	switch protoTransports[protoIndex(proto)] {
	case "tcp":
		a.openFirewall(strconv.Itoa(port), "tcp")
	case "udp":
		a.openFirewall(strconv.Itoa(port), "udp")
	case "both":
		a.openFirewall(strconv.Itoa(port), "tcp")
		a.openFirewall(strconv.Itoa(port), "udp")
	}
	if proto == "hysteria2" && a.hy2Hopping != "" {
		a.openFirewall(a.hy2Hopping, "udp")
		a.setupHoppingRedirect(a.hy2Hopping, port)
	}
}
func (a *app) clearHoppingRedirect() {
	state := filepath.Join(a.configDir, "hy2-hopping.state")
	data, err := os.ReadFile(state)
	if err == nil {
		fields := strings.Fields(string(data))
		if len(fields) == 2 {
			rng, port := fields[0], fields[1]
			for _, cmd := range []string{"iptables", "ip6tables"} {
				if !lookPath(cmd) {
					continue
				}
				for cmdOK(cmd, "-t", "nat", "-C", "PREROUTING", "-p", "udp", "--dport", rng, "-m", "comment", "--comment", "sing-box-hy2-hopping", "-j", "REDIRECT", "--to-ports", port) {
					if !cmdOK(cmd, "-t", "nat", "-D", "PREROUTING", "-p", "udp", "--dport", rng, "-m", "comment", "--comment", "sing-box-hy2-hopping", "-j", "REDIRECT", "--to-ports", port) {
						break
					}
				}
			}
		}
		os.Remove(state)
	}
}

var hoppingRe = regexp.MustCompile(`^[0-9]+:[0-9]+$`)

func (a *app) setupHoppingRedirect(rng string, port int) {
	if !hoppingRe.MatchString(rng) {
		a.warnf("端口跳跃范围格式不对（应为 起:止，如 50000:51000）：%s，跳过重定向", rng)
		return
	}
	a.clearHoppingRedirect()
	ok := false
	for _, cmd := range []string{"iptables", "ip6tables"} {
		if !lookPath(cmd) {
			continue
		}
		p := strconv.Itoa(port)
		if cmdOK(cmd, "-t", "nat", "-C", "PREROUTING", "-p", "udp", "--dport", rng, "-m", "comment", "--comment", "sing-box-hy2-hopping", "-j", "REDIRECT", "--to-ports", p) ||
			cmdOK(cmd, "-t", "nat", "-A", "PREROUTING", "-p", "udp", "--dport", rng, "-m", "comment", "--comment", "sing-box-hy2-hopping", "-j", "REDIRECT", "--to-ports", p) {
			ok = true
		}
	}
	if ok {
		a.ensureDirs()
		if err := writeFileAtomicSys(filepath.Join(a.configDir, "hy2-hopping.state"), []byte(fmt.Sprintf("%s %d\n", rng, port)), 0o644); err != nil {
			a.warnf("端口跳跃状态文件写入失败：%v（规则已加，卸载/清理时可能漏删 nat 规则）", err)
		}
		a.logf("Hy2 端口跳跃已启用：UDP %s -> %d（nat REDIRECT，重启后需重新生成配置恢复）", rng, port)
	} else {
		a.warnf("端口跳跃重定向规则添加失败（无 iptables 或权限不足），跳跃端口将无法连通")
	}
}
