package main

// 端口推算：CF443 默认端口、协议增删时端口重映射、NAT port-map、CDN 优选解析。

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// ---------- 端口推算 ----------
func defaultPortsFor(list string) string {
	var out []string
	for _, p := range strings.Split(list, ",") {
		i := protoIndex(p)
		if i < 0 {
			i = 0
		}
		out = append(out, strconv.Itoa(protoCFPorts[i]))
	}
	return strings.Join(out, ",")
}
func remapPortsFor(oldList, oldPorts, newList string) string {
	olds := strings.Split(oldList, ",")
	ops := strings.Split(oldPorts, ",")
	var out []string
	for _, p := range strings.Split(newList, ",") {
		found := ""
		for j, o := range olds {
			if o == p && j < len(ops) {
				found = ops[j]
				break
			}
		}
		out = append(out, found)
	}
	return strings.Join(out, ",")
}

func portsListValid(list, protos string) bool {
	list = strings.ReplaceAll(list, " ", "")
	parr := strings.Split(protos, ",")
	var ports []string
	if list != "" {
		ports = strings.Split(list, ",")
	}
	if len(ports) > len(parr) {
		return false
	}
	eff := make([]int, len(parr))
	for i, p := range parr {
		name := p
		if !isSupported(name) {
			return false
		}
		portStr := ""
		if i < len(ports) {
			portStr = ports[i]
		}
		var port int
		if portStr != "" {
			n, err := strconv.Atoi(portStr)
			if err != nil || n < 1 || n > 65535 {
				return false
			}
			port = n
		} else {
			port = protoCFPorts[protoIndex(name)]
		}
		if isReservedPort(port) {
			return false // 18080/18081/18083/19090 为本机保留口，任何协议不得占（含 ws 占位）
		}
		eff[i] = port
	}
	for i := range parr {
		for j := i + 1; j < len(parr); j++ {
			if eff[i] != eff[j] {
				continue
			}
			t1 := protoTransports[protoIndex(parr[i])]
			t2 := protoTransports[protoIndex(parr[j])]
			if t1 == "both" || t2 == "both" || t1 == t2 {
				return false
			}
		}
	}
	return true
}

func trimJoined(arr []string) string {
	s := strings.Join(arr, ",")
	s = strings.TrimRight(s, ",")
	if strings.Trim(s, ",") == "" {
		return ""
	}
	return s
}

func (a *app) prepareEffectivePorts() {
	cur := strings.Join(a.protosArr, ",")
	if a.ports != "" && !a.cliPortsSet && a.savedProtocols != "" && a.savedProtocols != cur {
		remapped := remapPortsFor(a.savedProtocols, a.ports, cur)
		a.portsArr = strings.Split(remapped, ",")
		for len(a.portsArr) < len(a.protosArr) {
			a.portsArr = append(a.portsArr, "")
		}
	}
	if !portsListValid(strings.Join(a.portsArr, ","), cur) {
		a.errf("端口列表非法：%s（--ports 需与协议顺序对齐、空位=默认、1-65535、同传输不重复）", a.ports)
		os.Exit(1)
	}
	a.effPorts = nil
	for i, proto := range a.protosArr {
		port := protoCFPorts[protoIndex(proto)]
		if i < len(a.portsArr) && a.portsArr[i] != "" {
			port, _ = strconv.Atoi(a.portsArr[i])
		}
		a.effPorts = append(a.effPorts, port)
	}
	a.ports = trimJoined(a.portsArr)
}

func (a *app) normalizePortMap() {
	if a.portMap == "" {
		return
	}
	canon := map[int]string{}
	for i, proto := range a.protosArr {
		if proto == "vless-ws-tls" || i >= len(a.mapArr) {
			continue
		}
		ext := a.mapArr[i]
		if ext != "" {
			if !vPort(ext) {
				a.errf("--port-map 外网端口非法：%s（%s，须 1-65535 或空位）", ext, proto)
				os.Exit(1)
			}
			if _, ok := canon[a.effPorts[i]]; !ok {
				canon[a.effPorts[i]] = ext
			}
		}
	}
	for i, proto := range a.protosArr {
		for len(a.mapArr) <= i {
			a.mapArr = append(a.mapArr, "")
		}
		if proto == "vless-ws-tls" {
			if a.mapArr[i] != "" {
				a.warnf("vless-ws-tls 走 Argo 不占 NAT 映射位，已忽略其外网端口 %s", a.mapArr[i])
				a.mapArr[i] = ""
			}
			continue
		}
		if c, ok := canon[a.effPorts[i]]; ok && a.mapArr[i] != c {
			if a.mapArr[i] != "" {
				a.warnf("port-map 纠正：%s 与同内网端口 %d 的协议共用外网端口 %s（原填 %s 已改，服务商按内网端口映射）", proto, a.effPorts[i], c, a.mapArr[i])
			}
			a.mapArr[i] = c
		}
	}
	a.portMap = trimJoined(a.mapArr)
}

func (a *app) portsLabel() string {
	if a.ports != "" {
		return fmt.Sprintf("手动/沿用端口（%s，空位=默认）", a.ports)
	}
	return "CF443系默认"
}

// ---------- CDN ----------
var (
	cdnIPv6Re     = regexp.MustCompile(`^\[([0-9a-fA-F:]+)\](:([0-9]+))?$`)
	cdnHostPortRe = regexp.MustCompile(`^([^:]+):([0-9]+)$`)
)

func isAllDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}
func (a *app) parseCDN() {
	a.cdnHost = ""
	if a.cdnPort == "" {
		a.cdnPort = "443"
	}
	if a.cdn == "" {
		return
	}
	if a.cdn == "off" || a.cdn == "none" {
		a.cdn = "off" // 明确关闭优选：Argo ws 连接地址回隧道域名（与未设置=默认优选区分）
		return
	}
	raw := a.cdn
	if isAllDigits(raw) {
		n, _ := strconv.Atoi(raw)
		if n >= 1 && n <= len(cdnDomains) {
			a.cdnHost = cdnDomains[n-1]
		} else {
			a.errf("CDN 序号超出范围：%s（1-%d）", raw, len(cdnDomains))
			os.Exit(1)
		}
	} else if m := cdnIPv6Re.FindStringSubmatch(raw); m != nil {
		a.cdnHost = m[1]
		if m[3] != "" {
			a.cdnPort = m[3]
		}
	} else if m := cdnHostPortRe.FindStringSubmatch(raw); m != nil {
		a.cdnHost, a.cdnPort = m[1], m[2]
	} else {
		a.cdnHost = raw
	}
	if !validHostOrIP(a.cdnHost) {
		a.errf("CDN 优选地址非法：%s（须域名或 IP，不含空白/控制/注入字符）", a.cdnHost)
		os.Exit(1)
	}
	if !vPort(a.cdnPort) {
		a.errf("CDN 端口非法：%s（须 1-65535）", a.cdnPort)
		os.Exit(1)
	}
	if a.cdnPort == "80" {
		a.warnf("CDN_PORT=80 对 TLS 的 WS 无效，已改成 443")
		a.cdnPort = "443"
	}
	switch a.cdnPort {
	case "443", "2053", "2083", "2087", "2096", "8443":
	default:
		a.warnf("CDN_PORT=%s 不在 Cloudflare 支持的 HTTPS 端口里（443/2053/2083/2087/2096/8443），CDN 链接可能连不上", a.cdnPort)
	}
	a.cdn = a.cdnHost
}
func (a *app) listCDN() {
	a.println("CDN 优选候选（--cdn 序号 / 域名）：")
	for i, d := range cdnDomains {
		a.printf("  %d. %s\n", i+1, d)
	}
	a.println("也可直接给域名 / IP[:端口]，例如 --cdn openai.com 或 --cdn 1.1.1.1:443；--cdn off 关闭优选（Argo ws 地址回隧道域名）")
}
