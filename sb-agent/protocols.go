package main

// 协议元数据：七协议顺序/字母/传输/CF443 默认端口/CDN 优选候选，及字母与协议名互转。

import (
	"os"
	"sort"
	"strings"
)

var protoNames = []string{"xtls-reality", "hysteria2", "anytls-reality", "tuic", "naive", "snell", "vless-ws-tls"}
var protoLetters = []string{"b", "c", "d", "e", "f", "g", "h"}
var protoTransports = []string{"tcp", "udp", "tcp", "udp", "both", "tcp", "tcp"}

// ws 末尾 2096 仅端口列表占位（实际 Argo 回环 18081，不监听公网）
var protoCFPorts = []int{443, 443, 8443, 8443, 2053, 2083, 2096}

const cf443Label = "CF443系默认（xtls/hy2 443、anytls/tuic 8443、naive 2053、snell 2083；ws 走 Argo 回环不占公网端口）"

var cdnDomains = []string{"openai.com", "staticdelivery.nexusmods.com", "www.shopify.com", "cdn.204910.best", "xin.usfox.qzz.io", "saas.sin.fan", "nrt.xxxxxxxx.nyc.mn", "cf.877771.xyz", "nrtcfdns.zone.id", "cloudflare-ip.mofashi.ltd", "cfyx.aliyun.20237737.xyz"}

func defaultProtocols() string { return strings.Join(protoNames, ",") }

// ---------- 协议元数据 ----------
func protoIndex(name string) int {
	for i, p := range protoNames {
		if p == name {
			return i
		}
	}
	return -1
}
func isSupported(name string) bool { return protoIndex(name) >= 0 }

// 协议选择输入只接受字母：a=全选，b-h 组合如 bcdf。
// 全名/别名不再解析（展示文案仍保留全名+字母保可读性）；
// 内部 a.protocols 仍存全名逗号串（配置反推/生成用）。
var protoLetterHint = func() string {
	parts := make([]string, len(protoNames))
	for i, p := range protoNames {
		parts[i] = protoLetters[i] + "=" + p
	}
	return "a=全选 " + strings.Join(parts, " ")
}()

func lettersToProtocols(input string) (string, bool) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", false
	}
	if input == "a" {
		return defaultProtocols(), true
	}
	lo, hi := protoLetters[0][0], protoLetters[len(protoLetters)-1][0]
	var idx []int
	seen := map[byte]bool{}
	for i := 0; i < len(input); i++ {
		ch := input[i]
		if ch < lo || ch > hi || seen[ch] {
			return "", false
		}
		seen[ch] = true
		idx = append(idx, int(ch-lo))
	}
	sort.Ints(idx) // 归一化为协议表顺序，节点/端口列表顺序与输入顺序无关
	out := make([]string, len(idx))
	for i, j := range idx {
		out[i] = protoNames[j]
	}
	return strings.Join(out, ","), true
}

func protocolsToLetters(list string) string {
	var b strings.Builder
	for _, p := range strings.Split(list, ",") {
		if i := protoIndex(p); i >= 0 {
			b.WriteString(protoLetters[i])
		}
	}
	if b.String() == strings.Join(protoLetters, "") {
		return "a"
	}
	return b.String()
}

// validateProtocols 校验内部全名串（输入边界已把字母转全名，
// 配置反推亦为全名）；此处不再接受全名/别名形式的用户输入。
func (a *app) validateProtocols(list string) {
	if strings.TrimSpace(list) == "a" {
		list = defaultProtocols()
		a.protocols = list
	}
	a.protosArr = nil
	for _, p := range strings.Split(list, ",") {
		if isSupported(p) {
			a.protosArr = append(a.protosArr, p)
		} else {
			a.errf("不支持的协议：%s（协议选择只接受字母：%s，如 --protocols bcdf）", p, protoLetterHint)
			os.Exit(1)
		}
	}
}
func hasProto(list, name string) bool {
	return strings.Contains(","+list+",", ","+name+",")
}
func (a *app) protosInclude(name string) bool {
	for _, p := range a.protosArr {
		if p == name {
			return true
		}
	}
	return false
}
