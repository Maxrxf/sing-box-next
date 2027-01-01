package main

// 节点名：IP 国旗 emoji（固定前缀）+ 主机名，国家探测与名称清洗。

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// ---------- 节点名 ----------
func flagEmoji(cc string) string {
	var b strings.Builder
	for _, ch := range cc {
		b.WriteRune(0x1F1E6 + (ch - 'A'))
	}
	return b.String()
}
func (a *app) httpGet(url string, timeout time.Duration) string {
	// 禁止 https->http 降级重定向（模板/IP 探测等不得被中间人降到明文）
	client := &http.Client{Timeout: timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("too many redirects")
		}
		if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
			return fmt.Errorf("https downgrade redirect rejected")
		}
		return nil
	}}
	resp, err := client.Get(url)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return ""
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(data)
}

var (
	countryCodeRe  = regexp.MustCompile(`^[A-Z]{2}$`)
	countryJSONRe  = regexp.MustCompile(`"countryCode"\s*:\s*"([A-Z]{2})"`)
	lastArgsLineRe = regexp.MustCompile(`^([A-Z_0-9]+)=(.*)$`)
)

// detectCountry 并行探测国家码：4 个源同时发、按优先级取结果
// （cloudflare > ip-api > ipinfo > ifconfig）。高优先级源成功即返回，
// 不等低优先级；最坏耗时约单个源的 3s 超时（旧串行最坏约 12s）。
func (a *app) detectCountry() {
	if a.countryDetected {
		return
	}
	a.countryDetected = true
	a.countryCode = ""
	parsers := []func(string) string{
		func(body string) string { // cloudflare trace: loc=XX
			for _, line := range strings.Split(body, "\n") {
				if strings.HasPrefix(line, "loc=") {
					return strings.TrimSpace(line[4:])
				}
			}
			return ""
		},
		func(body string) string { // ip-api JSON
			if m := countryJSONRe.FindStringSubmatch(body); m != nil {
				return m[1]
			}
			return ""
		},
		func(body string) string { return strings.TrimSpace(body) }, // ipinfo 纯文本
		func(body string) string { return strings.TrimSpace(body) }, // ifconfig 纯文本
	}
	urls := []string{
		"https://www.cloudflare.com/cdn-cgi/trace",
		"https://ip-api.com/json/?fields=countryCode",
		"https://ipinfo.io/country",
		"https://ifconfig.co/country-iso",
	}
	type result struct {
		idx int
		cc  string
	}
	ch := make(chan result, len(urls))
	for i, url := range urls {
		go func(idx int, url string) {
			cc := parsers[idx](a.httpGet(url, 3*time.Second))
			if !countryCodeRe.MatchString(cc) {
				cc = ""
			}
			ch <- result{idx, cc}
		}(i, url)
	}
	got := make([]string, len(urls))
	done := make([]bool, len(urls))
	for range urls {
		r := <-ch
		got[r.idx], done[r.idx] = r.cc, true
		// 按优先级判定：前面源都已返回时，第一个有效结果即定案
		for i := range urls {
			if !done[i] {
				break
			}
			if got[i] != "" {
				a.countryCode = got[i]
				return
			}
		}
	}
}
func hostnameClean() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		if out, e := exec.Command("uname", "-n").Output(); e == nil {
			h = strings.TrimSpace(string(out))
		}
	}
	h = strings.Join(strings.Fields(h), "")
	if h == "" {
		h = "sing-box"
	}
	return h
}
func stripFlagPrefix(s string) string {
	r := []rune(s)
	if len(r) >= 2 && r[0] >= 0x1F1E6 && r[0] <= 0x1F1FF && r[1] >= 0x1F1E6 && r[1] <= 0x1F1FF {
		s = string(r[2:])
		s = strings.TrimPrefix(s, " ")
	}
	return s
}
func urlEncodeFragment(s string) string {
	repl := map[rune]string{' ': "%20", '#': "%23", '&': "%26", '?': "%3F", '%': "%25", '"': "%22", '<': "%3C", '>': "%3E", '\\': "%5C", '^': "%5E", '`': "%60", '{': "%7B", '|': "%7C", '}': "%7D", '/': "%2F", '@': "%40", ':': "%3A", ';': "%3B", '=': "%3D", '+': "%2B", '$': "%24", ',': "%2C", '[': "%5B", ']': "%5D", '\'': "%27", '(': "%28", ')': "%29", '*': "%2A", '!': "%21"}
	var b strings.Builder
	for _, ch := range s {
		if r, ok := repl[ch]; ok {
			b.WriteString(r)
		} else {
			b.WriteRune(ch)
		}
	}
	return b.String()
}
func (a *app) autoNodeName() string {
	host := hostnameClean()
	a.detectCountry()
	if a.countryCode != "" {
		return flagEmoji(a.countryCode) + " " + host
	}
	a.warnf("未能探测公网 IP 所在国家，节点名只用主机名：%s（可 --node-name 手动指定）", host)
	return host
}
func (a *app) resolveNodeName() {
	a.nodeName = stripFlagPrefix(a.nodeName)
	if a.nodeForceAuto || a.nodeName == "" || a.nodeName == "sing-box" {
		a.nodeName = hostnameClean()
		a.nodeForceAuto = false
	}
	a.detectCountry()
	if a.countryCode != "" {
		a.genNodeName = flagEmoji(a.countryCode) + " " + a.nodeName
	} else {
		a.warnf("未能探测公网 IP 所在国家，节点名只用主机名部分：%s", a.nodeName)
		a.genNodeName = a.nodeName
	}
	a.genNodeEnc = urlEncodeFragment(a.genNodeName)
}
