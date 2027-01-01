package main

import (
	"regexp"
	"strings"
	"testing"
)

// TestRegexpRestoreDifferential 用独立写出的参考正则守住恢复
// regexp 前后的等价性：确定性伪随机语料 + 结构化片段，覆盖
// 原手写替代的校验/捕获/替换面。参考模式与生产模式分别维护，
// 任一侧改错都会在此暴露。
func TestRegexpRestoreDifferential(t *testing.T) {
	refs := struct {
		uuid, hopping, country, countryJSON, cdn6, cdnHP *regexp.Regexp
		token, obfs, realm, tunnelShape, sni             *regexp.Regexp
		stable, anyVer, scriptVer, versionNum            *regexp.Regexp
		atom, api, pretty, alpine, openrc, lastArgs      *regexp.Regexp
		temp, tempCand, tunnelID                         *regexp.Regexp
	}{
		uuid:        regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`),
		hopping:     regexp.MustCompile(`^([0-9]+):([0-9]+)$`),
		country:     regexp.MustCompile(`^[A-Z]{2}$`),
		countryJSON: regexp.MustCompile(`"countryCode"\s*:\s*"([A-Z]{2})"`),
		cdn6:        regexp.MustCompile(`^\[([0-9a-fA-F:]+)\](:([0-9]+))?$`),
		cdnHP:       regexp.MustCompile(`^([^:]+):([0-9]+)$`),
		token:       regexp.MustCompile(`^[A-Za-z0-9+/=._-]{120,250}$`),
		obfs:        regexp.MustCompile(`^[A-Za-z0-9_-]+$`),
		realm:       regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`),
		tunnelShape: regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`),
		sni:         regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`),
		stable:      regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`),
		anyVer:      regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`),
		scriptVer:   regexp.MustCompile(`^[0-9]+\.[0-9]+$`),
		versionNum:  regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?`),
		atom:        regexp.MustCompile(`releases/tag/v([0-9][^"<]*)`),
		api:         regexp.MustCompile(`"tag_name":\s*"v([^"]*)"`),
		pretty:      regexp.MustCompile(`(?m)^PRETTY_NAME="([^"]+)"`),
		alpine:      regexp.MustCompile(`(?m)^ID="?alpine"?$`),
		openrc:      regexp.MustCompile(`(?m)^openrc`),
		lastArgs:    regexp.MustCompile(`^([A-Z_0-9]+)=(.*)$`),
		temp:        regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.trycloudflare\.com$`),
		tempCand:    regexp.MustCompile(`[A-Za-z0-9-]+\.trycloudflare\.com`),
		tunnelID:    regexp.MustCompile(`"TunnelID"\s*:\s*"([^"]*)"`),
	}
	capture := func(re *regexp.Regexp, s string) string {
		if m := re.FindStringSubmatch(s); m != nil {
			return m[1]
		}
		return ""
	}
	captures := func(re *regexp.Regexp, s string) []string {
		var out []string
		for _, m := range re.FindAllStringSubmatch(s, -1) {
			out = append(out, m[1])
		}
		return out
	}
	eqStrs := func(a, b []string) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if a[i] != b[i] {
				return false
			}
		}
		return true
	}

	// 确定性语料：LCG 生成，字母表含各模式的边界字符。
	const alphabet = "abzABZ019-._:/[]\"'=+<> \t\n\r\f"
	seed := uint32(0x5eed)
	next := func(n int) int {
		seed = seed*1664525 + 1013904223
		return int(seed>>16) % n
	}
	var corpus []string
	for i := 0; i < 4000; i++ {
		var b strings.Builder
		for j, n := 0, next(41); j < n; j++ {
			b.WriteByte(alphabet[next(len(alphabet))])
		}
		corpus = append(corpus, b.String())
	}
	// 结构化片段：让捕获类模式有足够命中与近失。
	frags := []string{
		"11111111-2222-3333-4444-555555555555", "20000:30000", "JP", "jp",
		"[::1]:443", "[fe80::1]", "example.com:8443", "1.14.11", "1.14.11-beta.1",
		"7.42", "abc-def.trycloudflare.com", "-bad.trycloudflare.com",
		"releases/tag/v1.14.11\"", `"tag_name": "v1.15.0-beta"`,
		"PRETTY_NAME=\"Alpine Linux v3.22\"", "ID=alpine", `ID="alpine"`,
		"openrc\nsing-box", "ARGO=true", "_X9=v=w",
		`{"countryCode":"JP"}`, `{"countryCode" : "jp","countryCode":"US"}`,
		`{"TunnelID":"abc-123"}`, `{"TunnelID" : ""}`,
		"443/tcp ALLOW Anywhere", "443/tcp (v6)\nALLOW Anywhere (v6)",
		"net.ipv4.tcp_fastopen=3", "  net.ipv4.tcp_fastopen=3",
		strings.Repeat("a", 120), strings.Repeat("a", 251),
	}
	for _, f := range frags {
		corpus = append(corpus, f, "x"+f, f+"y", "\n"+f+"\n", " "+f+" ")
	}

	for _, s := range corpus {
		if got, want := validUUID(s), refs.uuid.MatchString(s); got != want {
			t.Fatalf("validUUID(%q)=%v want %v", s, got, want)
		}
		lo, hi, ok := hoppingParts(s)
		m := refs.hopping.FindStringSubmatch(s)
		if ok != (m != nil) || ok && (lo != m[1] || hi != m[2]) {
			t.Fatalf("hoppingParts(%q)=%q,%q,%v want %v", s, lo, hi, ok, m)
		}
		if got, want := validCountryCode(s), refs.country.MatchString(s); got != want {
			t.Fatalf("validCountryCode(%q)=%v want %v", s, got, want)
		}
		host, port, ok6 := parseCDNIPv6(s)
		m6 := refs.cdn6.FindStringSubmatch(s)
		if ok6 != (m6 != nil) || ok6 && (host != m6[1] || port != m6[3]) {
			t.Fatalf("parseCDNIPv6(%q)=%q,%q,%v want %v", s, host, port, ok6, m6)
		}
		host, port, okHP := parseCDNHostPort(s)
		mHP := refs.cdnHP.FindStringSubmatch(s)
		if okHP != (mHP != nil) || okHP && (host != mHP[1] || port != mHP[2]) {
			t.Fatalf("parseCDNHostPort(%q)=%q,%q,%v want %v", s, host, port, okHP, mHP)
		}
		if got, want := vArgoToken(s), refs.token.MatchString(s); got != want {
			t.Fatalf("vArgoToken(%q)=%v want %v", s, got, want)
		}
		if got, want := obfsPassRe.MatchString(s), refs.obfs.MatchString(s); got != want {
			t.Fatalf("obfs charset(%q)=%v want %v", s, got, want)
		}
		if got, want := realmIDRe.MatchString(s), refs.realm.MatchString(s); got != want {
			t.Fatalf("realm headCharset(%q)=%v want %v", s, got, want)
		}
		if got, want := tunnelIDShapeRe.MatchString(s), refs.tunnelShape.MatchString(s); got != want {
			t.Fatalf("tunnel headCharset(%q)=%v want %v", s, got, want)
		}
		if got, want := sniSafeRe.MatchString(s), refs.sni.MatchString(s); got != want {
			t.Fatalf("sni headCharset(%q)=%v want %v", s, got, want)
		}
		if got, want := stableVerRe.MatchString(s), refs.stable.MatchString(s); got != want {
			t.Fatalf("stableVer(%q)=%v want %v", s, got, want)
		}
		if got, want := anyVerRe.MatchString(s), refs.anyVer.MatchString(s); got != want {
			t.Fatalf("anyVer(%q)=%v want %v", s, got, want)
		}
		if got, want := scriptVerRe.MatchString(s), refs.scriptVer.MatchString(s); got != want {
			t.Fatalf("scriptVer(%q)=%v want %v", s, got, want)
		}
		if got, want := versionNumRe.FindString(s), refs.versionNum.FindString(s); got != want {
			t.Fatalf("scanVersionNum(%q)=%q want %q", s, got, want)
		}
		if got, want := captures(atomTagRe, s), captures(refs.atom, s); !eqStrs(got, want) {
			t.Fatalf("atomTags(%q)=%q want %q", s, got, want)
		}
		if got, want := captures(apiTagRe, s), captures(refs.api, s); !eqStrs(got, want) {
			t.Fatalf("apiTags(%q)=%q want %q", s, got, want)
		}
		if got, want := capture(osReleasePrettyRe, s), capture(refs.pretty, s); got != want {
			t.Fatalf("osReleasePretty(%q)=%q want %q", s, got, want)
		}
		if got, want := alpineIDRe.MatchString(s), refs.alpine.MatchString(s); got != want {
			t.Fatalf("isAlpineOSRelease(%q)=%v want %v", s, got, want)
		}
		if got, want := openrcListRe.MatchString(s), refs.openrc.MatchString(s); got != want {
			t.Fatalf("openrc line prefix(%q)=%v want %v", s, got, want)
		}
		if !strings.Contains(s, "\n") { // 调用方已按行拆，.* 不跨行
			key, val, okLA := parseLastArgsLine(s)
			mLA := refs.lastArgs.FindStringSubmatch(s)
			if okLA != (mLA != nil) || okLA && (key != mLA[1] || val != mLA[2]) {
				t.Fatalf("parseLastArgsLine(%q)=%q,%q,%v want %v", s, key, val, okLA, mLA)
			}
		}
		if got, want := validTempDomain(s), len(s) <= 253 && refs.temp.MatchString(s); got != want {
			t.Fatalf("validTempDomain(%q)=%v want %v", s, got, want)
		}
		if got, want := tempDomainCandidateRe.FindAllString(s, -1), refs.tempCand.FindAllString(s, -1); !eqStrs(got, want) {
			t.Fatalf("tempDomainCandidates(%q)=%q want %q", s, got, want)
		}
		upper := func(c string) string { return "<" + c + ">" }
		if got, want := tempDomainCandidateRe.ReplaceAllStringFunc(s, upper), refs.tempCand.ReplaceAllStringFunc(s, upper); got != want {
			t.Fatalf("replaceTempDomainCandidates(%q)=%q want %q", s, got, want)
		}
		if got, want := capture(countryJSONRe, s), capture(refs.countryJSON, s); got != want {
			t.Fatalf("countryJSON(%q)=%q want %q", s, got, want)
		}
		if got, want := capture(tunnelIDRe, s), capture(refs.tunnelID, s); got != want {
			t.Fatalf("tunnelID(%q)=%q want %q", s, got, want)
		}
		for _, prefix := range []string{"443/tcp", "443/tcp (v6)", "8443/udp"} {
			want := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(prefix) + `\s+ALLOW`).MatchString(s)
			if got := ufwPrefixRuleExists(s, prefix); got != want {
				t.Fatalf("ufwPrefixRuleExists(%q,%q)=%v want %v", s, prefix, got, want)
			}
		}
		for i, kv := range sysctlPairs {
			contentRe := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(kv.key) + `=` + regexp.QuoteMeta(kv.val) + `$`)
			if got, want := sysctlPairRes[i].MatchString(s), contentRe.MatchString(s); got != want {
				t.Fatalf("sysctlPairRes[%d](%q)=%v want %v", i, s, got, want)
			}
			keyRe := regexp.MustCompile(`^\s*` + regexp.QuoteMeta(kv.key) + `=`)
			if got, want := sysctlKeyRes[i].MatchString(s), keyRe.MatchString(s); got != want {
				t.Fatalf("sysctlKeyRes[%d](%q)=%v want %v", i, s, got, want)
			}
		}
	}
}
