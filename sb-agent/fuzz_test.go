package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// fuzz 扩覆盖（v7.45 后追加，不改生产代码）：引用往返、SHA256SUMS、
// 版本序、last-args、协议字母、端口/port-map、有序 JSON、订阅
// token/UA。每个目标断言的是调用方真正依赖的不变量（往返等价、
// 拒绝面、门禁），不是只求不 panic。

// svcQuoteArg -> splitSvcCmd 双参数往返；任意 cmd 拆分后逐参
// 重新引用再拆分须稳定；systemdArg 的 %/$ 恒双写、
// openrcDQuoteEscape 恒转义 " $ ` \（服务定义注入面）。
func FuzzSvcQuoteRoundTrip(f *testing.F) {
	f.Add("a'b c", "--x=$HOME")
	f.Add("", "")
	f.Add("/etc/sing-box", "--watch=true")
	f.Add("a\tb\nc", `'\\''`)
	f.Add("%n$HOME", "`id`\"x\"\\y")
	f.Fuzz(func(t *testing.T, a, b string) {
		argv := splitSvcCmd(svcQuoteArg(a) + " " + svcQuoteArg(b))
		if len(argv) != 2 || argv[0] != a || argv[1] != b {
			t.Fatalf("quote roundtrip %q %q -> %q", a, b, argv)
		}
		for _, cmd := range []string{a, b} {
			argv := splitSvcCmd(cmd)
			quoted := make([]string, len(argv))
			for i, arg := range argv {
				quoted[i] = svcQuoteArg(arg)
			}
			if got := splitSvcCmd(strings.Join(quoted, " ")); !slices.Equal(got, argv) {
				t.Fatalf("split/requote unstable %q: %q -> %q", cmd, argv, got)
			}
			out := systemdArg(cmd)
			if strings.Contains(strings.ReplaceAll(out, "%%", ""), "%") ||
				strings.Contains(strings.ReplaceAll(out, "$$", ""), "$") {
				t.Fatalf("systemdArg unescaped %%/$: %q -> %q", cmd, out)
			}
			esc := openrcDQuoteEscape(cmd)
			for i := 0; i < len(esc); i++ {
				switch esc[i] {
				case '\\':
					i++
					if i >= len(esc) || !strings.ContainsRune("\\\"$`", rune(esc[i])) {
						t.Fatalf("openrcDQuoteEscape bad escape: %q -> %q", cmd, esc)
					}
				case '"', '$', '`':
					t.Fatalf("openrcDQuoteEscape unescaped %c: %q -> %q", esc[i], cmd, esc)
				}
			}
		}
	})
}

// parseSHA256SUMS：命中恒为 ToLower 稳定形（原字段恒 64 字节，
// 但 ToLower 对 K 会缩短、对非法 UTF-8 字节换 U+FFFD 会膨胀，
// 故不断言恰 64）、含空白的 name 永不命中、首个同名 64 字节行
// 优先、长度不对的同名行跳过。注：parse 本身不验 hex（64 个
// 'z' 也命中），hex/长度把关在调用方 isSHA256Hex。
func FuzzParseSHA256SUMS(f *testing.F) {
	f.Add(strings.Repeat("a", 64)+"  sb-agent-linux-amd64\n"+
		strings.Repeat("B", 64)+" *sb-agent-linux-arm64\n", "sb-agent-linux-arm64")
	f.Add("abc  x\n", "x")
	f.Add("", "")
	f.Add(strings.Repeat("z", 64)+"  x\n", "x")
	f.Add(strings.Repeat("K", 21)+"a  x\n", "x")        // 64 字节字段，ToLower 后缩短
	f.Add("0\x88"+strings.Repeat("0", 62)+"  x\n", "x") // 非法 UTF-8，ToLower 后膨胀
	f.Add("", "*00000")
	f.Fuzz(func(t *testing.T, body, name string) {
		// 文件名字段形态：parse 剥一个前导 '*'，name 自带 '*' 时
		// 字段须再加一个才命中
		field := name
		if strings.HasPrefix(name, "*") {
			field = "*" + name
		}
		out := parseSHA256SUMS(body, name)
		if out != "" {
			if out != strings.ToLower(out) {
				t.Fatalf("bad sha shape %q (name %q)", out, name)
			}
			if strings.ContainsFunc(name, unicode.IsSpace) {
				t.Fatalf("whitespace name %q matched %q", name, out)
			}
			if name != "" && len(out) == 64 &&
				parseSHA256SUMS(out+"  "+field+"\n", name) != out {
				t.Fatalf("sha reparse unstable %q name %q", out, name)
			}
		}
		if name == "" || strings.ContainsFunc(name, unicode.IsSpace) {
			return
		}
		// 构造首行命中：后续任意内容不得抢先
		gen := strings.Repeat("A", 64) + " *" + name + "\n" + body
		if got := parseSHA256SUMS(gen, name); got != strings.Repeat("a", 64) {
			t.Fatalf("first match not preferred: name %q got %q", name, got)
		}
		// 长度不对的同名行跳过，后行命中
		gen2 := "abc  " + field + "\n" + strings.Repeat("b", 64) + "  " + field + "\n"
		if got := parseSHA256SUMS(gen2, name); got != strings.Repeat("b", 64) {
			t.Fatalf("short-hash line not skipped: name %q got %q", name, got)
		}
	})
}

func fuzzSign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// fuzzVersionOf 把任意串确定性映射到真实 tag 形态
// X.Y.Z[-alpha.N|-beta.N|-rc.N|-N]（sing-box/agent 的实际版本域）。
func fuzzVersionOf(s string) string {
	get := func(i int) int {
		if s == "" {
			return 0
		}
		return int(s[i%len(s)])
	}
	v := strconv.Itoa(get(0)%20) + "." + strconv.Itoa(get(1)%20) + "." + strconv.Itoa(get(2)%20)
	switch get(3) % 5 {
	case 1:
		return v + "-alpha." + strconv.Itoa(get(4)%20)
	case 2:
		return v + "-beta." + strconv.Itoa(get(4)%20)
	case 3:
		return v + "-rc." + strconv.Itoa(get(4)%20)
	case 4:
		return v + "-" + strconv.Itoa(get(4)%20)
	}
	return v
}

// versionCompare：semver 预发布规则下任意输入都是全序，
// 反对称/自反/取值域/传递性对任意输入断言（混合段
// 1.0.0-2 < 1.0.0-10 < 1.0.0-1a 传递）；等价与 maxVersion
// 在真实 tag 形态（fuzzVersionOf）上断言。
func FuzzVersionCompareOrder(f *testing.F) {
	f.Add("1.14.11", "1.15.0-alpha.1", "1.15.0")
	f.Add("7.45", "7.44", "7.45")
	f.Add("1.0.0-2", "1.0.0-10", "1.0.0-1a")
	f.Add("", "", "")
	f.Add("99999999999999999999.0.0", "2.0.0", "10.0.0")
	f.Fuzz(func(t *testing.T, a, b, c string) {
		for _, p := range [][2]string{{a, b}, {b, c}, {a, c}} {
			ab, ba := versionCompare(p[0], p[1]), versionCompare(p[1], p[0])
			if ab < -1 || ab > 1 || fuzzSign(ab) != -fuzzSign(ba) {
				t.Fatalf("antisymmetry %q vs %q: %d / %d", p[0], p[1], ab, ba)
			}
			if versionCompare(p[0], p[0]) != 0 {
				t.Fatalf("reflexivity %q", p[0])
			}
		}
		ab0, bc0, ac0 := versionCompare(a, b), versionCompare(b, c), versionCompare(a, c)
		if ab0 <= 0 && bc0 <= 0 && ac0 > 0 || ab0 >= 0 && bc0 >= 0 && ac0 < 0 {
			t.Fatalf("transitivity arbitrary %q %q %q: %d %d %d", a, b, c, ab0, bc0, ac0)
		}
		va, vb, vc := fuzzVersionOf(a), fuzzVersionOf(b), fuzzVersionOf(c)
		ab, bc, ac := versionCompare(va, vb), versionCompare(vb, vc), versionCompare(va, vc)
		if ab <= 0 && bc <= 0 && ac > 0 || ab >= 0 && bc >= 0 && ac < 0 {
			t.Fatalf("transitivity %q %q %q: %d %d %d", va, vb, vc, ab, bc, ac)
		}
		for _, p := range []struct {
			x, y string
			cmp  int
		}{{va, vb, ab}, {vb, vc, bc}, {va, vc, ac}} {
			if (p.cmp == 0) != (p.x == p.y) {
				t.Fatalf("equality %q vs %q cmp=%d", p.x, p.y, p.cmp)
			}
		}
		mx := maxVersion([]string{va, vb, vc})
		if mx != va && mx != vb && mx != vc {
			t.Fatalf("maxVersion %q not in {%q %q %q}", mx, va, vb, vc)
		}
		for _, v := range []string{va, vb, vc} {
			if versionCompare(mx, v) < 0 {
				t.Fatalf("maxVersion %q < %q", mx, v)
			}
		}
	})
}

// last-args：shellQuote->parseShellValue 任意值往返；
// parseLastArgsLine 命中时行恒为 KEY=raw 且键字符集合法；
// 合法键 + 无控制字符值（saveLastArgs 的落盘域）整行往返。
func FuzzLastArgsRoundTrip(f *testing.F) {
	f.Add("ARGO", "true")
	f.Add("NODE_NAME", "a'b $HOME `x`")
	f.Add("", "")
	f.Add("bad-key", "v")
	f.Add("A_B1", "'quoted'")
	f.Add("X", "line1\nline2")
	f.Fuzz(func(t *testing.T, key, val string) {
		if got := parseShellValue(shellQuote(val)); got != val {
			t.Fatalf("shellQuote roundtrip %q -> %q", val, got)
		}
		if k, raw, ok := parseLastArgsLine(key); ok {
			if k == "" || key != k+"="+raw {
				t.Fatalf("parseLastArgsLine %q -> %q %q", key, k, raw)
			}
			for i := 0; i < len(k); i++ {
				c := k[i]
				if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
					t.Fatalf("bad key char in %q", k)
				}
			}
		}
		if !validLastArgValue(key, "") {
			t.Fatalf("empty last-arg value rejected for key %q", key)
		}
		validKey := key != "" && strings.IndexFunc(key, func(r rune) bool {
			return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_')
		}) < 0
		if validKey && !hasControl(val) {
			k, raw, ok := parseLastArgsLine(key + "=" + shellQuote(val))
			if !ok || k != key || parseShellValue(raw) != val {
				t.Fatalf("last-args line roundtrip %q=%q -> %q %q %v", key, val, k, raw, ok)
			}
		}
	})
}

// 协议字母：合法输入恒产出合法全名列表、字母往返恒等、输入
// 顺序无关（逆序同结果）；protocolsToLetters 对任意列表只产
// a 或 b-h 字母，合法列表往返同集。
func FuzzProtocolLetters(f *testing.F) {
	f.Add("a", defaultProtocols())
	f.Add("bcdf", "xtls-reality,hysteria2")
	f.Add("hcb", "")
	f.Add("bb", "xtls-reality,xtls-reality")
	f.Add("", "")
	f.Add("xtls-reality", "naive,snell")
	f.Add(" bcdf ", "vless-ws-tls,xtls-reality")
	f.Fuzz(func(t *testing.T, letters, list string) {
		out, ok := lettersToProtocols(letters)
		if !ok && out != "" {
			t.Fatalf("rejected letters %q gave %q", letters, out)
		}
		if ok {
			if !validProtocolList(out) {
				t.Fatalf("letters %q -> invalid list %q", letters, out)
			}
			if back, ok2 := lettersToProtocols(protocolsToLetters(out)); !ok2 || back != out {
				t.Fatalf("letters roundtrip %q -> %q -> %q", letters, out, back)
			}
			trimmed := strings.TrimSpace(letters)
			if trimmed == "a" {
				if out != defaultProtocols() {
					t.Fatalf("a -> %q, want all", out)
				}
			} else {
				if len(strings.Split(out, ",")) != len(trimmed) {
					t.Fatalf("letters %q -> %q count mismatch", letters, out)
				}
				rev := []byte(trimmed)
				slices.Reverse(rev)
				if out2, ok2 := lettersToProtocols(string(rev)); !ok2 || out2 != out {
					t.Fatalf("letter order matters %q vs %q: %q / %q", trimmed, rev, out, out2)
				}
			}
		}
		got := protocolsToLetters(list)
		if got != "a" {
			for i := 0; i < len(got); i++ {
				if got[i] < 'b' || got[i] > 'h' {
					t.Fatalf("protocolsToLetters %q -> %q", list, got)
				}
			}
		}
		if validProtocolList(list) {
			back, ok2 := lettersToProtocols(got)
			if !ok2 || !sameProtoSet(back, list) {
				t.Fatalf("list roundtrip %q -> %q -> %q", list, got, back)
			}
		}
	})
}

// fuzzNormalizePortMap 跑 normalizePortMap，exitError{1} 视为
// 正常拒绝（非法外网口/冲突），其它 panic 原样抛出算 crash。
func fuzzNormalizePortMap(a *app) (exited bool) {
	defer func() {
		if r := recover(); r != nil {
			if e, ok := r.(exitError); ok && e.code == 1 {
				exited = true
				return
			}
			panic(r)
		}
	}()
	a.normalizePortMap()
	return false
}

// 端口/port-map：portsListValid 接受时有效端口恒 1-65535、
// 非 ws 不占保留口、同传输不撞口，默认端口表恒合法；
// normalizePortMap 成功时 ws 位恒空、外网口恒合法、同内网口
// 共用同一外网口（canon）、不同内网口传输重叠不共用外网口、
// 二次 normalize 幂等。
func FuzzPortsAndPortMap(f *testing.F) {
	f.Add("a", "443,443,8443,8443,2053,2083,2096", "59876,59876,59877,59877,59878,59879,")
	f.Add("bc", "443,443", "59876,60000")
	f.Add("bh", "443,2096", "59876,12345")
	f.Add("b", "99999", "99999")
	f.Add("b", "18080", "")
	f.Add("bcd", ",,", "59876,,59877")
	f.Fuzz(func(t *testing.T, letters, ports, portMap string) {
		protos, ok := lettersToProtocols(letters)
		if !ok {
			_ = portsListValid(ports, letters) // 任意串不 panic
			return
		}
		parr := strings.Split(protos, ",")
		if !portsListValid(defaultPortsFor(protos), protos) {
			t.Fatalf("default ports invalid for %q", protos)
		}
		eff := make([]int, len(parr))
		for i, p := range parr {
			eff[i] = cfPortOf(p)
		}
		if portsListValid(ports, protos) {
			var entries []string
			if ports != "" {
				entries = strings.Split(ports, ",")
			}
			if len(entries) > len(parr) {
				t.Fatalf("ports %q longer than protos %q accepted", ports, protos)
			}
			for i, p := range parr {
				if i < len(entries) && strings.TrimSpace(entries[i]) != "" {
					n, err := strconv.Atoi(strings.TrimSpace(entries[i]))
					if err != nil || n < 1 || n > 65535 {
						t.Fatalf("bad port %q accepted for %q", entries[i], protos)
					}
					eff[i] = n
				}
				if p != "vless-ws-tls" && isReservedPort(eff[i]) {
					t.Fatalf("reserved port %d accepted for %s", eff[i], p)
				}
			}
			for i := range parr {
				for j := i + 1; j < len(parr); j++ {
					if parr[i] == "vless-ws-tls" || parr[j] == "vless-ws-tls" || eff[i] != eff[j] {
						continue
					}
					ti, tj := transportOf(parr[i]), transportOf(parr[j])
					if ti == tj || ti == "both" || tj == "both" {
						t.Fatalf("port collision accepted %q for %q", ports, protos)
					}
				}
			}
		}
		a := &app{runtimeState: runtimeState{out: io.Discard, errOut: io.Discard, logFile: os.DevNull}}
		a.protosArr, a.effPorts, a.portMap = parr, eff, portMap
		if portMap != "" {
			a.mapArr = strings.Split(portMap, ",")
		}
		if fuzzNormalizePortMap(a) {
			return // 正常拒绝
		}
		if portMap != "" {
			if len(a.mapArr) < len(parr) {
				t.Fatalf("mapArr shrank: %q -> %q", portMap, a.mapArr)
			}
			extOf := func(i int) int {
				if a.mapArr[i] == "" {
					return eff[i]
				}
				n, _ := strconv.Atoi(a.mapArr[i])
				return n
			}
			for i, p := range parr {
				if p == "vless-ws-tls" {
					if a.mapArr[i] != "" {
						t.Fatalf("ws map slot not cleared: %q", a.mapArr)
					}
					continue
				}
				if a.mapArr[i] != "" && !vPort(a.mapArr[i]) {
					t.Fatalf("bad external port %q survived normalize", a.mapArr[i])
				}
			}
			for i := range parr {
				for j := i + 1; j < len(parr); j++ {
					if parr[i] == "vless-ws-tls" || parr[j] == "vless-ws-tls" {
						continue
					}
					if eff[i] == eff[j] && a.mapArr[i] != a.mapArr[j] {
						t.Fatalf("canon broken eff=%d: %q", eff[i], a.mapArr)
					}
					ti, tj := transportOf(parr[i]), transportOf(parr[j])
					if eff[i] != eff[j] && extOf(i) == extOf(j) &&
						(ti == tj || ti == "both" || tj == "both") {
						t.Fatalf("external collision survived: eff=%v map=%q", eff, a.mapArr)
					}
				}
			}
		}
		beforeMap, beforePortMap := slices.Clone(a.mapArr), a.portMap
		if fuzzNormalizePortMap(a) {
			t.Fatalf("second normalize rejected: %q %q", protos, portMap)
		}
		if a.portMap != beforePortMap || !slices.Equal(a.mapArr, beforeMap) {
			t.Fatalf("normalize not idempotent: %q/%q -> %q/%q",
				beforePortMap, beforeMap, a.portMap, a.mapArr)
		}
	})
}

func fuzzCheckNoDupKeys(t *testing.T, v any, depth int) {
	t.Helper()
	if depth > 1000 {
		t.Fatal("parsed JSON depth unbounded")
	}
	switch x := v.(type) {
	case jObj:
		seen := map[string]bool{}
		for _, p := range x {
			if seen[p.k] {
				t.Fatalf("duplicate key %q accepted", p.k)
			}
			seen[p.k] = true
			fuzzCheckNoDupKeys(t, p.v, depth+1)
		}
	case []any:
		for _, e := range x {
			fuzzCheckNoDupKeys(t, e, depth+1)
		}
	}
}

// 有序 JSON：接受的文档 marshal 恒为合法 JSON 且重解析再
// marshal 逐字节稳定、无重复键；构造的重复键文档（顶层/嵌套）
// 恒拒绝，单键恒接受；尾部多余内容（含尾随 ']'/'}'）恒拒绝。
func FuzzParseOrderedJSON(f *testing.F) {
	f.Add([]byte(`{"b":1,"a":[true,null,"x"]}`), "a")
	f.Add([]byte(`{"a":1,"a":2}`), "")
	f.Add([]byte(`[1e2,0.10,12345678901234567890]`), "k\"ey")
	f.Add([]byte(`"héllo"`), "键")
	f.Add([]byte(strings.Repeat("[", 200)+strings.Repeat("]", 200)), "x")
	f.Add([]byte(`{"a":}`), "a")
	f.Add([]byte(`0]`), "0")
	f.Add([]byte(``), "")
	f.Fuzz(func(t *testing.T, data []byte, key string) {
		if v, err := parseOrdered(data); err == nil {
			out := marshalOrdered(v)
			if !json.Valid(out) {
				t.Fatalf("marshalOrdered invalid JSON for %q: %q", data, out)
			}
			v2, err2 := parseOrdered(out)
			if err2 != nil {
				t.Fatalf("reparse marshalOrdered failed %q: %v", out, err2)
			}
			if out2 := marshalOrdered(v2); !bytes.Equal(out, out2) {
				t.Fatalf("marshal not idempotent %q -> %q -> %q", data, out, out2)
			}
			fuzzCheckNoDupKeys(t, v, 0)
			for _, tail := range []string{"{}", "]", "}", "0", " ] "} {
				if _, err := parseOrdered(append(slices.Clone(out), tail...)); err == nil {
					t.Fatalf("trailing %q accepted after %q", tail, out)
				}
			}
		}
		q, _ := json.Marshal(key)
		dup := "{" + string(q) + ":1," + string(q) + ":2}"
		if _, err := parseOrdered([]byte(dup)); err == nil {
			t.Fatalf("duplicate key doc accepted: %s", dup)
		}
		if _, err := parseOrdered([]byte(`{"x":` + dup + `}`)); err == nil {
			t.Fatalf("nested duplicate key doc accepted: %s", dup)
		}
		if _, err := parseOrdered([]byte("{" + string(q) + ":1}")); err != nil {
			t.Fatalf("single key doc rejected: %v", err)
		}
	})
}

// isSingBoxUA 与原正则在 ASCII 域恒等价（非 ASCII 折叠差异
// 已在生产注释声明，真实 UA 恒 ASCII，故只断言 ASCII 域）；
// ASCII 大小写无关。
var fuzzUARe = regexp.MustCompile(`(?i)(sing-?box|^(sfa|sfi|sfm)([^a-z]|$))`)

func FuzzIsSingBoxUA(f *testing.F) {
	for _, ua := range []string{
		"SFA (sing-box 1.14.3; go1.24; android)", "sfm", "SFA/1.0",
		"SFAndroid", "singbox", "Sing-Box/1.0", "xxsing-boxyy",
		"sing-bo", "Throne/1.0", "Mozilla/5.0", "", "sf", "ſing-box",
	} {
		f.Add(ua)
	}
	f.Fuzz(func(t *testing.T, ua string) {
		for i := 0; i < len(ua); i++ {
			if ua[i] >= 128 {
				return // 非 ASCII 只验不 panic
			}
		}
		if got, want := isSingBoxUA(ua), fuzzUARe.MatchString(ua); got != want {
			t.Fatalf("isSingBoxUA %q = %v, regexp %v", ua, got, want)
		}
		if isSingBoxUA(ua) != isSingBoxUA(strings.ToUpper(ua)) {
			t.Fatalf("isSingBoxUA case-sensitive on %q", ua)
		}
	})
}

// 订阅 token 门禁：只有 Trim 后恰为 <token>/sub 且 format
// 合法才命中并分发对应格式 body；未命中恒不写 body。
// token/三格式文件固定，path/UA/query 全 fuzz。
func FuzzServeSubscribeTokenGate(f *testing.F) {
	f.Add("/tok123/sub", "SFA/1.0", "")
	f.Add("/tok123/sub", "Throne/1.0", "")
	f.Add("/wrong/sub", "", "")
	f.Add("/tok123/sub", "", "format=txt")
	f.Add("/tok123/sub", "", "format=bad")
	f.Add("tok123/sub", "", "")
	f.Add("//tok123/sub//", "", "format=sing-box")
	dir := f.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		f.Fatal(err)
	}
	for name, body := range map[string]string{
		".subscribe-token":     "tok123",
		"sub/subscription.b64": "B64BODY",
		"sub/subscription.txt": "TXTBODY",
		"sub/sing-box.json":    "JSONBODY",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			f.Fatal(err)
		}
	}
	d := newDaemon()
	d.subscribe = true
	d.configDir = dir
	f.Fuzz(func(t *testing.T, path, ua, query string) {
		req := &http.Request{
			Method: http.MethodGet,
			URL:    &url.URL{Path: path, RawQuery: query},
			Header: make(http.Header),
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		rec := httptest.NewRecorder()
		hit := d.serveSubscribe(rec, req)

		trimmed := strings.Trim(path, "/")
		slash := strings.IndexByte(trimmed, '/')
		tokenOK := slash >= 0 && trimmed[:slash] == "tok123" && trimmed[slash+1:] == "sub"
		format := ""
		if strings.Contains(query, "format") {
			q, _ := url.ParseQuery(query)
			format = strings.ToLower(q.Get("format"))
		}
		wantHit := tokenOK && (format == "" || format == "txt" || format == "sing-box")
		if hit != wantHit {
			t.Fatalf("path=%q ua=%q query=%q hit=%v want %v", path, ua, query, hit, wantHit)
		}
		if !hit {
			if rec.Body.Len() != 0 {
				t.Fatalf("miss served body %q for path=%q", rec.Body.String(), path)
			}
			return
		}
		wantBody := "B64BODY"
		switch {
		case format == "txt":
			wantBody = "TXTBODY"
		case format == "sing-box" || format == "" && isSingBoxUA(ua):
			wantBody = "JSONBODY"
		}
		if rec.Code != 200 || rec.Body.String() != wantBody {
			t.Fatalf("path=%q ua=%q query=%q code=%d body=%q want %q",
				path, ua, query, rec.Code, rec.Body.String(), wantBody)
		}
	})
}

// ---------- P3 解析面补齐（v7.50）：flex 反推 / /proc 解析 /
// 动态渲染 / URL 校验。种子语料入仓 testdata/fuzz/<目标>/，
// go test 默认回放，CI 枚举自动纳入短跑。----------

// FuzzDeriveConfigFlex 任意 config.json 字节喂 derive：不 panic，
// 未判损坏时协议恒为已知集、端口槽恒空或 1-65535 且与协议数对齐
// （生成侧按此不变量拼端口表，错位会静默串口）。
func FuzzDeriveConfigFlex(f *testing.F) {
	f.Add([]byte(`{"inbounds":[{"tag":"xtls-reality","listen_port":443,"users":[{"uuid":"u1"}]}]}`))
	f.Add([]byte(`{"inbounds":[{"tag":"snell","listen_port":2083,"psk":"p"}]}`))
	f.Add([]byte(`{"inbounds":"x"}`))
	f.Add([]byte(`{"inbounds":[{"tag":1,"listen_port":"443"}]}`))
	f.Add([]byte(`not json`))
	dir := f.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "conf"), 0o700); err != nil {
		f.Fatal(err)
	}
	cfg := filepath.Join(dir, "conf", "config.json")
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		if err := os.WriteFile(cfg, data, 0o600); err != nil {
			t.Fatal(err)
		}
		a := &app{paths: paths{configDir: dir},
			runtimeState: runtimeState{out: io.Discard, errOut: io.Discard, logFile: os.DevNull}}
		a.deriveStateFromConfig()
		if a.configCorrupt {
			if a.configCorruptErr == "" {
				t.Fatalf("corrupt without reason: %q", data)
			}
			return
		}
		protos := strings.Split(a.protocols, ",")
		for _, p := range protos {
			if !isSupported(p) {
				t.Fatalf("unknown proto %q from %q", p, data)
			}
		}
		if a.ports != "" {
			slots := strings.Split(a.ports, ",")
			if len(slots) != len(protos) {
				t.Fatalf("ports %q misaligned with protos %q from %q", a.ports, a.protocols, data)
			}
			for _, s := range slots {
				if s == "" {
					continue
				}
				n, err := strconv.Atoi(s)
				if err != nil || n < 1 || n > 65535 {
					t.Fatalf("bad port slot %q from %q", s, data)
				}
			}
		}
	})
}

// FuzzParseListenSockets 任意 /proc/net/tcp 字节：结果恒为指定
// 端口的 LISTEN 行投影，uid 恒 -1 或非负，inode 非空。
func FuzzParseListenSockets(f *testing.F) {
	f.Add([]byte("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:46A0 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0\n"), 18080)
	f.Add([]byte(""), 443)
	f.Add([]byte("header\n0: 00000000:01BB 00000000:0000 0A 0 0 0 0 1000 0 999\n"), 443)
	f.Fuzz(func(t *testing.T, data []byte, port int) {
		port = ((port % 65536) + 65536) % 65536
		for _, s := range parseListenSockets(data, port) {
			if s.inode == "" || s.uid < -1 {
				t.Fatalf("bad socket %+v port=%d data=%q", s, port, data)
			}
		}
	})
}

// FuzzDynamicRender 动态订阅渲染：renderLinks/renderSingBoxJSON
// 对任意字节不 panic；无服务器 IP 模式时逐字节原样返回
// （不误伤 ws/CDN 域名链接与无关文本）。
func FuzzDynamicRender(f *testing.F) {
	f.Add([]byte("vless://u@1.2.3.4:443#x\nsnell://c2VjcmV0QDEuMi4zLjQ6MjA4Mw==?version=6\n"), "example.com")
	f.Add([]byte(`{"outbounds":[{"server":"1.2.3.4"},{"server":"openai.com"}]}`), "cdn.example.com")
	f.Add([]byte(""), "::1")
	d := &daemon{}
	d.serverIP = "1.2.3.4"
	f.Fuzz(func(t *testing.T, data []byte, host string) {
		if len(data) > 64<<10 || len(host) > 255 || strings.ContainsAny(host, " \t\r\n@/") {
			return // host 生产侧经 requestHost 校验，此处只喂合法形态
		}
		links := d.renderLinks(data, host)
		js := d.renderSingBoxJSON(data, host)
		// snell 地址藏在 base64 里，明文无 IP 也可能命中替换，
		// 原样不变式只对无 snell 行的输入成立
		if !bytes.Contains(data, []byte("1.2.3.4")) && !bytes.Contains(data, []byte("snell://")) {
			if !bytes.Equal(links, data) || !bytes.Equal(js, data) {
				t.Fatalf("render mutated IP-free input %q host=%q", data, host)
			}
		}
		// 渲染后不应再残留 @IP: 直连形态（snell base64 内除外，
		// 其明文形态不在输出里出现）
		if bytes.Contains(links, []byte("@1.2.3.4:")) && host != "1.2.3.4" {
			t.Fatalf("renderLinks left @IP: %q host=%q", links, host)
		}
	})
}

// FuzzValidateHTTPSURL 下载源校验：放行恒为 https+host+无
// userinfo/fragment/空格控制字符（下载侧据此直连，漏放即
// 明文/凭证进 URL）。
func FuzzValidateHTTPSURL(f *testing.F) {
	f.Add("https://github.com/Maxrxf/sing-box-next/releases/latest/download/sb-agent-linux-{arch}")
	f.Add("http://example.com/x")
	f.Add("https://user:pass@example.com/x")
	f.Add("https://example.com/x#frag")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		if validateHTTPSURL(raw) != nil {
			return
		}
		probe := strings.ReplaceAll(raw, "{arch}", "amd64")
		u, err := url.Parse(probe)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
			t.Fatalf("validateHTTPSURL passed bad %q -> %+v err=%v", raw, u, err)
		}
		if strings.ContainsAny(raw, " \t\r\n") || hasControl(raw) {
			t.Fatalf("validateHTTPSURL passed control/space %q", raw)
		}
	})
}
