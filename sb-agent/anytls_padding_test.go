package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// 随机方案：结构与默认骨架一致（stop=8、0..7 行、2 行 4 个 checkpoint），
// 各范围在默认 ±25% 温和带内，均值不激进放大。
func TestRandomAnyTLSPaddingSchemeMild(t *testing.T) {
	defaults := map[int][][2]int{
		0: {{30, 30}},
		1: {{100, 400}},
		2: {{400, 500}, {500, 1000}, {500, 1000}, {500, 1000}, {500, 1000}},
		3: {{9, 9}, {500, 1000}},
		4: {{500, 1000}},
		5: {{500, 1000}},
		6: {{500, 1000}},
		7: {{500, 1000}},
	}
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		scheme := randomAnyTLSPaddingScheme()
		if !validAnyTLSPaddingScheme(scheme) {
			t.Fatalf("generated scheme invalid: %v", scheme)
		}
		seen[strings.Join(scheme, "|")] = true
		if scheme[0] != "stop=8" || len(scheme) != 9 {
			t.Fatalf("scheme shape: %v", scheme)
		}
		for _, line := range scheme[1:] {
			k, v, _ := strings.Cut(line, "=")
			idx, _ := strconv.Atoi(k)
			var ranges [][2]int
			checkpoints := 0
			for _, item := range strings.Split(v, ",") {
				if item == "c" {
					checkpoints++
					continue
				}
				loS, hiS, _ := strings.Cut(item, "-")
				lo, _ := strconv.Atoi(loS)
				hi, _ := strconv.Atoi(hiS)
				ranges = append(ranges, [2]int{lo, hi})
			}
			if idx == 2 && checkpoints != 4 {
				t.Fatalf("line2 checkpoints=%d want 4: %s", checkpoints, line)
			}
			def := defaults[idx]
			if len(ranges) != len(def) {
				t.Fatalf("line %s ranges=%d want %d", line, len(ranges), len(def))
			}
			for j, r := range ranges {
				d := def[j]
				// 温和带：边界在默认 ±30% 内（固定值行允许小宽度展开）
				if float64(r[0]) < float64(d[0])*0.7 || float64(r[0]) > float64(d[0])*1.3 ||
					float64(r[1]) < float64(d[1])*0.7 || float64(r[1]) > float64(d[1])*1.35 {
					t.Fatalf("line %s range %v outside mild band of default %v", line, r, d)
				}
				if r[1] < r[0] || (d[1] > d[0] && r[1] <= r[0]) {
					t.Fatalf("line %s empty range %v", line, r)
				}
			}
		}
	}
	if len(seen) < 190 {
		t.Fatalf("schemes not random enough: %d unique / 200", len(seen))
	}
}

func TestValidAnyTLSPaddingScheme(t *testing.T) {
	good := []string{"stop=8", "0=30-30", "1=100-400",
		"2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000",
		"3=9-9,500-1000", "4=500-1000", "5=500-1000", "6=500-1000", "7=500-1000"}
	if !validAnyTLSPaddingScheme(good) {
		t.Fatal("default scheme should be valid")
	}
	for _, bad := range [][]string{
		nil, {}, {"stop=8"}, {"0=abc"}, {"0=50-10"}, {"0=1-99999"},
		{"0=1-2", "0=3-4"}, {"x=1-2"}, {"stop=0", "0=1-2"}, {"0="},
		{"0=1-2;rm"}, {"64=1-2"},
	} {
		if validAnyTLSPaddingScheme(bad) {
			t.Errorf("scheme %v should be invalid", bad)
		}
	}
}

func anytlsSchemeOf(t *testing.T, out string) (in, outb []string) {
	t.Helper()
	cfg := readJSON(t, filepath.Join(out, "config.json"))
	for _, iv := range cfg["inbounds"].([]any) {
		m := iv.(map[string]any)
		if m["tag"] == "anytls-reality" {
			for _, v := range m["padding_scheme"].([]any) {
				in = append(in, v.(string))
			}
		}
	}
	ob := findOutbound(t, out, "anytls")
	if _, ok := ob["padding_scheme"]; ok {
		// sing-box anytls 出站无此字段，写了客户端 check 报错；
		// 方案由服务端协议内下发同步，出站不得携带
		t.Fatalf("outbound must not carry padding_scheme: %v", ob)
	}
	return in, in
}

// 新装无方案随机生成（只写入站，协议内下发客户端同步）；存量原样复用不轮换。
func TestGenAnyTLSPaddingSyncAndReuse(t *testing.T) {
	out := runGenParams(t, testParams())
	in, outb := anytlsSchemeOf(t, out)
	if !validAnyTLSPaddingScheme(in) {
		t.Fatalf("generated inbound scheme invalid: %v", in)
	}
	if strings.Join(in, "|") != strings.Join(outb, "|") {
		t.Fatalf("inbound/outbound scheme mismatch:\n%v\n%v", in, outb)
	}

	stored := []string{"stop=8", "0=28-34", "1=90-380",
		"2=420-480,c,520-960,c,480-1040,c,510-990,c,490-1010",
		"3=8-11,530-970", "4=470-1030", "5=510-980", "6=490-1020", "7=520-950"}
	p := testParams()
	p.AnyTLSPadding = stored
	out = runGenParams(t, p)
	in, outb = anytlsSchemeOf(t, out)
	if strings.Join(in, "|") != strings.Join(stored, "|") ||
		strings.Join(outb, "|") != strings.Join(stored, "|") {
		t.Fatalf("stored scheme not reused:\nin=%v\nout=%v", in, outb)
	}

	// 非法存量方案不复用，重新随机生成合法方案
	p.AnyTLSPadding = []string{"0=broken"}
	out = runGenParams(t, p)
	in, _ = anytlsSchemeOf(t, out)
	if !validAnyTLSPaddingScheme(in) || len(in) != 9 {
		t.Fatalf("invalid stored scheme should regenerate: %v", in)
	}
}

// derive 从存量 config 读回 padding_scheme；无方案/非法方案不读回。
func TestDeriveAnyTLSPadding(t *testing.T) {
	mk := func(t *testing.T, inbound string) *app {
		t.Helper()
		a := newApp()
		a.configDir = t.TempDir()
		if err := os.MkdirAll(filepath.Join(a.configDir, "conf"), 0o700); err != nil {
			t.Fatal(err)
		}
		cfg := `{"inbounds":[` + inbound + `]}`
		if err := os.WriteFile(a.configFile(), []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		a.deriveStateFromConfig()
		return a
	}
	a := mk(t, `{"type":"anytls","tag":"anytls-reality","listen_port":8443,`+
		`"users":[{"password":"x"}],`+
		`"padding_scheme":["stop=8","0=28-34","1=90-380","2=420-480,c,520-960,c,480-1040,c,510-990,c,490-1010","3=8-11,530-970","4=470-1030","5=510-980","6=490-1020","7=520-950"],`+
		`"tls":{"server_name":"gateway.icloud.com","reality":{"private_key":"x","short_id":["eeee5555"]}}}`)
	if len(a.derivedAnyTLSPad) != 9 || a.derivedAnyTLSPad[1] != "0=28-34" {
		t.Fatalf("derived padding = %v", a.derivedAnyTLSPad)
	}
	// 旧版无 padding_scheme：不读回，生成时随机
	a = mk(t, `{"type":"anytls","tag":"anytls-reality","listen_port":8443,"users":[{"password":"x"}]}`)
	if a.derivedAnyTLSPad != nil {
		t.Fatalf("no-scheme config derived %v", a.derivedAnyTLSPad)
	}
	// 非法方案不读回
	a = mk(t, `{"type":"anytls","tag":"anytls-reality","listen_port":8443,"users":[{"password":"x"}],"padding_scheme":["0=broken"]}`)
	if a.derivedAnyTLSPad != nil {
		t.Fatalf("invalid scheme derived %v", a.derivedAnyTLSPad)
	}
}
