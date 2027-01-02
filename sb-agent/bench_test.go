package main

import (
	"fmt"
	"strings"
	"testing"
)

// 热路径 Benchmark（v7.50）：UA 判定/动态渲染//proc 解析是
// 每请求/每采样路径，手工扫描优化（v7.36）此前只有注释里的
// 实测数、无回归守卫。跑法：go test -bench . -benchmem -run '^$'
// 改热路径前后对比 ns/op 与 allocs/op，退化即红灯（人工判读，
// CI 不跑 benchmark 免噪声误报）。

var benchSink any

func BenchmarkIsSingBoxUA(b *testing.B) {
	for _, ua := range []string{
		"SFA (sing-box 1.15.0; android 35)",
		"Throne/1.0 (sing-box core)",
		"Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36",
	} {
		b.Run(ua[:min(12, len(ua))], func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				benchSink = isSingBoxUA(ua)
			}
		})
	}
}

func BenchmarkRenderLinks(b *testing.B) {
	d := &daemon{}
	d.serverIP = "140.150.227.151"
	var sb strings.Builder
	for i := 0; i < 7; i++ {
		fmt.Fprintf(&sb, "vless://uuid@140.150.227.151:5987%d?security=reality#node-%d\n", i, i)
	}
	data := []byte(sb.String())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSink = d.renderLinks(data, "example.com")
	}
}

func BenchmarkRenderSingBoxJSON(b *testing.B) {
	d := &daemon{}
	d.serverIP = "140.150.227.151"
	var sb strings.Builder
	sb.WriteString(`{"outbounds":[`)
	for i := 0; i < 7; i++ {
		fmt.Fprintf(&sb, `{"type":"vless","tag":"node-%d","server":"140.150.227.151","server_port":59876},`, i)
	}
	sb.WriteString(`{"type":"direct","tag":"direct"}]}`)
	data := []byte(sb.String())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSink = d.renderSingBoxJSON(data, "example.com")
	}
}

func BenchmarkParseListenSockets(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&sb, "%4d: 0100007F:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000000000000000 100 0 0 10 0\n", i, 1024+i, 10000+i)
	}
	fmt.Fprintf(&sb, "%4d: 0100007F:46A0 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 99999 1 0000000000000000 100 0 0 10 0\n", 2000)
	data := []byte(sb.String())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSink = parseListenSockets(data, 18080)
	}
}
