package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// mock 状态机：check 结果可控、restart 计数、now 可控
func newMockState(healthy map[string]bool) (*tunnelHealthState, *int, *time.Time) {
	restarts := 0
	now := time.Unix(1700000000, 0)
	s := &tunnelHealthState{
		cooldown: 5 * time.Minute,
		check:    func(d string) bool { return healthy[d] },
		restart:  func() error { restarts++; return nil },
		now:      func() time.Time { return now },
	}
	return s, &restarts, &now
}

const badDomain = "bad-one.trycloudflare.com"
const goodDomain = "good-one.trycloudflare.com"

// 坏域名连续 2 次失败触发重启；只失败 1 次不触发
func TestHealBadDomain(t *testing.T) {
	s, restarts, _ := newMockState(map[string]bool{})
	s.step(badDomain, badDomain)
	if *restarts != 0 {
		t.Fatalf("1 次失败不应重启，restarts=%d", *restarts)
	}
	s.step(badDomain, badDomain)
	if *restarts != 1 {
		t.Fatalf("连续 2 次失败应重启 1 次，restarts=%d", *restarts)
	}
}

// 好域名不触发
func TestHealGoodDomain(t *testing.T) {
	s, restarts, _ := newMockState(map[string]bool{goodDomain: true})
	for i := 0; i < 5; i++ {
		s.step(goodDomain, goodDomain)
	}
	if *restarts != 0 {
		t.Fatalf("好域名不应重启，restarts=%d", *restarts)
	}
}

// 固定隧道域名不自愈
func TestHealFixedDomainSkipped(t *testing.T) {
	s, restarts, _ := newMockState(map[string]bool{})
	for i := 0; i < 5; i++ {
		s.step("sub.example.com", "sub.example.com")
	}
	if *restarts != 0 {
		t.Fatalf("固定域名不应重启，restarts=%d", *restarts)
	}
}

// metrics 无响应（隧道被手动停）不自愈；metrics 域名不一致也不判定
func TestHealMetricsGuard(t *testing.T) {
	s, restarts, _ := newMockState(map[string]bool{})
	for i := 0; i < 5; i++ {
		s.step(badDomain, "")
	}
	for i := 0; i < 5; i++ {
		s.step(badDomain, "other.trycloudflare.com")
	}
	if *restarts != 0 {
		t.Fatalf("metrics 守卫下不应重启，restarts=%d", *restarts)
	}
}

// 限流：冷却 5 分钟内不重复重启；冷却过后可再重启；连续 3 次后停手；
// 新域名解析正常后计数清零，可再次自愈
func TestHealRateLimitAndGiveUp(t *testing.T) {
	healthy := map[string]bool{}
	s, restarts, now := newMockState(healthy)
	fail2 := func(d string) { s.step(d, d); s.step(d, d) }

	fail2(badDomain) // 第 1 次自愈
	if *restarts != 1 {
		t.Fatalf("应自愈 1 次，restarts=%d", *restarts)
	}
	// 冷却内：新域名仍坏，连续失败也不重启
	*now = now.Add(2 * time.Minute)
	fail2("bad-two.trycloudflare.com")
	fail2("bad-two.trycloudflare.com")
	if *restarts != 1 {
		t.Fatalf("冷却内不应重启，restarts=%d", *restarts)
	}
	// 冷却过：第 2 次自愈（失败计数已累计，下一次失败检查即触发）
	*now = now.Add(4 * time.Minute)
	s.step("bad-two.trycloudflare.com", "bad-two.trycloudflare.com")
	if *restarts != 2 {
		t.Fatalf("冷却后应自愈第 2 次，restarts=%d", *restarts)
	}
	// 第 3 次自愈
	*now = now.Add(6 * time.Minute)
	fail2("bad-three.trycloudflare.com")
	if *restarts != 3 {
		t.Fatalf("应自愈第 3 次，restarts=%d", *restarts)
	}
	// 停手：再坏也不重启
	*now = now.Add(6 * time.Minute)
	fail2("bad-four.trycloudflare.com")
	fail2("bad-four.trycloudflare.com")
	if *restarts != 3 {
		t.Fatalf("连续 3 次后应停手，restarts=%d", *restarts)
	}
	// 新域名解析正常：计数清零
	healthy[goodDomain] = true
	s.step(goodDomain, goodDomain)
	if s.healAttempts != 0 {
		t.Fatalf("健康后 healAttempts 应清零，=%d", s.healAttempts)
	}
	// 清零后坏域名可再次自愈（且不受旧冷却限制）
	fail2(badDomain)
	if *restarts != 4 {
		t.Fatalf("清零后应可再次自愈，restarts=%d", *restarts)
	}
}

// DoH 复核：NXDOMAIN 不健康；有 Answer 健康；A 无记录查 AAAA
func TestDoHResolve(t *testing.T) {
	cases := []struct {
		name string
		body func(qtype string) string
		want bool
	}{
		{"nxdomain", func(string) string { return `{"Status":3}` }, false},
		{"a-answer", func(string) string {
			return `{"Status":0,"Answer":[{"name":"x","type":1,"data":"104.16.0.1"}]}`
		}, true},
		{"aaaa-only", func(q string) string {
			if q == "AAAA" {
				return `{"Status":0,"Answer":[{"name":"x","type":28,"data":"2606:4700::1"}]}`
			}
			return `{"Status":0}`
		}, true},
		{"no-record", func(string) string { return `{"Status":0}` }, false},
	}
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, c.body(r.URL.Query().Get("type")))
		}))
		old := dohEndpoint
		dohEndpoint = srv.URL
		got := dohResolveOK(badDomain)
		dohEndpoint = old
		srv.Close()
		if got != c.want {
			t.Errorf("%s: dohResolveOK=%v want %v", c.name, got, c.want)
		}
	}
}

// 重启命令逗号分隔 argv 执行
func TestRunRestartCmd(t *testing.T) {
	if err := runRestartCmd("true"); err != nil {
		t.Errorf("true 应成功: %v", err)
	}
	if err := runRestartCmd("false"); err == nil {
		t.Error("false 应失败")
	}
	if err := runRestartCmd(""); err == nil {
		t.Error("空命令应失败")
	}
}
