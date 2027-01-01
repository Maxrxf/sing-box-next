package main

// 临时隧道域名 watcher：轮询 metrics、域名变化刷新订阅产物。

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ---------- 临时域名 watcher ----------

// tempDomainRe 严格形态：单标签小写字母/数字/连字符（cloudflared
// quick tunnel 实际形态如 abc-def-ghi.trycloudflare.com），
// 拒绝多级子域、空标签、连字符开头/结尾、大写与尾随点等伪造形态。
var tempDomainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.trycloudflare\.com$`)

func validTempDomain(domain string) bool {
	return len(domain) <= 253 && tempDomainRe.MatchString(domain)
}

var tempDomainCandidateRe = regexp.MustCompile(`[A-Za-z0-9-]+\.trycloudflare\.com`)

func fetchTempDomainFrom(port int) string {
	// 属主精确判定 fail-closed：metrics 口（18083）监听者不是
	// uid=0 的 cloudflared（basename 精确匹配）、或有监听但属主
	// 不明时，不发请求、不采信其返回的域名（冒充者可把订阅/ws
	// 链接指向自己控制的临时域名）。无监听同样返回空，watcher
	// 下周期重试。
	if err := verifyMetricsPortOwner(port); err != nil {
		logPortOwnerReject(port, err)
		return ""
	}
	resp, err := localHTTPClient.Get(fmt.Sprintf("http://127.0.0.1:%d/quicktunnel", port))
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return ""
	}
	// quicktunnel 返回 {"hostname":"xxx.trycloudflare.com"}，优先 JSON 解析；
	// JSON 里有 hostname 但形态不合法时直接拒绝，不退回正文扫描捡别的域名。
	var qt struct {
		Hostname string `json:"hostname"`
	}
	if json.Unmarshal(body, &qt) == nil && qt.Hostname != "" {
		if validTempDomain(qt.Hostname) {
			return qt.Hostname
		}
		log.Printf("metrics 返回的临时域名形态不合法，已拒绝：%q", qt.Hostname)
		return ""
	}
	for _, cand := range tempDomainCandidateRe.FindAllString(string(body), -1) {
		if validTempDomain(cand) {
			return cand
		}
	}
	return ""
}

func readStateFile(name string) string {
	data, err := os.ReadFile(filepath.Join(cfg.configDir, name))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// refreshTempDomain：把 ws 占位符与旧临时域名替换为新域名，状态文件统一
// .argo-domain，并重算 subscription.b64。临时隧道模式 ws/sub 同域名，订阅
// 占位符一并刷；Token 模式订阅为固定域名、无订阅占位符，只刷 ws 链接，
// 旧域名只可能是旧 ws 临时域名，不会碰固定订阅域名。等价原 bash watcher。
func refreshTempDomain(domain string) error {
	return refreshTempDomainFiles(cfg.configDir, domain)
}

// errCollector firstErr 模式收敛：只记第一个错误，后续错误不覆盖
// （refreshTempDomainFiles 与 syncCertRenewLocked 共用；两处都是
// 逐文件尽力处理、任一失败整体报首错待下周期重试）。
type errCollector struct{ err error }

func (c *errCollector) add(err error) {
	if c.err == nil {
		c.err = err
	}
}

// addUnlessNotExist 文件不存在是正常跳过（未生成订阅等），不记错。
func (c *errCollector) addUnlessNotExist(err error) {
	if !errors.Is(err, os.ErrNotExist) {
		c.add(err)
	}
}

// recomputeB64 由 subscription.txt 字节重算 subscription.b64。
// txtBytes 非 nil 时直接用调用方已持有的、与磁盘一致的 txt 字节
// （写成功的新内容/未改动或写失败时磁盘上的旧内容），省重读；
// nil 时现读 txt（调用方没读到/没处理 txt 的路径）：txt 不存在
// 是正常跳过返回 nil，其余读错与 b64 写错原样返回（与原两处
// 内联逻辑逐字等价，写错不做 NotExist 过滤）。
func recomputeB64(dir string, txtBytes []byte) error {
	if txtBytes == nil {
		data, err := os.ReadFile(filepath.Join(dir, "sub/subscription.txt"))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		txtBytes = data
	}
	encoded := base64.StdEncoding.EncodeToString(txtBytes)
	return writeFileAtomic(filepath.Join(dir, "sub/subscription.b64"), []byte(encoded), 0o600)
}

// refreshTempDomainFiles 共享实现（守护 watcher 与 CLI applyTempDomain 共用）。
// 任一文件写失败都返回错误且不更新 .argo-domain：watcher 下一周期
// 见域名仍不一致会自动重试（替换本身幂等），不再吞错假装刷新成功。
func refreshTempDomainFiles(configDir, domain string) error {
	if !validTempDomain(domain) {
		err := fmt.Errorf("临时域名形态不合法，拒绝刷新：%q", domain)
		log.Printf("Argo 临时域名刷新失败（下周期重试）：%v", err)
		return err
	}
	lock, err := acquireStateLock(configDir)
	if err != nil {
		log.Printf("Argo 临时域名刷新失败（拿不到状态锁，下周期重试）：%v", err)
		return err
	}
	defer unlockFlock(lock)
	oldB, _ := os.ReadFile(filepath.Join(configDir, ".argo-domain"))
	old := strings.TrimSpace(string(oldB))
	replacements := []string{
		"TRY_CLOUDFLARE_WS", domain,
		"TRY_CLOUDFLARE_SUB", domain,
	}
	if old != "" && old != domain {
		replacements = append(replacements, old, domain)
	}
	replacer := strings.NewReplacer(replacements...)
	// 旧域名清扫：.argo-domain 丢失/与产物不一致时，产物里残留的
	// 任意旧临时域名也要换掉，否则只换占位符、旧域名留着却报
	// 成功且 .argo-domain 已更新，watcher 再也不会重试（假成功）。
	// sub/ 产物里出现的 *.trycloudflare.com 只可能是本隧道旧域名
	// （固定订阅域名不是 trycloudflare），整批替换安全。
	sweepStale := func(s string) string {
		return tempDomainCandidateRe.ReplaceAllStringFunc(s, func(cand string) string {
			if cand != domain && validTempDomain(cand) {
				return domain
			}
			return cand
		})
	}
	var errs errCollector
	// txtBytes 恒为与磁盘一致的 subscription.txt 字节（写成功取
	// 新内容，未改动/占位符未清/写失败取磁盘旧内容），供
	// recomputeB64 省重读且失败时 b64 不超前于 txt；txt 没读到
	// 时保持 nil，recomputeB64 现读兜底（与原重读语义一致）。
	var txtBytes []byte
	for _, name := range []string{"sub/subscription.txt", "sub/subscription-info.txt", "sub/sing-box.json"} {
		path := filepath.Join(configDir, name)
		info, err := os.Stat(path)
		if err != nil {
			errs.addUnlessNotExist(err)
			continue // 文件不存在（未生成订阅等）跳过
		}
		data, err := os.ReadFile(path)
		if err != nil {
			errs.add(err)
			continue
		}
		if name == "sub/subscription.txt" {
			txtBytes = data
		}
		updated := sweepStale(replacer.Replace(string(data)))
		if strings.Contains(updated, "TRY_CLOUDFLARE_WS") ||
			strings.Contains(updated, "TRY_CLOUDFLARE_SUB") {
			// 占位符没换干净不报成功：不更新 .argo-domain，下周期重试
			errs.add(fmt.Errorf("%s 仍含临时域名占位符，拒绝确认刷新", name))
			continue
		}
		if updated == string(data) {
			continue
		}
		if err := writeFileAtomic(path, []byte(updated), info.Mode().Perm()); err != nil {
			errs.add(err)
		} else if name == "sub/subscription.txt" {
			txtBytes = []byte(updated)
		}
	}
	errs.add(recomputeB64(configDir, txtBytes))
	if errs.err != nil {
		log.Printf("Argo 临时域名刷新失败（.argo-domain 未更新，下周期重试）：%v", errs.err)
		return errs.err
	}
	if err := writeFileAtomic(filepath.Join(configDir, ".argo-domain"), []byte(domain), 0o644); err != nil {
		log.Printf("Argo 临时域名刷新失败（写 .argo-domain，下周期重试）：%v", err)
		return err
	}
	log.Printf("Argo ws 临时隧道域名已刷新：%s", domain)
	return nil
}
