package main

// 守护维护任务：日志轮转、隧道健康自愈、naive cert_200 临期重签。

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ---------- 日志轮转（copytruncate，超 5MB 保留尾部 1MB）----------

const (
	logRotateMaxSize  = 5 * 1024 * 1024 // 触发阈值 5MB
	logRotateKeepSize = 1 * 1024 * 1024 // 截断后保留尾部 1MB
	logRotateChunk    = 64 * 1024       // 分块搬运上限，不整段分配尾部/追加量
)

// copyRangeChunked 把 [src, src+n) 分块（每块 ≤len(buf)）搬到 dst。
func copyRangeChunked(f *os.File, src, dst, n int64, buf []byte) bool {
	for n > 0 {
		chunk := min(int64(len(buf)), n)
		if _, err := f.ReadAt(buf[:chunk], src); err != nil {
			return false
		}
		if _, err := f.WriteAt(buf[:chunk], dst); err != nil {
			return false
		}
		src += chunk
		dst += chunk
		n -= chunk
	}
	return true
}

var logRotateFiles = []string{"log/sing-box.log", "log/argo.log", "log/argo-ws.log", "log/agent.log"}

// rotateLogFile：文件超阈值时把尾部 keep 字节搬到文件头再截断（copytruncate）。
// sing-box/cloudflared/agent 自身均以 O_APPEND（shell >> / OpenRC output_log）
// 写日志，每次写都定位到当前 EOF，截断后新日志紧接保留尾部之后，不产生
// 空洞（稀疏）文件，也不需要重启服务或通知写进程重开 fd。
// 轮转期间写进程新追加的内容（快照大小之后的部分）一并搬到保留尾部之后，
// 只丢弃被截掉的头部旧日志。
func rotateLogFile(path string) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return // 文件不存在等：跳过
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() <= logRotateMaxSize {
		return
	}
	size := info.Size()
	buf := make([]byte, logRotateChunk)
	// 先分块扫一遍尾部：找首个换行对齐行边界（丢弃尾部第一行
	// 残缺部分），同时验整段可读——读失败在动笔前返回，文件
	// 原样不动（与原整段 ReadAt 失败语义一致）。
	tailStart := size - logRotateKeepSize
	newlineAt := int64(-1)
	for off := tailStart; off < size; {
		chunk := min(int64(len(buf)), size-off)
		if _, err := f.ReadAt(buf[:chunk], off); err != nil {
			return
		}
		if newlineAt < 0 {
			if i := bytes.IndexByte(buf[:chunk], '\n'); i >= 0 {
				newlineAt = off - tailStart + int64(i)
			}
		}
		off += chunk
	}
	if newlineAt >= 0 && newlineAt+1 < logRotateKeepSize {
		tailStart += newlineAt + 1
	}
	written := size - tailStart
	if !copyRangeChunked(f, tailStart, 0, written, buf) {
		return
	}
	// 搬运轮转期间新追加的内容，避免截断时丢掉。追加量再大也
	// 分块搬；中途失败 written 不前进，下面的 Truncate 会把
	// 已搬的半截一并切掉（与原整段搬失败语义一致）。
	for {
		cur, err := f.Stat()
		if err != nil || cur.Size() <= size {
			break
		}
		extra := cur.Size() - size
		if !copyRangeChunked(f, size, written, extra, buf) {
			break
		}
		written += extra
		size = cur.Size()
	}
	if err := f.Truncate(written); err != nil {
		return
	}
	log.Printf("日志轮转：%s %d -> %d 字节", path, info.Size(), written)
}

// ---------- 隧道健康自愈（临时域名 NXDOMAIN 自动重启换域名）----------

// dohEndpoint：系统解析失败时复核用的 DoH（Cloudflare 1.1.1.1 JSON API）。
// 变量而非 const，便于单元测试指向本地 mock。
var dohEndpoint = "https://1.1.1.1/dns-query"

// resolveDomainHealthy：系统解析器先查，成功即健康；失败再用 DoH 复核，
// DoH 有记录也算健康（本地解析故障不误判、不误重启）。
// 两边都失败（NXDOMAIN/无记录/网络不通）判定不健康。
func resolveDomainHealthy(domain string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if addrs, err := net.DefaultResolver.LookupHost(ctx, domain); err == nil && len(addrs) > 0 {
		return true
	}
	return dohResolveOK(domain)
}

// dohResolveOK：DoH 查 A，Status=0 且有 Answer 算健康；A 无记录再查 AAAA
// （防只有 AAAA 的域名误判）。NXDOMAIN（Status=3）/请求失败均不健康。
func dohResolveOK(domain string) bool {
	for _, qtype := range []string{"A", "AAAA"} {
		u := dohEndpoint + "?name=" + url.QueryEscape(domain) + "&type=" + qtype
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			return false
		}
		req.Header.Set("Accept", "application/dns-json")
		resp, err := dohHTTPClient.Do(req)
		if err != nil {
			return false
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return false
		}
		var ans struct {
			Status int `json:"Status"`
			Answer []struct {
				Type int `json:"type"`
			} `json:"Answer"`
		}
		if json.Unmarshal(body, &ans) != nil {
			return false
		}
		if ans.Status == 3 { // NXDOMAIN，不用再查 AAAA
			return false
		}
		if ans.Status == 0 && len(ans.Answer) > 0 {
			return true
		}
	}
	return false
}

// runRestartCmd：执行重启命令（逗号分隔 argv，不经 shell，避免引号拆分问题）。
// 脚本传如 rc-service,sing-box-argo,restart 或 systemctl,restart,argo。
func runRestartCmd(cmdStr string) error {
	var parts []string
	for _, p := range strings.Split(cmdStr, ",") {
		if p = strings.TrimSpace(p); p != "" {
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 {
		return fmt.Errorf("empty restart command")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, parts[0], parts[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", strings.Join(parts, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// tunnelHealthState：自愈状态机。check/restart/now 可注入，便于 mock 测试。
type tunnelHealthState struct {
	cooldown time.Duration
	check    func(domain string) bool // true=解析健康
	restart  func() error
	now      func() time.Time

	domain           string
	consecutiveFails int
	healAttempts     int // 连续自愈次数（新域名解析正常后清零）
	lastHeal         time.Time
	cooldownLogged   bool
	gaveUpLogged     bool
}

const (
	tunnelHealFailThreshold = 2 // 连续解析失败几次判定坏域名
	tunnelHealMaxAttempts   = 3 // 连续自愈失败几次停手
)

// step 处理一次周期检查。domain 为 .argo-domain 当前值，metricsDomain 为
// cloudflared metrics 现查域名：两者不一致（含 metrics 无响应=隧道没在跑、
// 可能被 sb -a 手动停）时跳过，不自愈。固定隧道域名直接跳过。
func (s *tunnelHealthState) step(domain, metricsDomain string) {
	if !validTempDomain(domain) {
		s.consecutiveFails = 0
		return
	}
	if metricsDomain != domain {
		// 隧道没在跑或域名刚变 watcher 还没回填：不判定，等下一轮
		s.consecutiveFails = 0
		s.domain = domain
		return
	}
	if domain != s.domain {
		// 域名变了（重启换新/手动重启）：失败计数按新域名重新算，
		// 自愈次数与冷却保留，新域名解析正常后才清零
		s.domain = domain
		s.consecutiveFails = 0
	}
	if s.check(domain) {
		if s.healAttempts > 0 {
			log.Printf("隧道自愈：新域名 %s 解析正常，计数清零", domain)
		}
		s.consecutiveFails = 0
		s.healAttempts = 0
		s.lastHeal = time.Time{}
		s.cooldownLogged = false
		s.gaveUpLogged = false
		return
	}
	s.consecutiveFails++
	if !(s.healAttempts >= tunnelHealMaxAttempts && s.gaveUpLogged) {
		shown := s.consecutiveFails
		if shown > tunnelHealFailThreshold {
			shown = tunnelHealFailThreshold
		}
		log.Printf("隧道健康检查：%s 解析失败（连续 %d/%d）", domain, shown, tunnelHealFailThreshold)
	}
	if s.consecutiveFails < tunnelHealFailThreshold {
		return
	}
	if s.healAttempts >= tunnelHealMaxAttempts {
		if !s.gaveUpLogged {
			s.gaveUpLogged = true
			log.Printf("隧道自愈：已连续重启 %d 次域名仍解析失败，停手不再重启（手动排查：cloudflared 日志/网络，或改固定隧道）", s.healAttempts)
		}
		return
	}
	now := s.now()
	if !s.lastHeal.IsZero() && now.Sub(s.lastHeal) < s.cooldown {
		if !s.cooldownLogged {
			s.cooldownLogged = true
			log.Printf("隧道自愈：%s 仍解析失败，但距上次自愈不足 %s，冷却中暂不重启", domain, s.cooldown)
		}
		return
	}
	s.healAttempts++
	s.lastHeal = now
	s.cooldownLogged = false
	s.consecutiveFails = 0 // 重启后按新域名重新连续判定
	log.Printf("隧道自愈：%s 连续解析失败，重启 cloudflared 换新域名（第 %d/%d 次）", domain, s.healAttempts, tunnelHealMaxAttempts)
	if err := s.restart(); err != nil {
		log.Printf("隧道自愈：重启命令失败：%v", err)
	}
}

// ---------- naive cert_200 临期自动重签 ----------
// cert_200 是 200 天自签且整证钉进 naive 链接/outbound；临期（<7 天）或已过期时
// 重签同 SAN 证书，同步替换 sub/ 产物里的旧证书（PEM 行、链接内
// tls_certificate 编码形态），重算 b64，再重启 sing-box 使新证书生效。
// 重签复用 cert.go 的 ensureCert200（随机 tmp 生成、验新证与私钥
// 配对/SAN/有效期后才 rename 替换，不再在守护里另拼 openssl 与
// 可预测 tmp）；守护以旧证书 SAN 为 SNI 构造 app 调用。
// certPending 重签后未完成的同步/重启：同步或重启失败时保留旧/新 PEM，
// 下一周期（调度器 10 分钟后）重试，不因新证书已不临期而把失败吞掉。
// 只存内存：守护重启后若仍未同步，订阅里旧证书与服务端新证书不一致，
// 需重跑 generate-config（日志里已提示）。
var certPending *struct {
	oldPEM, newPEM []byte
	synced         bool // sub/ 产物已同步，只剩重启 sing-box
}

// renewCert200Checked 返回 (本次是否新重签, 错误)；错误非空时调度器
// 缩短到 10 分钟重试。没装 naive/未临期是 (false, nil) 正常路径。
// 重签+同步全程持 state 锁，与 generate 落盘段、watcher 互斥
// （守护只拿 state 锁、永不拿 CLI 锁，锁序恒 CLI->state 不死锁）；
// sing-box 重启在锁外做，不堵 generate 落盘。
func renewCert200Checked() (bool, error) {
	certPath := filepath.Join(cfg.configDir, "cert/cert_200.pem")
	lock, err := acquireStateLock(cfg.configDir)
	if err != nil {
		log.Printf("cert_200 检查失败（拿不到状态锁，下周期重试）：%v", err)
		return false, err
	}
	renewed, sni, err := renewCert200Locked(certPath)
	unlockFlock(lock)
	if err != nil {
		return renewed, err
	}
	if certPending == nil {
		return renewed, nil // 未临期/没装 naive，无待办
	}
	if err := restartSingBoxForCert(certPath); err != nil {
		return renewed, err
	}
	if renewed {
		expiry := ""
		if c := parseCertFile(certPath); c != nil {
			expiry = c.NotAfter.Format("2006-01-02")
		}
		log.Printf("cert_200 临期已自动重签并重启 sing-box（SAN=%s，新到期 %s），订阅产物已同步新证书", sni, expiry)
	}
	return renewed, nil
}

// renewCert200Locked 持 state 锁执行：处理 pending 同步，或临期
// 重签+同步。返回 (本次是否新重签, SNI, 错误)；同步成功后
// certPending.synced=true，待锁外重启 sing-box 后清 pending。
func renewCert200Locked(certPath string) (bool, string, error) {
	if certPending != nil {
		if err := syncCertRenewLocked(); err != nil {
			return false, "", err
		}
		return false, "", nil
	}
	old := parseCertFile(certPath)
	if old == nil {
		return false, "", nil // 没装 naive 或证书不存在，生成流程负责
	}
	if time.Until(old.NotAfter) > 7*24*time.Hour {
		return false, "", nil
	}
	sni := ""
	if len(old.DNSNames) > 0 {
		sni = old.DNSNames[0]
	} else {
		sni = old.Subject.CommonName
	}
	if sni == "" || !validDomainName(sni) {
		err := fmt.Errorf("cert_200 临期但读不到合法 SAN/CN，无法自动重签，请重跑 generate-config")
		log.Printf("%v", err)
		return false, "", err
	}
	keyPath := filepath.Join(cfg.configDir, "cert/key.pem")
	if _, err := os.Stat(keyPath); err != nil {
		err := fmt.Errorf("cert_200 临期但私钥 %s 不存在，无法自动重签，请重跑 generate-config", keyPath)
		log.Printf("%v", err)
		return false, "", err
	}
	oldPEM, err := os.ReadFile(certPath)
	if err != nil {
		log.Printf("cert_200 自动重签失败（读旧证书，下周期重试）：%v", err)
		return false, "", err
	}
	// 复用 ensureCert200：以旧 SAN 为 SNI，它负责随机 tmp 生成、
	// 验新证（配对/SAN/有效期）后 rename 替换。失败时它走
	// certFatal 退出进程，服务管理器 respawn 后下周期再查；
	// 上面已预检 SNI/私钥存在，正常路径不会触发。
	a := &app{
		configDir: cfg.configDir,
		sni:       sni,
		out:       os.Stderr,
		errOut:    os.Stderr,
		logFile:   filepath.Join(cfg.configDir, "log/agent.log"),
	}
	a.ensureCert200()
	newPEM, err := os.ReadFile(certPath)
	if err != nil {
		log.Printf("cert_200 自动重签失败（读新证书，下周期重试）：%v", err)
		return false, "", err
	}
	if bytes.Equal(oldPEM, newPEM) {
		// ensureCert200 判定无需重签（如刚被 generate 换过新证）：
		// 证书未变则无同步待办，不报假成功也不误重启
		if c := parseCertFile(certPath); c != nil && time.Until(c.NotAfter) > 7*24*time.Hour {
			return false, sni, nil
		}
		err := fmt.Errorf("cert_200 临期但重签未产生新证书，请重跑 generate-config")
		log.Printf("%v", err)
		return false, "", err
	}
	// 同步/重启前再验新证：SAN 须含原 SNI、有效期须脱离临期、
	// 须与私钥配对；验不过不把坏证书同步进订阅（ensureCert200
	// 已在 rename 前验过，这里是守护侧最后一道闸）。
	if err := verifyRenewedCert200(certPath, keyPath, sni); err != nil {
		log.Printf("cert_200 新证书校验不通过，未同步订阅（下周期重试，也可重跑 generate-config）：%v", err)
		return true, sni, err
	}
	certPending = &struct {
		oldPEM, newPEM []byte
		synced         bool
	}{oldPEM: oldPEM, newPEM: newPEM}
	if err := syncCertRenewLocked(); err != nil {
		return true, sni, err // 已重签但同步未完成，下周期凭 certPending 重试
	}
	return true, sni, nil
}

// verifyRenewedCert200 守护侧复核重签结果：可解析、SAN 含 SNI、
// 有效期 >7 天、与私钥配对。
func verifyRenewedCert200(certPath, keyPath, sni string) error {
	c := parseCertFile(certPath)
	if c == nil {
		return fmt.Errorf("新 cert_200 不可解析")
	}
	sanOK := false
	for _, d := range c.DNSNames {
		if d == sni {
			sanOK = true
		}
	}
	if !sanOK {
		return fmt.Errorf("新 cert_200 SAN %v 不含 %s", c.DNSNames, sni)
	}
	if time.Until(c.NotAfter) <= 7*24*time.Hour {
		return fmt.Errorf("新 cert_200 仍临期（到期 %s）", c.NotAfter.Format("2006-01-02"))
	}
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		return fmt.Errorf("新 cert_200 与私钥不配对：%w", err)
	}
	return nil
}

// syncCertRenewLocked 持 state 锁把 sub/ 产物里的旧证书换成新证书
// 并重算 b64；任一步失败保留 certPending 未同步状态返回错误。
func syncCertRenewLocked() error {
	if certPending == nil || certPending.synced {
		return nil
	}
	oldPEM, newPEM := certPending.oldPEM, certPending.newPEM
	// 循环外预算三种形态（整 PEM / jqURI 编码 / 逐行）并拼成
	// 单趟 Replacer：pair 顺序即原逐趟 ReplaceAll 顺序（整 PEM
	// 先于 jqURI 先于逐行），同位置多形态可匹配时 Replacer 按
	// pair 顺序优先，整 PEM/jqURI 形态起始更早而整段消费，
	// 内含的旧行不会被二次替换——与原顺序等价。原逐文件重复
	// 算 jqURI/切行一并省掉。
	oldStr, newStr := string(oldPEM), string(newPEM)
	var pairs []string
	if oldStr != "" {
		pairs = append(pairs, oldStr, newStr, jqURI(oldStr), jqURI(newStr))
	}
	oldLines := strings.Split(strings.TrimSpace(oldStr), "\n")
	newLines := strings.Split(strings.TrimSpace(newStr), "\n")
	for i, ol := range oldLines {
		if i < len(newLines) && ol != "" {
			pairs = append(pairs, ol, newLines[i])
		}
	}
	replacer := strings.NewReplacer(pairs...)
	var errs errCollector
	var txtBytes []byte // 与磁盘一致的 txt 字节，同 refreshTempDomainFiles
	for _, name := range []string{"sub/subscription.txt", "sub/sing-box.json", "sub/subscription-info.txt"} {
		fp := filepath.Join(cfg.configDir, name)
		data, err := os.ReadFile(fp)
		if err != nil {
			errs.addUnlessNotExist(err)
			continue
		}
		if name == "sub/subscription.txt" {
			txtBytes = data
		}
		s := replacer.Replace(string(data))
		if s != string(data) {
			if err := writeFileAtomic(fp, []byte(s), 0o600); err != nil {
				errs.add(err)
			} else if name == "sub/subscription.txt" {
				txtBytes = []byte(s)
			}
		}
	}
	errs.add(recomputeB64(cfg.configDir, txtBytes))
	if errs.err != nil {
		log.Printf("cert_200 已重签但订阅产物同步失败（下周期重试）：%v", errs.err)
		return errs.err
	}
	certPending.synced = true
	return nil
}

// restartSingBoxForCert 同步完成后（锁外）重启 sing-box 使新证书
// 生效；失败保留 certPending，下周期只重试重启不清同步进度。
func restartSingBoxForCert(certPath string) error {
	restart := "systemctl,restart,sing-box"
	if _, err := os.Stat("/etc/init.d/sing-box"); err == nil {
		restart = "rc-service,sing-box,restart"
	}
	if err := runRestartCmd(restart); err != nil {
		expiry := ""
		if c := parseCertFile(certPath); c != nil {
			expiry = c.NotAfter.Format("2006-01-02")
		}
		log.Printf("cert_200 已重签（新到期 %s）但 sing-box 重启失败（下周期重试，也可手动重启）：%v", expiry, err)
		return err
	}
	certPending = nil
	return nil
}
