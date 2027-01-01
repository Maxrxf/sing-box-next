package main

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// 下载安装：sing-box 版本探测、SHA256 校验下载、tar 解包安装。

// ---------- 版本探测 ----------
func versionCompare(a, b string) int {
	pa := strings.FieldsFunc(a, func(r rune) bool { return r == '.' || r == '-' })
	pb := strings.FieldsFunc(b, func(r rune) bool { return r == '.' || r == '-' })
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y string
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		nx, ex := strconv.Atoi(x)
		ny, ey := strconv.Atoi(y)
		if ex == nil && ey == nil {
			if nx != ny {
				if nx < ny {
					return -1
				}
				return 1
			}
			continue
		}
		// 无后缀（正式版）> 有后缀（预发布）
		if x == "" && y != "" {
			return 1
		}
		if y == "" && x != "" {
			return -1
		}
		if c := strings.Compare(x, y); c != 0 {
			return c
		}
	}
	return 0
}
func maxVersion(vs []string) string {
	if len(vs) == 0 {
		return ""
	}
	max := vs[0]
	for _, v := range vs[1:] {
		if versionCompare(v, max) > 0 {
			max = v
		}
	}
	return max
}

// validVersionParts ^[0-9]+(\.[0-9]+){parts-1}(-[0-9A-Za-z.-]+)?$
// （suffix=false 时无后缀组，即 stable 版/脚本版形态）。
func validVersionParts(s string, parts int, suffix bool) bool {
	i := 0
	for part := 0; part < parts; part++ {
		start := i
		for i < len(s) && isDigitB(s[i]) {
			i++
		}
		if i == start {
			return false
		}
		if part < parts-1 {
			if i >= len(s) || s[i] != '.' {
				return false
			}
			i++
		}
	}
	if i == len(s) {
		return true
	}
	return suffix && s[i] == '-' && charsetOK(s[i+1:], ".-", 1, -1)
}

// scanVersionNum [0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)? 首个匹配
func scanVersionNum(s string) string {
	for i := 0; i < len(s); i++ {
		if !isDigitB(s[i]) {
			continue
		}
		j, ok := i, true
		for part := 0; part < 3; part++ {
			start := j
			for j < len(s) && isDigitB(s[j]) {
				j++
			}
			if j == start {
				ok = false
				break
			}
			if part < 2 {
				if j >= len(s) || s[j] != '.' {
					ok = false
					break
				}
				j++
			}
		}
		if !ok {
			continue
		}
		if j < len(s) && s[j] == '-' {
			k := j + 1
			for k < len(s) && (isAlnumB(s[k]) || s[k] == '.' || s[k] == '-') {
				k++
			}
			if k > j+1 {
				j = k
			}
		}
		return s[i:j]
	}
	return ""
}

// atomTags releases/tag/v([0-9][^"<]*) 全部捕获（匹配间不重叠）
func atomTags(body string) []string {
	const prefix = "releases/tag/v"
	var res []string
	for from := 0; ; {
		i := strings.Index(body[from:], prefix)
		if i < 0 {
			return res
		}
		i += from
		start := i + len(prefix)
		if start >= len(body) || !isDigitB(body[start]) {
			from = i + 1
			continue
		}
		end := start + 1
		for end < len(body) && body[end] != '"' && body[end] != '<' {
			end++
		}
		res = append(res, body[start:end])
		from = end
	}
}

// apiTags "tag_name":\s*"v([^"]*)" 全部捕获（匹配间不重叠）
func apiTags(body string) []string {
	const prefix = `"tag_name":`
	var res []string
	for from := 0; ; {
		i := strings.Index(body[from:], prefix)
		if i < 0 {
			return res
		}
		i += from
		j := skipWS(body, i+len(prefix))
		if j+1 < len(body) && body[j] == '"' && body[j+1] == 'v' {
			if k := strings.IndexByte(body[j+2:], '"'); k >= 0 {
				res = append(res, body[j+2:j+2+k])
				from = j + 2 + k + 1
				continue
			}
		}
		from = i + 1
	}
}

func httpGetMirrors(url string) string {
	body := ""
	fetchViaMirrors(url, 15*time.Second, 1<<20, func(u string, b []byte) (bool, error) {
		body = string(b)
		return body != "", nil
	})
	return body
}

func (a *app) atomVersions(stableOnly bool) []string {
	body := httpGetMirrors("https://github.com/SagerNet/sing-box/releases.atom")
	var out []string
	for _, v := range atomTags(body) {
		if validVersionParts(v, 3, !stableOnly) {
			out = append(out, v)
		}
	}
	return out
}

// latestVersion atom 优先、API 兜底；stableOnly 只认正式版
func (a *app) latestVersion(stableOnly bool) string {
	if v := maxVersion(a.atomVersions(stableOnly)); v != "" {
		return v
	}
	if stableOnly {
		body := httpGetMirrors("https://api.github.com/repos/SagerNet/sing-box/releases/latest")
		if tags := apiTags(body); len(tags) > 0 && validVersionParts(tags[0], 3, false) {
			return tags[0]
		}
		a.warnf("atom 和 API 都抓不到最新稳定版，用 fallback：v%s", fallbackVersion)
		return fallbackVersion
	}
	body := httpGetMirrors("https://api.github.com/repos/SagerNet/sing-box/releases?per_page=20")
	var out []string
	for _, v := range apiTags(body) {
		if validVersionParts(v, 3, true) {
			out = append(out, v)
		}
	}
	return maxVersion(out)
}
func (a *app) getLatestStable() string { return a.latestVersion(true) }
func (a *app) getLatestAny() string    { return a.latestVersion(false) }
func (a *app) installedVersion() string {
	if st, err := os.Stat(a.binPath); err != nil || st.Mode()&0o111 == 0 {
		return ""
	}
	out := cmdOut(a.binPath, "version")
	first := strings.SplitN(out, "\n", 2)[0]
	if m := scanVersionNum(first); m != "" {
		return m
	}
	return ""
}

// ---------- 下载 ----------
// sha256File 文件 SHA256 hex；失败返回空。
func sha256File(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// githubAssetDigest 取 GitHub release 资产的官方 digest（sha256:...），
// tag 为 "vX.Y.Z" 或 "latest"。取不到/格式非法返回空，调用方
// downloadBinarySHA 对空哈希 fail-closed 拒绝下载，不降级。
// 只缓存成功取到的 digest：空结果不缓存，API 限流/网络抖动后
// 同进程重试能重新查询，不被一次失败钉死。
var (
	assetDigestCache   = map[string]string{}
	assetDigestCacheMu sync.Mutex
	// githubAPIBase 仅测试改指 httptest TLS 假 API，生产恒官方。
	githubAPIBase = "https://api.github.com"
)

func githubAssetDigest(repo, tag, asset string) string {
	key := repo + "@" + tag + "/" + asset
	assetDigestCacheMu.Lock()
	v, ok := assetDigestCache[key]
	assetDigestCacheMu.Unlock()
	if ok {
		return v
	}
	api := githubAPIBase + "/repos/" + repo + "/releases/tags/" + tag
	if tag == "latest" {
		api = githubAPIBase + "/repos/" + repo + "/releases/latest"
	}
	digest := ""
	fetchViaMirrors(api, 15*time.Second, 4<<20, func(u string, body []byte) (bool, error) {
		var rel struct {
			Assets []struct {
				Name   string `json:"name"`
				Digest string `json:"digest"`
			} `json:"assets"`
		}
		if json.Unmarshal(body, &rel) != nil {
			return false, nil
		}
		for _, as := range rel.Assets {
			if as.Name == asset {
				if d := strings.TrimPrefix(as.Digest, "sha256:"); isSHA256Hex(d) {
					digest = strings.ToLower(d)
				}
			}
		}
		return digest != "", nil
	})
	if digest != "" {
		assetDigestCacheMu.Lock()
		assetDigestCache[key] = digest
		assetDigestCacheMu.Unlock()
	}
	return digest
}

// downloadBinarySHA fail-closed：expectedSHA 缺失/格式非法即拒绝下载
// 与执行（不再警告降级）；哈希先于 chmod/执行校验，镜像只作传输
// 不作信任源。下载源 https-only（与引导脚本一致，http 拒绝报错）。
// tmp 为同目录随机名，rename 原子替换（运行中二进制不触发 ETXTBSY）。
func (a *app) downloadBinarySHA(url, dest string, verify func(string) bool, expectedSHA string) bool {
	if url == "" || dest == "" {
		return false
	}
	if err := validateHTTPSURL(url); err != nil {
		a.errf("下载地址非法，拒绝下载：%v", err)
		a.fixf("下载源须为 https://（agent 用 --agent-url https://... 指定，镜像 SB_GH_MIRROR 亦须 https 或设 none 禁用）")
		return false
	}
	if !isSHA256Hex(expectedSHA) {
		a.errf("未取得上游 SHA256 校验和（%s），拒绝下载/执行未验证内容（fail-closed，不降级）", url)
		a.fixf("检查网络与 GitHub API 可达性（API 限流/镜像异常都会取不到 digest 或 SHA256SUMS），稍后重试；或手动从上游下载并核对 SHA256 后放到 %s", dest)
		return false
	}
	if verify == nil {
		verify = func(p string) bool {
			st, err := os.Stat(p)
			return err == nil && st.Size() > 0
		}
	}
	urls := mirrorURLs(url)
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		a.errf("创建下载目录失败 %s：%v", filepath.Dir(dest), err)
		return false
	}
	tmp := atomicTmpPath(dest)
	defer os.Remove(tmp)
	for i, u := range urls {
		if i > 0 {
			a.warnf("直连下载失败，改试镜像：%s", u)
		}
		os.Remove(tmp)
		if !a.httpDownload(u, tmp) {
			continue
		}
		if !strings.EqualFold(sha256File(tmp), expectedSHA) {
			a.warnf("SHA256 校验不通过，已丢弃该来源：%s", u)
			continue
		}
		if err := os.Chmod(tmp, 0o755); err != nil {
			a.warnf("下载文件 chmod 失败：%v", err)
			continue
		}
		if verify(tmp) {
			if err := os.Rename(tmp, dest); err == nil {
				syncDir(filepath.Dir(dest))
				return true
			} else {
				a.warnf("下载文件落盘失败 %s -> %s：%v", tmp, dest, err)
			}
		}
		a.warnf("下载校验失败：%s", u)
	}
	return false
}

// retryableStatus 状态码分类：408/429/5xx 与网络错误才重试同
// URL；其余 4xx 重试无意义，立即失败让调用方换镜像。
func retryableStatus(code int) bool {
	return code == 408 || code == 429 || code >= 500
}

// downloadStallTimeout 下载无进展上限（var 供测试缩短）：代替
// 总超时——慢速但持续传输不被误杀，挂死连接 60s 断开重试。
var downloadStallTimeout = 60 * time.Second

// downloadMaxDuration 单次下载绝对上限：持续有字节但涓滴
// 的连接也不能无限拖（64MB 上限下 30 分钟已远超正常慢传）。
var downloadMaxDuration = 30 * time.Minute

// downloadRetrySleep 重试间隔（var 供测试缩短）。
var downloadRetrySleep = 2 * time.Second

type stallReader struct {
	r    io.Reader
	last atomic.Int64
}

func (s *stallReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if n > 0 {
		s.last.Store(time.Now().UnixNano())
	}
	return n, err
}

func (a *app) httpDownload(url, dest string) bool {
	const maxDownload = 64 << 20
	if !strings.HasPrefix(url, "https://") {
		return false // https-only 兜底（调用方已校验，镜像亦然）
	}
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(downloadRetrySleep)
		}
		ctx, cancel := context.WithCancel(context.Background())
		sr := &stallReader{}
		sr.last.Store(time.Now().UnixNano())
		done := make(chan struct{})
		go func() {
			tick := time.NewTicker(downloadStallTimeout / 6)
			defer tick.Stop()
			for {
				select {
				case <-done:
					return
				case <-tick.C:
					if time.Since(time.Unix(0, sr.last.Load())) > downloadStallTimeout {
						cancel()
						return
					}
				}
			}
		}()
		finish := func() { close(done); cancel() }
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			finish()
			return false
		}
		resp, err := secureHTTPClient(0).Do(req)
		if err != nil {
			finish()
			continue // 网络错误/停滞取消：重试
		}
		if resp.StatusCode != 200 {
			retry := retryableStatus(resp.StatusCode)
			resp.Body.Close()
			finish()
			if !retry {
				return false
			}
			continue
		}
		if resp.Request != nil && resp.Request.URL.Scheme != "https" {
			resp.Body.Close()
			finish()
			return false // 降级重定向（CheckRedirect 已拦，双保险）
		}
		if resp.ContentLength > maxDownload {
			resp.Body.Close()
			finish()
			return false
		}
		// dest 是同目录随机 tmp：每试先删后 O_EXCL 新建，防预置
		// symlink/普通文件被截断跟随（不走可预测 tmp 路径）。
		os.Remove(dest)
		f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			resp.Body.Close()
			finish()
			return false
		}
		sr.r = resp.Body
		n, err := io.Copy(f, io.LimitReader(sr, maxDownload+1))
		resp.Body.Close()
		finish()
		if err == nil && resp.ContentLength >= 0 && n != resp.ContentLength {
			err = io.ErrUnexpectedEOF // 截断不算成功，重试
		}
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil && n > maxDownload {
			os.Remove(dest)
			return false // 超 64MB 上限，异常源防填盘
		}
		if err == nil {
			return true
		}
	}
	return false
}
func verifyExecVersion(p string) bool {
	return cmdOK(p, "--version")
}

// maxSingboxBinSize tar 解压后 sing-box 二进制大小上限（防解压炸弹填盘）
const maxSingboxBinSize = 128 << 20

func (a *app) installSingboxTar(version, workDir string) bool {
	suffix := ""
	if isMusl() && (a.arch == "amd64" || a.arch == "arm64" || a.arch == "armv7") {
		suffix = "-musl"
	}
	base := fmt.Sprintf("sing-box-%s-linux-%s%s", version, a.arch, suffix)
	tarPath := filepath.Join(workDir, base+".tar.gz")
	// verify 传 nil（只验非空）：SHA 已把关完整性，tar 结构由
	// extractSingboxTar 解包时验，坏包同样拒绝且不动现有二进制。
	if !a.downloadBinarySHA(fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/v%s/%s.tar.gz", version, base), tarPath, nil, githubAssetDigest("SagerNet/sing-box", "v"+version, base+".tar.gz")) {
		return false
	}
	return a.extractSingboxTar(tarPath, base)
}

// tarNextHeader 读一个 512 字节 tar 头（name/typeflag/size），
// body 紧随其后由调用方消费/跳过。零块/EOF/坏校验和报错。
func tarNextHeader(r io.Reader) (string, byte, int64, error) {
	var hdr [512]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", 0, 0, err
	}
	cstr := func(b []byte) string {
		if i := strings.IndexByte(string(b), 0); i >= 0 {
			return string(b[:i])
		}
		return string(b)
	}
	name := cstr(hdr[0:100])
	if name == "" {
		return "", 0, 0, io.EOF // 零块结束
	}
	// 校验和：chksum 字段按空格计
	var sum int64
	for i, c := range hdr {
		if i >= 148 && i < 156 {
			sum += ' '
		} else {
			sum += int64(c)
		}
	}
	want, err := strconv.ParseInt(strings.Trim(cstr(hdr[148:156]), " "), 8, 64)
	if err != nil || want != sum {
		return "", 0, 0, fmt.Errorf("tar 头校验和不符")
	}
	if prefix := cstr(hdr[345:500]); prefix != "" && strings.HasPrefix(string(hdr[257:263]), "ustar") {
		name = prefix + "/" + name
	}
	var size int64
	if hdr[124]&0x80 != 0 { // base-256 大端
		for _, c := range hdr[125:136] {
			size = size<<8 | int64(c)
			if size > 1<<40 {
				return "", 0, 0, fmt.Errorf("tar 条目大小异常")
			}
		}
	} else {
		size, err = strconv.ParseInt(strings.Trim(cstr(hdr[124:136]), " "), 8, 64)
		if err != nil || size < 0 {
			return "", 0, 0, fmt.Errorf("tar 条目大小非法")
		}
	}
	return name, hdr[156], size, nil
}

// extractSingboxTar 从已校验 tar.gz 只提取 base/sing-box 普通
// 文件（异名/符号链接/目录条目一律跳过，防路径穿越与链接
// 攻击），大小上限防解压炸弹，验可执行后原子 rename 落位；
// 任一步失败现有 binPath 不动。独立成函数供守卫单测直测。
func (a *app) extractSingboxTar(tarPath, base string) bool {
	f, err := os.Open(tarPath)
	if err != nil {
		return false
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return false
	}
	// 手工 tar 头解析（archive/tar 整包 24KB 只为读一个条目）：
	// ustar 前缀、八进制/base-256 size、校验和都验，语义与
	// archive/tar 对本用途等价；条目/跳过总量封顶防解压炸弹。
	var skipped int64
	for entries := 0; entries < 1024; entries++ {
		name, typeflag, size, err := tarNextHeader(gz)
		if err != nil {
			return false
		}
		padded := (size + 511) / 512 * 512
		if name != base+"/sing-box" || (typeflag != '0' && typeflag != 0) {
			skipped += padded
			if skipped > 256<<20 {
				return false
			}
			if _, err := io.CopyN(io.Discard, gz, padded); err != nil {
				return false
			}
			continue
		}
		if size <= 0 || size > maxSingboxBinSize {
			a.errf("sing-box tar 内二进制大小异常（%d 字节，上限 %d），拒绝解压", size, maxSingboxBinSize)
			return false
		}
		if err := os.MkdirAll(filepath.Dir(a.binPath), 0o755); err != nil {
			a.errf("创建 sing-box 目录失败：%v", err)
			return false
		}
		// 解压到同目录随机 tmp、校验可执行后原子 rename：替换运行中
		// 二进制不触发 ETXTBSY，失败不动现有二进制。
		tmp := atomicTmpPath(a.binPath)
		out, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			a.errf("创建 sing-box 临时文件失败：%v", err)
			return false
		}
		n, err := io.Copy(out, io.LimitReader(gz, size))
		if err == nil && n != size {
			err = io.ErrUnexpectedEOF
		}
		if err == nil {
			err = out.Chmod(0o755)
		}
		if err == nil {
			err = out.Sync()
		}
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(tmp)
			a.errf("sing-box 解压落盘失败：%v", err)
			return false
		}
		if !cmdOK(tmp, "version") {
			os.Remove(tmp)
			a.errf("解压出的 sing-box 二进制无法执行（架构/libc 不匹配？），现有二进制未动")
			return false
		}
		if err := os.Rename(tmp, a.binPath); err != nil {
			os.Remove(tmp)
			a.errf("sing-box 二进制替换失败 %s：%v", a.binPath, err)
			return false
		}
		syncDir(filepath.Dir(a.binPath))
		return true
	}
	return false // 条目数超上限仍未找到目标
}

func (a *app) verifySingboxBin() bool {
	if cmdOK(a.binPath, "version") {
		return true
	}
	libc := "glibc"
	if isMusl() {
		libc = "musl"
	}
	a.errf("sing-box 二进制无法执行：%s（架构 %s，%s 系统）", a.binPath, strings.TrimSpace(cmdOut("uname", "-m")), libc)
	a.errf("多半是架构或 libc 不匹配。请把下面输出发给维护者：uname -m; cat /etc/os-release; file %s", a.binPath)
	return false
}

func (a *app) installSingbox(version string) bool {
	installed := a.installedVersion()
	if installed == version {
		a.logf("sing-box v%s 已经是最新，无需重装", version)
		return true
	}
	if installed != "" {
		a.infof("由 v%s 升级到 v%s", installed, version)
	} else {
		a.infof("安装 sing-box v%s", version)
	}
	tmp, err := os.MkdirTemp("", "sing-box-install-*")
	if err != nil {
		return false
	}
	defer os.RemoveAll(tmp)
	rc := true
	switch a.pkg {
	case "deb", "rpm":
		arch := a.arch
		if a.pkg == "deb" {
			if arch == "armv7" {
				arch = "armhf"
			} else if arch == "armv6" {
				arch = "armel"
			}
		} else {
			switch arch {
			case "amd64":
				arch = "x86_64"
			case "arm64":
				arch = "aarch64"
			case "armv7":
				arch = "armv7hl"
			case "armv6":
				arch = "armv6hl"
			default:
				arch = ""
			}
		}
		file := fmt.Sprintf("sing-box_%s_linux_%s.%s", version, arch, a.pkg)
		filePath := filepath.Join(tmp, file)
		if !a.downloadBinarySHA(fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/v%s/%s", version, file), filePath, nil, githubAssetDigest("SagerNet/sing-box", "v"+version, file)) {
			rc = false
		} else if a.pkg == "deb" {
			if runCmd("dpkg", "-i", filePath) != nil && runCmd("apt-get", "install", "-f", "-y", "-qq") != nil {
				rc = false
			}
		} else if runCmd("rpm", "-Uvh", filePath) != nil && runCmd("dnf", "install", "-y", filePath) != nil {
			rc = false
		}
	default:
		rc = a.installSingboxTar(version, tmp)
	}
	if rc && (a.pkg == "deb" || a.pkg == "rpm") {
		// 原子 rename 拷贝（不截断运行中二进制，避免 ETXTBSY）；失败上报
		if err := copyFileAtomicSys("/usr/bin/sing-box", a.binPath, 0o755); err != nil {
			a.errf("拷贝 /usr/bin/sing-box 到 %s 失败：%v", a.binPath, err)
			rc = false
		}
	}
	if rc && (a.pkg == "deb" || a.pkg == "rpm") && a.installedVersion() != version {
		// dpkg 失败+apt 无事成功会拷到旧二进制：版本不对改 tar 重装
		a.warnf("包安装后版本 %s 与目标 v%s 不符，改用 tar 包重装", strOr(a.installedVersion(), "未知"), version)
		rc = a.installSingboxTar(version, tmp)
	}
	if rc && !cmdOK(a.binPath, "version") {
		a.warnf("%s 无法执行，改用 tar 包重装（按架构/libc 选包）", a.binPath)
		rc = a.installSingboxTar(version, tmp)
	}
	if rc && !a.verifySingboxBin() {
		rc = false
	}
	if !rc {
		a.errf("sing-box v%s 下载/安装/验证失败", version)
		return false
	}
	a.logf("sing-box v%s 安装完成", a.installedVersion())
	return true
}

// agent 自动更新：GitHub Release asset VERSION（"vX.Y sb-agent vA.B.C"，
// 与二进制/SHA256SUMS 同 release 发布，latest/download 同目录推导）
// 与当前 scriptVersion 比对；新版下载对应架构二进制、SHA256SUMS
// 哈希 fail-closed 校验（取不到哈希拒绝更新，守护自动更新永不降级、
// 永不降版本）、校验 --version、备份旧二进制后原子替换、替换后
// 复验失败回滚，并重启守护服务。
// 手动 sb update-agent 立即更新；守护周期检查默认关，sb -d 第 14 项
// 或 --auto-update true 开启后每 24h 检查并自动更新。
//
// 下载源一律 https-only（与引导脚本一致）：agentURL、
// SB_AGENT_VERSION_URL、SB_GH_MIRROR 为 http 或非法 URL 时拒绝并
// 报错/忽略镜像，不走明文。自定义 agentURL 按同目录布局推导
// VERSION 与 SHA256SUMS，SHA256SUMS 条目名取 URL 文件名本身
// （{arch} 替换后），不要求必须叫 sb-agent-linux-{arch}。

const defaultVersionURL = "https://github.com/Maxrxf/sing-box-next/releases/latest/download/VERSION"

// validateHTTPSURL 下载源校验：只接受 https、须有 host、拒绝
// userinfo/fragment/空格控制字符。{arch} 占位符在校验前替换为
// amd64 探形（花括号本身不是合法 URL 字符）。引导脚本
// sing-box-install-optimized.sh 有等价 shell 校验，改规则两边同步。
func validateHTTPSURL(raw string) error {
	if raw == "" {
		return fmt.Errorf("URL 为空")
	}
	if strings.ContainsAny(raw, " \t\r\n") || hasControl(raw) {
		return fmt.Errorf("URL 含空格/控制字符：%q", raw)
	}
	probe := strings.ReplaceAll(raw, "{arch}", "amd64")
	u, err := url.Parse(probe)
	if err != nil {
		return fmt.Errorf("URL 解析失败 %q：%v", raw, err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("下载地址须为 https://（拒绝明文下载）：%s", raw)
	}
	if u.Host == "" {
		return fmt.Errorf("URL 缺 host：%s", raw)
	}
	if u.User != nil {
		return fmt.Errorf("URL 不得带 userinfo 凭证：%s", u.Redacted())
	}
	if u.Fragment != "" {
		return fmt.Errorf("URL 不得带 fragment：%s", raw)
	}
	return nil
}

// siblingURL 同目录文件 URL：把 agentURL 路径最后一段换成 name
// （query 丢弃）。推导不出（无文件名段）返回空。
func siblingURL(agentURL, name string) string {
	probe := strings.ReplaceAll(agentURL, "{arch}", "amd64")
	u, err := url.Parse(probe)
	if err != nil || u.Host == "" || path.Base(u.Path) == "." || path.Base(u.Path) == "/" {
		return ""
	}
	u.Path = path.Join(path.Dir(u.Path), name)
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// agentVersionURL 版本文件 URL：SB_AGENT_VERSION_URL 覆盖；否则取
// agent 下载 URL 同目录的 VERSION（自定义源按自家布局查版本，不
// 拿上游版本号校验自定义二进制）；推导不出时回退默认 Release。
func agentVersionURL(agentURL string) string {
	if v := os.Getenv("SB_AGENT_VERSION_URL"); v != "" {
		return v
	}
	if v := siblingURL(agentURL, "VERSION"); v != "" {
		return v
	}
	return defaultVersionURL
}

// mirrorURLs 直连 + GitHub 镜像 fallback（downloadBinarySHA 与版本
// 检查共用）。镜像须 https：SB_GH_MIRROR 为 http/非法时忽略镜像
// 并日志上报，只走直连（不降明文）。引导脚本 mirror_url 同逻辑，
// 改规则两边同步。
func mirrorURLs(rawURL string) []string {
	urls := []string{rawURL}
	mirror := envOr("SB_GH_MIRROR", "https://gh-proxy.com/")
	if mirror == "none" || mirror == "off" || mirror == "-" {
		mirror = ""
	}
	if mirror == "" {
		return urls
	}
	if err := validateHTTPSURL(mirror); err != nil {
		log.Printf("SB_GH_MIRROR 非法已忽略（只走直连）：%v；镜像须为 https:// 前缀或 none/off 禁用", err)
		return urls
	}
	if strings.HasPrefix(rawURL, "https://github.com/") ||
		strings.HasPrefix(rawURL, "https://raw.githubusercontent.com/") ||
		strings.HasPrefix(rawURL, "https://api.github.com/") {
		urls = append(urls, strings.TrimSuffix(mirror, "/")+"/"+rawURL)
	}
	return urls
}

// parseVersionFile 解析 "vX.Y sb-agent vA.B.C" -> (脚本版, agent 版)；
// 只写脚本版时 agent 版为空（校验只验可执行）。
func parseVersionFile(body string) (string, string) {
	fields := strings.Fields(body)
	if len(fields) == 0 {
		return "", ""
	}
	script := strings.TrimPrefix(fields[0], "v")
	if !validVersionParts(script, 2, false) {
		return "", "" // 畸形版本不参与比较，防每日重复下载重启
	}
	agent := ""
	for _, f := range fields[1:] {
		if strings.HasPrefix(f, "v") && scanVersionNum(f) == strings.TrimPrefix(f, "v") {
			agent = f
		}
	}
	return script, agent
}

// fetchViaMirrors 直连+镜像依次 GET（secureHTTPClient 禁降级），
// 200 时交 accept(u, body) 判定：accept 返回 true 即成功（返回
// nil）；返回 false 继续试下一镜像，其 error（非 nil）记为
// lastErr。网络错误/非 200 同样记 lastErr 并继续。全部失败返回
// lastErr（accept 恒 false 且 error 恒 nil 时可能为 nil，调用方
// 按自身语义处理，如 fetchAgentSHA 忽略）。
func fetchViaMirrors(rawURL string, timeout time.Duration, limit int64,
	accept func(u string, body []byte) (bool, error)) error {
	var lastErr error
	for _, u := range mirrorURLs(rawURL) {
		client := secureHTTPClient(timeout)
		resp, err := client.Get(u)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			lastErr = fmt.Errorf("%s 返回 %d", u, resp.StatusCode)
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		resp.Body.Close()
		if err != nil {
			lastErr = err // 截断/读错不吞，换镜像重试
			continue
		}
		if int64(len(body)) > limit {
			lastErr = fmt.Errorf("%s 内容超过 %d 字节上限", u, limit)
			continue
		}
		ok, aerr := accept(u, body)
		if ok {
			return nil
		}
		if aerr != nil {
			lastErr = aerr
		}
	}
	return lastErr
}

func fetchRemoteVersion(agentURL string) (string, string, error) {
	versionURL := agentVersionURL(agentURL)
	if err := validateHTTPSURL(versionURL); err != nil {
		return "", "", fmt.Errorf("版本文件地址非法：%w", err)
	}
	var script, agent string
	err := fetchViaMirrors(versionURL, 30*time.Second, 4096,
		func(u string, body []byte) (bool, error) {
			s, a := parseVersionFile(string(body))
			if s == "" {
				return false, fmt.Errorf("%s 内容无法解析", u)
			}
			script, agent = s, a
			return true, nil
		})
	if err != nil {
		return "", "", err
	}
	return script, agent, nil
}

// agentArch 当前架构的二进制后缀（只发布 amd64/arm64）
func agentArch() string {
	switch runtime.GOARCH {
	case "amd64", "arm64":
		return runtime.GOARCH
	}
	return ""
}

// parseSHA256SUMS 从 "hex  filename" 清单取指定文件哈希。
func parseSHA256SUMS(body, name string) string {
	for _, line := range strings.Split(body, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.TrimPrefix(fields[1], "*") == name && len(fields[0]) == 64 {
			return strings.ToLower(fields[0])
		}
	}
	return ""
}

// agentSHAEntry 自定义 agentURL 的 SHA256SUMS 位置与条目名：
// sums 在同目录，条目名是 {arch} 替换后的 URL 文件名。文件名
// 为空/推导不出返回 ok=false，调用方报具体原因而非误导查网络。
func agentSHAEntry(agentURL, arch string) (sumsURL, entry string, ok bool) {
	resolved := strings.ReplaceAll(agentURL, "{arch}", arch)
	u, err := url.Parse(resolved)
	if err != nil || u.Host == "" {
		return "", "", false
	}
	entry = path.Base(u.Path)
	if entry == "." || entry == "/" || entry == "" {
		return "", "", false
	}
	sumsURL = siblingURL(agentURL, "SHA256SUMS")
	return sumsURL, entry, sumsURL != ""
}

// fetchAgentSHA 从 agent 下载 URL 同目录的 SHA256SUMS 取对应文件
// 哈希；取不到返回空并日志说明具体环节，调用方 fail-closed 拒绝
// 下载/更新（不降级）。
func fetchAgentSHA(agentURL, arch string) string {
	sumsURL, entry, ok := agentSHAEntry(agentURL, arch)
	if !ok {
		log.Printf("agent 下载 URL 无法推导 SHA256SUMS 位置/条目名（须形如 https://host/目录/文件名，支持 {arch} 占位符）：%s", agentURL)
		return ""
	}
	// SHA 条目缺失不算终局：日志说明后继续试下一镜像（accept
	// 返回 false,nil），全部镜像都没有才返回空由调用方 fail-closed
	sha := ""
	_ = fetchViaMirrors(sumsURL, 15*time.Second, 64<<10,
		func(u string, body []byte) (bool, error) {
			if s := parseSHA256SUMS(string(body), entry); s != "" {
				sha = s
				return true, nil
			}
			log.Printf("SHA256SUMS（%s）里没有条目 %s，自定义 agent-url 须在同目录发布含该文件名的 SHA256SUMS", u, entry)
			return false, nil
		})
	return sha
}

// downloadAgentBinary 下载并原子替换 dest；SHA256SUMS 哈希取不到即
// fail-closed 拒绝（守护自动更新同样永不降级）。替换前备份旧二进制，
// 替换后复验 --version 失败则回滚旧版。失败不动/恢复现有 dest。
// dest 已有更高 agent 版本时拒绝降级覆盖。
func downloadAgentBinary(agentURL, dest, wantAgentVer string) bool {
	arch := agentArch()
	if arch == "" || agentURL == "" {
		return false
	}
	if err := validateHTTPSURL(agentURL); err != nil {
		log.Printf("agent 更新拒绝：%v", err)
		return false
	}
	sha := fetchAgentSHA(agentURL, arch)
	if !isSHA256Hex(sha) {
		log.Printf("agent 更新拒绝：未取得 SHA256SUMS 校验和（%s），fail-closed 不下载未验证二进制；检查网络/GitHub 可达性与同目录 SHA256SUMS 后重试", agentURL)
		return false
	}
	url := strings.ReplaceAll(agentURL, "{arch}", arch)
	destVer := agentVersionOf(dest)
	verify := func(p string) bool {
		out := cmdOutTimeout(10*time.Second, p, "--version")
		if !strings.Contains(out, "sb-agent") {
			return false
		}
		if wantAgentVer != "" && !strings.Contains(out, wantAgentVer) {
			return false
		}
		// 降级防护：下载到的版本低于现有 dest 不覆盖
		if destVer != "" {
			if got := scanVersionNum(out); got == "" ||
				versionCompare(got, strings.TrimPrefix(destVer, "v")) < 0 {
				log.Printf("agent 更新拒绝降级：下载版 %s 低于现有 %s（%s），现有二进制未动", got, destVer, dest)
				return false
			}
		}
		return true
	}
	// 备份旧二进制（同目录随机名），供替换后复验失败回滚
	backup := ""
	keepBackup := false
	if st, err := os.Stat(dest); err == nil && st.Mode().IsRegular() {
		backup = atomicTmpPath(dest + ".bak")
		if err := copyFileAtomicSys(dest, backup, 0o755); err != nil {
			log.Printf("agent 更新中止：备份旧二进制失败 %s：%v", dest, err)
			return false
		}
		defer func() {
			if !keepBackup {
				os.Remove(backup)
			}
		}()
	}
	a := &app{runtimeState: runtimeState{out: os.Stdout, errOut: os.Stderr, logFile: os.DevNull}}
	if !a.downloadBinarySHA(url, dest, verify, sha) {
		return false
	}
	if !verify(dest) {
		log.Printf("agent 更新后复验 --version 失败，回滚旧二进制")
		if backup != "" {
			if err := os.Rename(backup, dest); err != nil {
				// 保留备份供手动恢复，defer 不得删掉唯一旧版副本
				keepBackup = true
				log.Printf("agent 回滚失败（旧版备份保留在 %s）：%v，请手动 mv 回 %s", backup, err, dest)
			}
		} else {
			os.Remove(dest)
		}
		return false
	}
	return true
}

// updateAgentCore 检查并（有新版时）更新；返回 (已更新, 错误说明)。
// 全程持 .agent-update.lock 独占锁：守护周期检查与手动
// update-agent 并发时后到者直接报忙，不双写替换二进制。
func updateAgentCore(agentURL string, p paths) (bool, string) {
	if err := validateHTTPSURL(agentURL); err != nil {
		return false, fmt.Sprintf("agent 下载地址非法：%v", err)
	}
	if err := os.MkdirAll(p.configDir, 0o700); err != nil {
		return false, fmt.Sprintf("创建配置目录失败 %s：%v", p.configDir, err)
	}
	lock, err := tryFlockFile(p.agentUpdateLockFile(), 0)
	if err != nil {
		return false, "已有 agent 更新在进行（守护自动更新或另一个 sb update-agent），稍后重试"
	}
	defer unlockFlock(lock)
	remote, wantAgent, err := fetchRemoteVersion(agentURL)
	if err != nil {
		return false, fmt.Sprintf("查最新版失败：%v", err)
	}
	cur := strings.TrimPrefix(scriptVersion, "v")
	if versionCompare(remote, cur) <= 0 {
		return false, fmt.Sprintf("已是最新版 %s（Release v%s）", scriptVersion, remote)
	}
	dest := p.agentFile()
	if !downloadAgentBinary(agentURL, dest, wantAgent) {
		return false, fmt.Sprintf("下载/校验新版 v%s 失败，现有二进制未动", remote)
	}
	return true, fmt.Sprintf("已更新到 v%s", remote)
}

// sb update-agent：手动立即更新 + 重启守护
func (a *app) doUpdateAgent() int {
	a.checkRoot()
	a.loadLastArgs()
	if a.agentURL == "" || a.agentURL == "-" {
		a.errf("agent 下载 URL 已禁用（--agent-url -），无法自动更新")
		a.fixf("去掉 --agent-url - 恢复默认 Release 地址，或手动下载新版二进制覆盖 %s/sb-agent", a.configDir)
		return 1
	}
	if err := validateHTTPSURL(a.agentURL); err != nil {
		a.errf("agent 下载地址非法：%v", err)
		a.fixf("改用 https:// 地址（--agent-url https://.../sb-agent-linux-{arch}，同目录须有 VERSION 与 SHA256SUMS），或去掉 --agent-url 恢复默认 Release")
		return 1
	}
	a.infof("当前 %s（%s），检查 Release 最新版...", scriptVersion, agentVersion)
	updated, msg := updateAgentCore(a.agentURL, a.paths)
	if !updated {
		if strings.HasPrefix(msg, "已是最新版") {
			a.logf("%s", msg)
			return 0
		}
		a.errf("%s", msg)
		a.fixf("检查网络/GitHub 可达性后重跑 sb update-agent（直连失败会自动试镜像）")
		return 1
	}
	a.logf("sb-agent %s", msg)
	a.detectOS()
	if a.restartRegisteredService("agent", "sb-agent 守护进程", "sing-box-agent") {
		a.logf("守护进程已重启到新版")
	} else {
		a.warnf("守护服务重启失败或未注册，新二进制下次启动服务时生效")
	}
	return 0
}

// autoUpdateSource 每周期现读 last-args 解析自动更新源，优先级与
// CLI loadLastArgs 一致：last-args AGENT_URL 在场即以它为准（自定义
// 源不被上游默认覆盖），缺项才退回 SB_AGENT_URL 环境/默认 Release。
// 禁用哨兵（AGENT_URL 或环境为 ""/"-"，即 --agent-url -）与
// AUTO_UPDATE=false（服务定义 flag 是生成时烘焙的，last-args 后改
// 禁用也须生效）返回 skip 原因，本周期不查不更。AGENT_URL 非法
// （http/含控制字符）不在此回退上游：原样交 updateAgentCore 的
// https 校验拒绝，自定义源意图不被上游覆盖。
func (d *daemon) autoUpdateSource() (agentURL, skip string) {
	agentURL = envOr("SB_AGENT_URL", defaultAgentURL)
	autoOff := false
	if data, err := os.ReadFile(d.lastArgsFile()); err == nil {
		for len(data) > 0 {
			var line []byte
			line, data = nextLine(data)
			switch key, raw, _ := parseLastArgsLine(string(line)); key {
			case "AGENT_URL":
				agentURL = parseShellValue(raw) // 重复行后胜，同 loadLastArgs
			case "AUTO_UPDATE":
				autoOff = parseShellValue(raw) == "false"
			}
		}
	}
	if autoOff {
		return "", "last-args AUTO_UPDATE=false 已禁用"
	}
	if agentURL == "" || agentURL == "-" {
		return "", "agent 下载 URL 已禁用（--agent-url -）"
	}
	return normalizeAgentURL(agentURL), ""
}

// execSelf syscall.Exec 自替换的测试替身（生产恒 syscall.Exec）。
var execSelf = syscall.Exec

// daemonAutoUpdate 守护周期检查（开启时每 24h）：仅当远端版本高于
// 当前（updateAgentCore 内 versionCompare 把关，永不降版本）且
// SHA256SUMS 哈希校验通过（fail-closed，永不降级）才替换；替换后
// syscall.Exec 同路径新二进制自替换（argv/env 原样保持，监听/锁
// fd 均为 CLOEXEC，新进程可重绑 dispatch 口），不经 shell/init
// 重启、无 exit 0 后无人拉起的窗口。Exec 失败则不退出：旧进程
// 继续跑，下周期检查会重试（运行版仍低于远端，不误判已最新）。
func (d *daemon) daemonAutoUpdate() {
	agentURL, skip := d.autoUpdateSource()
	if skip != "" {
		log.Printf("agent 自动更新跳过：%s", skip)
		return
	}
	updated, msg := updateAgentCore(agentURL, d.paths)
	if !updated {
		log.Printf("agent 自动更新检查：%s", msg)
		return
	}
	log.Printf("agent 自动更新：%s，exec 新二进制自替换", msg)
	if err := execSelf(d.agentFile(), os.Args, os.Environ()); err != nil {
		log.Printf("agent 自动更新已替换二进制但 exec 自替换失败：%v；本进程继续运行旧版，下周期重试，也可手动重启 sing-box-agent 服务", err)
	}
}
