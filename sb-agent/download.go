package main

// 下载安装：sing-box 版本探测、SHA256 校验下载、tar 解包安装。

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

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
	sort.Slice(vs, func(i, j int) bool { return versionCompare(vs[i], vs[j]) < 0 })
	return vs[len(vs)-1]
}

var (
	atomTagRe    = regexp.MustCompile(`releases/tag/v([0-9][^"<]*)`)
	apiTagRe     = regexp.MustCompile(`"tag_name":\s*"v([^"]*)"`)
	stableVerRe  = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	anyVerRe     = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
	versionNumRe = regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?`)
)

func (a *app) atomVersions(stableOnly bool) []string {
	body := a.httpGet("https://github.com/SagerNet/sing-box/releases.atom", 10*time.Second)
	re := anyVerRe
	if stableOnly {
		re = stableVerRe
	}
	var out []string
	for _, m := range atomTagRe.FindAllStringSubmatch(body, -1) {
		if re.MatchString(m[1]) {
			out = append(out, m[1])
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
		body := a.httpGet("https://api.github.com/repos/SagerNet/sing-box/releases/latest", 15*time.Second)
		if m := apiTagRe.FindStringSubmatch(body); m != nil && stableVerRe.MatchString(m[1]) {
			return m[1]
		}
		a.warnf("atom 和 API 都抓不到最新稳定版，用 fallback：v%s", fallbackVersion)
		return fallbackVersion
	}
	body := a.httpGet("https://api.github.com/repos/SagerNet/sing-box/releases?per_page=20", 15*time.Second)
	var out []string
	for _, m := range apiTagRe.FindAllStringSubmatch(body, -1) {
		if anyVerRe.MatchString(m[1]) {
			out = append(out, m[1])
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
	if m := versionNumRe.FindString(first); m != "" {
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
	client := secureHTTPClient(15 * time.Second)
	if resp, err := client.Get(api); err == nil {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if resp.StatusCode == 200 {
			var rel struct {
				Assets []struct {
					Name   string `json:"name"`
					Digest string `json:"digest"`
				} `json:"assets"`
			}
			if json.Unmarshal(body, &rel) == nil {
				for _, as := range rel.Assets {
					if as.Name == asset {
						if d := strings.TrimPrefix(as.Digest, "sha256:"); isSHA256Hex(d) {
							digest = strings.ToLower(d)
						}
					}
				}
			}
		}
	}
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
func (a *app) httpDownload(url, dest string) bool {
	const maxDownload = 64 << 20
	if !strings.HasPrefix(url, "https://") {
		return false // https-only 兜底（调用方已校验，镜像亦然）
	}
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(2 * time.Second)
		}
		client := secureHTTPClient(300 * time.Second)
		resp, err := client.Get(url)
		if err != nil {
			continue
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			continue
		}
		if strings.HasPrefix(url, "https://") && resp.Request != nil && resp.Request.URL.Scheme != "https" {
			resp.Body.Close()
			return false // 降级重定向（CheckRedirect 已拦，双保险）
		}
		if resp.ContentLength > maxDownload {
			resp.Body.Close()
			return false
		}
		// dest 是同目录随机 tmp：每试先删后 O_EXCL 新建，防预置
		// symlink/普通文件被截断跟随（不走可预测 tmp 路径）。
		os.Remove(dest)
		f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			resp.Body.Close()
			return false
		}
		n, err := io.Copy(f, io.LimitReader(resp.Body, maxDownload+1))
		resp.Body.Close()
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
func verifyTarGz(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return false
	}
	tr := tar.NewReader(gz)
	_, err = tr.Next()
	return err == nil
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
	if !a.downloadBinarySHA(fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/v%s/%s.tar.gz", version, base), tarPath, verifyTarGz, githubAssetDigest("SagerNet/sing-box", "v"+version, base+".tar.gz")) {
		return false
	}
	f, err := os.Open(tarPath)
	if err != nil {
		return false
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return false
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err != nil {
			return false
		}
		if hdr.Name != base+"/sing-box" || hdr.Typeflag != tar.TypeReg {
			continue
		}
		if hdr.Size <= 0 || hdr.Size > maxSingboxBinSize {
			a.errf("sing-box tar 内二进制大小异常（%d 字节，上限 %d），拒绝解压", hdr.Size, maxSingboxBinSize)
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
		n, err := io.Copy(out, io.LimitReader(tr, maxSingboxBinSize+1))
		if err == nil && n > maxSingboxBinSize {
			err = fmt.Errorf("解压后超过 %d 字节上限", maxSingboxBinSize)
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
	case "deb":
		debArch := a.arch
		if a.arch == "armv7" {
			debArch = "armhf"
		} else if a.arch == "armv6" {
			debArch = "armel"
		}
		deb := fmt.Sprintf("sing-box_%s_linux_%s.deb", version, debArch)
		debPath := filepath.Join(tmp, deb)
		if !a.downloadBinarySHA(fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/v%s/%s", version, deb), debPath, nil, githubAssetDigest("SagerNet/sing-box", "v"+version, deb)) {
			rc = false
		} else if runCmd("dpkg", "-i", debPath) != nil && runCmd("apt-get", "install", "-f", "-y", "-qq") != nil {
			rc = false
		}
	case "rpm":
		rpmArch := map[string]string{"amd64": "x86_64", "arm64": "aarch64", "armv7": "armv7hl", "armv6": "armv6hl"}[a.arch]
		rpm := fmt.Sprintf("sing-box_%s_linux_%s.rpm", version, rpmArch)
		rpmPath := filepath.Join(tmp, rpm)
		if !a.downloadBinarySHA(fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/v%s/%s", version, rpm), rpmPath, nil, githubAssetDigest("SagerNet/sing-box", "v"+version, rpm)) {
			rc = false
		} else if runCmd("rpm", "-Uvh", rpmPath) != nil && runCmd("dnf", "install", "-y", rpmPath) != nil {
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
