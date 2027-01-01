package main

// 系统层：检测/依赖/sysctl/防火墙/下载安装/证书/服务注册/Argo/统计展示。
// 等价原 bash 第 6/7/8/10/10b/10c/11/12 节。

import (
	"archive/tar"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func runCmd(name string, args ...string) error {
	c := exec.Command(name, args...)
	c.Stdout, c.Stderr, c.Stdin = os.Stdout, os.Stderr, os.Stdin
	return c.Run()
}
func cmdOut(name string, args ...string) string {
	out, _ := exec.Command(name, args...).Output()
	return string(out)
}
func cmdOK(name string, args ...string) bool {
	return exec.Command(name, args...).Run() == nil
}
func lookPath(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// testTransportOverride 仅测试注入（httptest TLS 自签证书信任），
// 生产恒 nil。下载源 https-only 后，测试假仓库也走 https。
var testTransportOverride http.RoundTripper

// secureHTTPClient 禁止 https->http 降级重定向（镜像/中间人把下载
// 降到明文即拒绝），重定向总数上限 10。初始 URL 的 https-only 由
// 调用方校验（validateHTTPSURL/downloadBinarySHA），此处再兜底
// 拒绝任何非 https 重定向目标。
func secureHTTPClient(timeout time.Duration) *http.Client {
	c := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("重定向次数过多（%d）", len(via))
			}
			if req.URL.Scheme != "https" {
				return fmt.Errorf("拒绝 https->%s 降级重定向：%s", req.URL.Scheme, req.URL.Redacted())
			}
			return nil
		},
	}
	if testTransportOverride != nil {
		c.Transport = testTransportOverride
	}
	return c
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}

// atomicTmpPath 同目录随机 tmp 名（不可预测，防预置 symlink 抢占）。
func atomicTmpPath(path string) string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return fmt.Sprintf("%s.tmp.%s", path, hex.EncodeToString(b[:]))
	}
	return fmt.Sprintf("%s.tmp.%d.%d", path, os.Getpid(), time.Now().UnixNano())
}

// atomicWrite 原子落盘骨架：随机 tmp（O_CREATE|O_EXCL|O_NOFOLLOW）
// + writeFn 写内容 + 显式 chmod + fsync 文件 + close + rename +
// fsync 目录。任一步失败删 tmp、不动原文件。rename 替换运行中
// 二进制不触发 ETXTBSY（旧 inode 由运行进程继续持有）。
// httpDownload/installSingboxTar 不共用：前者 dest 本身即 tmp、
// 带重试且无 rename/chmod，后者 rename 前须验解压产物可执行，
// 语义有别，强行共用只会把差异藏进回调。
func atomicWrite(path string, perm os.FileMode, writeFn func(*os.File) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := atomicTmpPath(path)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := writeFn(f); err != nil {
		return fail(err)
	}
	if err := f.Chmod(perm); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}

func writeFileAtomicSys(path string, data []byte, perm os.FileMode) error {
	return atomicWrite(path, perm, func(f *os.File) error {
		_, err := f.Write(data)
		return err
	})
}

// copyFileAtomicSys 流式拷贝 + 原子 rename，写错误全上报（不吞错）。
func copyFileAtomicSys(src, dest string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return atomicWrite(dest, perm, func(out *os.File) error {
		_, err := io.Copy(out, in)
		return err
	})
}

// configDirSafe CONFIG_DIR 规范化黑名单：必须是绝对路径、Clean 并解析
// symlink 后至少两级且不在系统目录黑名单内（卸载会 RemoveAll 整目录）。
// 空格/控制/引号/$/%/`/反斜杠一律拒绝：该路径要拼进 OpenRC/systemd
// 服务定义与守护 argv，带这些字符无法可靠引用（防 flag 注入）。
func configDirSafe(dir string) bool {
	if dir == "" || !filepath.IsAbs(dir) || hasControl(dir) ||
		strings.ContainsAny(dir, " \t'\"$%`\\") {
		return false
	}
	clean := filepath.Clean(dir)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		clean = resolved
	}
	if hasControl(clean) || strings.ContainsAny(clean, " \t'\"$%`\\") {
		return false
	}
	switch clean {
	case "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64",
		"/opt", "/proc", "/root", "/run", "/sbin", "/srv", "/sys", "/tmp",
		"/usr", "/usr/local", "/var", "/var/lib", "/var/log":
		return false
	}
	return len(strings.Split(strings.Trim(clean, "/"), "/")) >= 2
}

func (a *app) checkRoot() {
	if os.Geteuid() != 0 {
		a.errf("请用 root 权限执行：sudo bash %s", a.prog)
		os.Exit(1)
	}
	if !configDirSafe(a.configDir) {
		a.errf("CONFIG_DIR=%s 不安全（须为绝对路径的专用目录，如 /etc/sing-box；浅路径/相对路径/系统目录/空格引号等特殊字符一律拒绝，卸载会整目录删除）", a.configDir)
		os.Exit(1)
	}
	a.configDir = filepath.Clean(a.configDir)
	if err := os.MkdirAll(a.configDir, 0o700); err != nil {
		a.errf("创建配置目录失败 %s：%v", a.configDir, err)
		os.Exit(1)
	}
	os.Chmod(a.configDir, 0o700) // 含凭证/订阅 token，目录仅 root
	os.MkdirAll(filepath.Dir(a.logFile), 0o755)
	a.ensureDirs()
	if f, err := os.OpenFile(a.logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		f.Close()
	}
}

func (a *app) detectOS() {
	a.osID, a.osLike = "unknown", ""
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "ID=") {
				a.osID = strings.Trim(strings.TrimPrefix(line, "ID="), `"`)
			}
			if strings.HasPrefix(line, "ID_LIKE=") {
				a.osLike = strings.Trim(strings.TrimPrefix(line, "ID_LIKE="), `"`)
			}
		}
	}
	switch a.osID {
	case "debian", "ubuntu":
		a.pkg = "deb"
	case "centos", "rhel", "fedora", "rocky", "almalinux":
		a.pkg = "rpm"
	case "alpine":
		a.pkg = "apk"
	case "arch", "manjaro":
		a.pkg = "arch"
	default:
		switch {
		case strings.Contains(a.osLike, "debian"):
			a.pkg = "deb"
		case strings.Contains(a.osLike, "rhel") || strings.Contains(a.osLike, "fedora"):
			a.pkg = "rpm"
		default:
			a.pkg = "tar"
		}
	}
	a.infof("系统：%s，套件类型：%s", a.osID, a.pkg)
}

func (a *app) detectArch() {
	m := strings.TrimSpace(cmdOut("uname", "-m"))
	switch m {
	case "x86_64", "amd64":
		a.arch = "amd64"
	case "aarch64", "arm64":
		a.arch = "arm64"
	case "armv7l":
		a.arch = "armv7"
	case "armv6l":
		a.arch = "armv6"
	default:
		a.errf("不支持的架构：%s", m)
		os.Exit(1)
	}
	a.infof("架构：%s (%s)", a.arch, m)
}

var alpineIDRe = regexp.MustCompile(`(?m)^ID="?alpine"?$`)

func (a *app) isAlpine() bool {
	if a.pkg != "" {
		return a.pkg == "apk"
	}
	data, _ := os.ReadFile("/etc/os-release")
	return alpineIDRe.Match(data)
}
func isMusl() bool {
	matches, _ := filepath.Glob("/lib/ld-musl-*.so.1")
	if len(matches) > 0 {
		return true
	}
	out, _ := exec.Command("ldd", "--version").CombinedOutput()
	return strings.Contains(strings.ToLower(string(out)), "musl")
}

func (a *app) installDeps() {
	a.infof("安装依赖：curl openssl...")
	switch a.pkg {
	case "deb":
		runCmd("apt-get", "update", "-qq")
		runCmd("apt-get", "install", "-y", "-qq", "curl", "openssl", "ca-certificates")
	case "rpm":
		if runCmd("dnf", "install", "-y", "-q", "curl", "openssl", "ca-certificates") != nil {
			runCmd("yum", "install", "-y", "-q", "curl", "openssl", "ca-certificates")
		}
	case "apk":
		runCmd("apk", "add", "--no-cache", "bash", "curl", "openssl", "ca-certificates", "openrc")
	case "arch":
		runCmd("pacman", "-Sy", "--noconfirm", "curl", "openssl", "ca-certificates")
	default:
		a.warnf("未知包管理器，请手动确保 curl / openssl 已安装")
	}
}

// ---------- 安装状态记录 ----------
var sysctlPairs = []struct{ key, val string }{
	{"net.core.default_qdisc", "fq"}, {"net.ipv4.tcp_congestion_control", "bbr"},
	{"net.ipv4.tcp_fastopen", "3"}, {"net.core.rmem_max", "16777216"},
	{"net.core.wmem_max", "16777216"}, {"fs.file-max", "1000000"},
}

// sysctlKeyRes/sysctlPairRes 与 sysctlPairs 一一对应，包级预编译：
// recordSysctlState/optimizeSystem 循环内不再逐项 MustCompile。
var (
	sysctlKeyRes = func() []*regexp.Regexp {
		res := make([]*regexp.Regexp, len(sysctlPairs))
		for i, kv := range sysctlPairs {
			res[i] = regexp.MustCompile(`^\s*` + regexp.QuoteMeta(kv.key) + `=`)
		}
		return res
	}()
	sysctlPairRes = func() []*regexp.Regexp {
		res := make([]*regexp.Regexp, len(sysctlPairs))
		for i, kv := range sysctlPairs {
			res[i] = regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(kv.key) + `=` + regexp.QuoteMeta(kv.val) + `$`)
		}
		return res
	}()
)

func (a *app) installStateFile() string { return filepath.Join(a.configDir, ".install-state") }
func (a *app) stateRecorded(prefix string) bool {
	data, err := os.ReadFile(a.installStateFile())
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}
func (a *app) stateAppend(line string) {
	a.ensureDirs()
	f, err := os.OpenFile(a.installStateFile(), os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		a.warnf("安装状态记录写入失败（%s）：%v，卸载时可能无法精确恢复 sysctl/防火墙", a.installStateFile(), err)
		return
	}
	if _, err := fmt.Fprintln(f, line); err != nil {
		a.warnf("安装状态记录写入失败（%s）：%v，卸载时可能无法精确恢复 sysctl/防火墙", a.installStateFile(), err)
	}
	f.Close()
	os.Chmod(a.installStateFile(), 0o600)
}
func (a *app) recordSysctlState() {
	if a.stateRecorded("sysctl|") {
		return
	}
	data, _ := os.ReadFile(a.sysctlConf)
	lines := strings.Split(string(data), "\n")
	for i, kv := range sysctlPairs {
		key := kv.key
		val, found := "", false
		for _, line := range lines {
			if sysctlKeyRes[i].MatchString(line) {
				val = strings.Join(strings.Fields(strings.SplitN(line, "=", 2)[1]), "")
				found = true
			}
		}
		if found {
			a.stateAppend(fmt.Sprintf("sysctl|%s|1|%s", key, val))
		} else {
			a.stateAppend(fmt.Sprintf("sysctl|%s|0|", key))
		}
	}
}
func fwRuleExists(backend, proto, port string) bool {
	switch backend {
	case "iptables", "ip6tables":
		return lookPath(backend) && cmdOK(backend, "-C", "INPUT", "-p", proto, "--dport", port, "-j", "ACCEPT")
	case "ufw":
		if !lookPath("ufw") {
			return false
		}
		return regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(port) + `/` + proto + `\s+ALLOW`).MatchString(cmdOut("ufw", "status"))
	case "firewalld":
		return lookPath("firewall-cmd") && cmdOK("firewall-cmd", "--permanent", "--query-port="+port+"/"+proto)
	}
	return false
}
func (a *app) recordFWState(proto, port string) {
	for _, backend := range []string{"iptables", "ip6tables", "ufw", "firewalld"} {
		if a.stateRecorded(fmt.Sprintf("fw|%s|%s|%s|", backend, proto, port)) {
			continue
		}
		existed := 0
		if fwRuleExists(backend, proto, port) {
			existed = 1
		}
		a.stateAppend(fmt.Sprintf("fw|%s|%s|%s|%d", backend, proto, port, existed))
	}
}

func (a *app) optimizeSystem() {
	a.infof("优化系统：BBR + 文件上限...")
	a.recordSysctlState()
	data, _ := os.ReadFile(a.sysctlConf)
	content := string(data)
	if !strings.Contains(content, "net.core.default_qdisc=fq") {
		var add strings.Builder
		for i, kv := range sysctlPairs {
			if !sysctlPairRes[i].MatchString(content) {
				fmt.Fprintf(&add, "%s=%s\n", kv.key, kv.val)
			}
		}
		if f, err := os.OpenFile(a.sysctlConf, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o644); err == nil {
			if _, err := f.WriteString(add.String()); err != nil {
				a.warnf("写入 %s 失败：%v，BBR 等优化项可能未生效", a.sysctlConf, err)
			}
			f.Close()
		} else {
			a.warnf("打开 %s 失败：%v，BBR 等优化项未写入", a.sysctlConf, err)
		}
	}
	cmdOK("sysctl", "-p")
	if !a.isAlpine() {
		dir := filepath.Join(a.systemdDir, "sing-box.service.d")
		if err := writeFileAtomicSys(filepath.Join(dir, "limits.conf"), []byte("[Service]\nLimitNOFILE=1000000\nLimitNPROC=100000\n"), 0o644); err != nil {
			a.warnf("写入 systemd limits drop-in 失败：%v，文件上限可能不生效", err)
		}
	}
	if strings.Contains(cmdOut("sysctl", "net.ipv4.tcp_congestion_control"), "bbr") {
		a.logf("BBR 已启用")
	} else {
		a.warnf("BBR 未生效（可能 VPS 内核不支持，不影响 sing-box 运行）")
	}
}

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

// ---------- 证书 ----------
func certMatchesSNI(c *x509.Certificate, sni string) bool {
	if c == nil {
		return false
	}
	if c.Subject.CommonName == sni {
		return true
	}
	for _, d := range c.DNSNames {
		if d == sni {
			return true
		}
	}
	return false
}

// certFatal 证书生成/配对失败即中止（签名保持兼容，沿用本代码库
// errf+fixf+Exit(1) 机制，不让坏证书流进配置生成）。
func (a *app) certFatal(what string, err error) {
	a.errf("%s：%v", what, err)
	a.fixf("确认 openssl 已安装且 %s/cert 可写（sb -d 或重跑 install 会装依赖），删掉 %s/cert 下残缺的 cert.pem/key.pem/cert_200.pem 后重跑 generate-config", a.configDir, a.configDir)
	os.Exit(1)
}

var sniSafeRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)

func (a *app) certSNI() string {
	sni := strOr(a.sni, defaultSNI)
	if !sniSafeRe.MatchString(sni) {
		a.certFatal("SNI 含非法字符，拒绝拼进 openssl 参数", fmt.Errorf("%q", sni))
	}
	return sni
}

// runOpenssl 跑 openssl 并把失败输出带回（不吞错）。
func runOpenssl(args ...string) error {
	out, err := exec.Command("openssl", args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return fmt.Errorf("openssl %s 失败：%v %s", strings.Join(args[:1], " "), err, msg)
	}
	return nil
}

func (a *app) ensureCert() (string, string) {
	cert := filepath.Join(a.configDir, "cert/cert.pem")
	key := filepath.Join(a.configDir, "cert/key.pem")
	sni := a.certSNI()
	c := parseCertFile(cert)
	need := c == nil || time.Now().After(c.NotAfter) ||
		time.Now().Add(5*time.Minute).Before(c.NotBefore) || !certMatchesSNI(c, sni)
	if !need {
		if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
			need = true // key 缺失或与 cert 不配对
		}
	}
	if need {
		a.ensureDirs()
		// 先生成到随机 tmp、验配对+SNI 后再 rename，失败不 clobber 旧证书
		tmpCert, tmpKey := atomicTmpPath(cert), atomicTmpPath(key)
		defer os.Remove(tmpCert)
		defer os.Remove(tmpKey)
		// 预建 O_EXCL 占位：openssl -out/-keyout 只截断已有普通
		// 文件，不跟随预置 symlink 写到别处。
		if err := precreateTmpFile(tmpCert); err != nil {
			a.certFatal("创建证书临时文件失败", err)
		}
		if err := precreateTmpFile(tmpKey); err != nil {
			a.certFatal("创建私钥临时文件失败", err)
		}
		if err := runOpenssl("req", "-x509", "-newkey", "rsa:2048", "-keyout", tmpKey, "-out", tmpCert,
			"-days", "3650", "-nodes", "-subj", "/CN="+sni); err != nil {
			a.certFatal("生成自签证书失败", err)
		}
		os.Chmod(tmpKey, 0o600)
		os.Chmod(tmpCert, 0o644)
		if _, err := tls.LoadX509KeyPair(tmpCert, tmpKey); err != nil {
			a.certFatal("新生成的证书与私钥不配对，已中止（旧证书未动）", err)
		}
		if nc := parseCertFile(tmpCert); nc == nil || !certMatchesSNI(nc, sni) || time.Now().After(nc.NotAfter) {
			a.certFatal("新生成的证书校验不通过（SNI/有效期），已中止（旧证书未动）", fmt.Errorf("CN/SAN 与 %s 不符或已过期", sni))
		}
		if err := os.Rename(tmpKey, key); err != nil {
			a.certFatal("证书私钥落盘失败", err)
		}
		if err := os.Rename(tmpCert, cert); err != nil {
			a.certFatal("证书落盘失败", err)
		}
		syncDir(filepath.Dir(cert))
		fmt.Fprintf(a.errOut, "%s[INFO] 已生成自签证书 %s（CN=%s，客户端需 allow insecure / 跳过验证）%s\n", blue, cert, sni, nc)
	}
	// 存量证书也做最终配对校验，不配对不放行
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		a.certFatal("证书与私钥不配对或缺失，已中止生成", err)
	}
	return cert, key
}

// precreateTmpFile O_EXCL 预建随机 tmp 占位（600），供 openssl
// 等外部工具截断写入，避免跟随预置 symlink。
func precreateTmpFile(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// cert200Reusable cert_200 能否原样复用（生成流程与守护临期重签
// 共用同一判据）：与 key 配对、CN 与唯一 SAN 都是 sni（守护重签
// 取 SAN[0]，多 SAN/错 SAN 会把域名签错）、已生效且剩余 >7 天、
// 总有效期不超过 200 天（naive 客户端上限，超长证书会被拒）。
func cert200Reusable(certPath, keyPath, sni string) bool {
	c := parseCertFile(certPath)
	if c == nil || c.Subject.CommonName != sni {
		return false
	}
	if len(c.DNSNames) != 1 || c.DNSNames[0] != sni {
		return false
	}
	now := time.Now()
	if now.Add(5*time.Minute).Before(c.NotBefore) || time.Until(c.NotAfter) < 7*24*time.Hour {
		return false
	}
	if c.NotAfter.Sub(c.NotBefore) > 200*24*time.Hour+time.Hour {
		return false
	}
	_, err := tls.LoadX509KeyPair(certPath, keyPath)
	return err == nil
}

func (a *app) ensureCert200() string {
	cert200 := filepath.Join(a.configDir, "cert/cert_200.pem")
	key := filepath.Join(a.configDir, "cert/key.pem")
	sni := a.certSNI()
	if !cert200Reusable(cert200, key, sni) {
		a.ensureDirs()
		if _, err := os.Stat(key); err != nil {
			a.certFatal("Naive 200 天证书需要已有私钥 "+key+"，但它不存在（先生成主证书）", err)
		}
		tmpCert := atomicTmpPath(cert200)
		defer os.Remove(tmpCert)
		if err := precreateTmpFile(tmpCert); err != nil {
			a.certFatal("创建 Naive 证书临时文件失败", err)
		}
		if err := runOpenssl("req", "-x509", "-new", "-key", key, "-out", tmpCert,
			"-days", "200", "-nodes", "-subj", "/CN="+sni, "-addext", "subjectAltName=DNS:"+sni); err != nil {
			a.certFatal("生成 Naive 200 天证书失败", err)
		}
		os.Chmod(tmpCert, 0o644)
		// 落盘前按守护复用判据全验（配对/SNI/有效期），不过不替换旧证
		if !cert200Reusable(tmpCert, key, sni) {
			a.certFatal("新生成的 Naive 证书校验不通过（配对/SNI/有效期），已中止（旧证书未动）", fmt.Errorf("cert_200 与 key/SNI %s 不符或有效期异常", sni))
		}
		if err := os.Rename(tmpCert, cert200); err != nil {
			a.certFatal("Naive 证书落盘失败", err)
		}
		syncDir(filepath.Dir(cert200))
		fmt.Fprintf(a.errOut, "%s[INFO] 已生成 Naive 专用 200 天自签证书 %s（SAN=%s，临期守护自动重签）%s\n", blue, cert200, sni, nc)
	}
	os.Chmod(key, 0o600)
	// 最终保证：留下的证书守护可直接复用/临期重签
	if !cert200Reusable(cert200, key, sni) {
		a.certFatal("Naive 证书与私钥不配对或 SNI/有效期不符，已中止生成", fmt.Errorf("cert_200 不可复用（SNI %s）", sni))
	}
	return cert200
}
func parseCertFile(path string) *x509.Certificate {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return c
}
func certPins(certPath string) (string, string) {
	c := parseCertFile(certPath)
	if c == nil {
		return "", ""
	}
	spki := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	leaf := sha256.Sum256(c.Raw)
	return base64.StdEncoding.EncodeToString(spki[:]), hex.EncodeToString(leaf[:])
}

// ---------- 防火墙 ----------
// addIptablesRule 给单个后端（iptables/ip6tables）加放行规则，
// 返回是否已放行（已有规则也算成功）；失败由调用方上报。
func addIptablesRule(backend, proto, dport string) bool {
	if !lookPath(backend) {
		return false
	}
	if cmdOK(backend, "-C", "INPUT", "-p", proto, "--dport", dport, "-j", "ACCEPT") {
		return true
	}
	line := ""
	for _, l := range strings.Split(cmdOut(backend, "-L", "INPUT", "--line-numbers", "-n"), "\n") {
		if strings.Contains(l, "REJECT") || strings.Contains(l, "DROP") {
			fields := strings.Fields(l)
			if len(fields) > 0 {
				line = fields[0]
			}
			break
		}
	}
	if line != "" && cmdOK(backend, "-I", "INPUT", line, "-p", proto, "--dport", dport, "-j", "ACCEPT") {
		return true
	}
	return cmdOK(backend, "-A", "INPUT", "-p", proto, "--dport", dport, "-j", "ACCEPT")
}
func (a *app) openFirewall(port, proto string) {
	a.recordFWState(proto, port)
	fwOK := false
	if lookPath("ufw") && strings.Contains(cmdOut("ufw", "status"), "Status: active") {
		if cmdOK("ufw", "allow", port+"/"+proto) {
			a.infof("ufw 已放行 %s/%s", port, proto)
			fwOK = true
		} else {
			a.warnf("ufw 放行 %s/%s 失败，改走 iptables/ip6tables 直插", port, proto)
		}
	} else if lookPath("firewall-cmd") && strings.Contains(cmdOut("firewall-cmd", "--state"), "running") {
		if cmdOK("firewall-cmd", "--permanent", "--add-port="+port+"/"+proto) && cmdOK("firewall-cmd", "--reload") {
			a.infof("firewalld 已放行 %s/%s", port, proto)
			fwOK = true
		} else {
			a.warnf("firewalld 放行 %s/%s 失败（add-port/reload 任一失败），改走 iptables/ip6tables 直插", port, proto)
		}
	} else {
		a.infof("未检测到启用中的防火墙，尝试 iptables/ip6tables 直插")
	}
	// iptables 与 ip6tables 同步放行（v6 入站不漏），逐后端查结果
	v4 := addIptablesRule("iptables", proto, port)
	v6 := addIptablesRule("ip6tables", proto, port)
	if lookPath("iptables") && !v4 {
		a.warnf("iptables 放行 %s/%s 失败，IPv4 入站可能被拦（手动：iptables -I INPUT -p %s --dport %s -j ACCEPT）", port, proto, proto, port)
	}
	if lookPath("ip6tables") && !v6 {
		a.warnf("ip6tables 放行 %s/%s 失败，IPv6 入站可能被拦（手动：ip6tables -I INPUT -p %s --dport %s -j ACCEPT）", port, proto, proto, port)
	}
	if !fwOK && !v4 && !v6 {
		a.warnf("端口 %s/%s 未能通过任何防火墙后端放行，节点可能连不通；确认云厂商安全组与本机防火墙后重跑 generate-config", port, proto)
	}
}
func (a *app) openProtocolFirewall(proto string, port int) {
	if proto == "vless-ws-tls" {
		return // ws 只走 Argo 回环 18081，不占公网端口、不开防火墙
	}
	switch protoTransports[protoIndex(proto)] {
	case "tcp":
		a.openFirewall(strconv.Itoa(port), "tcp")
	case "udp":
		a.openFirewall(strconv.Itoa(port), "udp")
	case "both":
		a.openFirewall(strconv.Itoa(port), "tcp")
		a.openFirewall(strconv.Itoa(port), "udp")
	}
	if proto == "hysteria2" && a.hy2Hopping != "" {
		a.openFirewall(a.hy2Hopping, "udp")
		a.setupHoppingRedirect(a.hy2Hopping, port)
	}
}
func (a *app) clearHoppingRedirect() {
	state := filepath.Join(a.configDir, "hy2-hopping.state")
	data, err := os.ReadFile(state)
	if err == nil {
		fields := strings.Fields(string(data))
		if len(fields) == 2 {
			rng, port := fields[0], fields[1]
			for _, cmd := range []string{"iptables", "ip6tables"} {
				if !lookPath(cmd) {
					continue
				}
				for cmdOK(cmd, "-t", "nat", "-C", "PREROUTING", "-p", "udp", "--dport", rng, "-m", "comment", "--comment", "sing-box-hy2-hopping", "-j", "REDIRECT", "--to-ports", port) {
					if !cmdOK(cmd, "-t", "nat", "-D", "PREROUTING", "-p", "udp", "--dport", rng, "-m", "comment", "--comment", "sing-box-hy2-hopping", "-j", "REDIRECT", "--to-ports", port) {
						break
					}
				}
			}
		}
		os.Remove(state)
	}
}

var hoppingRe = regexp.MustCompile(`^[0-9]+:[0-9]+$`)

func (a *app) setupHoppingRedirect(rng string, port int) {
	if !hoppingRe.MatchString(rng) {
		a.warnf("端口跳跃范围格式不对（应为 起:止，如 50000:51000）：%s，跳过重定向", rng)
		return
	}
	a.clearHoppingRedirect()
	ok := false
	for _, cmd := range []string{"iptables", "ip6tables"} {
		if !lookPath(cmd) {
			continue
		}
		p := strconv.Itoa(port)
		if cmdOK(cmd, "-t", "nat", "-C", "PREROUTING", "-p", "udp", "--dport", rng, "-m", "comment", "--comment", "sing-box-hy2-hopping", "-j", "REDIRECT", "--to-ports", p) ||
			cmdOK(cmd, "-t", "nat", "-A", "PREROUTING", "-p", "udp", "--dport", rng, "-m", "comment", "--comment", "sing-box-hy2-hopping", "-j", "REDIRECT", "--to-ports", p) {
			ok = true
		}
	}
	if ok {
		a.ensureDirs()
		if err := writeFileAtomicSys(filepath.Join(a.configDir, "hy2-hopping.state"), []byte(fmt.Sprintf("%s %d\n", rng, port)), 0o644); err != nil {
			a.warnf("端口跳跃状态文件写入失败：%v（规则已加，卸载/清理时可能漏删 nat 规则）", err)
		}
		a.logf("Hy2 端口跳跃已启用：UDP %s -> %d（nat REDIRECT，重启后需重新生成配置恢复）", rng, port)
	} else {
		a.warnf("端口跳跃重定向规则添加失败（无 iptables 或权限不足），跳跃端口将无法连通")
	}
}

// ---------- 服务管理 ----------
func (a *app) hasOpenRC() bool {
	if !lookPath("rc-service") || !lookPath("rc-update") {
		return false
	}
	if st, err := os.Stat("/sbin/openrc-run"); err != nil || st.Mode()&0o111 == 0 {
		return false
	}
	return syscall.Access(a.initdDir, 0x2) == nil // W_OK
}

var openrcListRe = regexp.MustCompile(`(?m)^openrc`)

func (a *app) ensureOpenRC() {
	if !a.isAlpine() {
		return
	}
	if !a.hasOpenRC() {
		a.infof("Alpine 缺 OpenRC，安装 openrc 包...")
		if err := runCmd("apk", "add", "--no-cache", "openrc"); err != nil {
			a.warnf("apk add openrc 失败：%v", err)
		}
	}
	if a.hasOpenRC() && !openrcListRe.MatchString(cmdOut("rc-service", "--list")) {
		a.infof("OpenRC 未启动，强行拉起...")
		cmdOK("rc-update", "add", "openrc", "boot")
		cmdOK("rc-service", "openrc", "start")
	}
	if !a.hasOpenRC() {
		a.errf("Alpine 强制 OpenRC，但 OpenRC 不可用（rc-service/rc-update/openrc-run 缺失或 /etc/init.d 不可写）。请手动 apk add openrc 并确认 OpenRC 已启动后重跑。")
		os.Exit(1)
	}
}
func (a *app) serviceConfigured(name string) bool {
	_, err := os.Stat(filepath.Join(a.initdDir, openrcSvcName(name)))
	return err == nil
}
func (a *app) manualPID(name string) string {
	b, _ := os.ReadFile(filepath.Join(a.runDir, openrcSvcName(name)+".pid"))
	return strings.TrimSpace(string(b))
}
func (a *app) writeOpenRCServiceEnv(name, label, cmd, envFile string) {
	svc := openrcSvcName(name)
	path := filepath.Join(a.initdDir, svc)
	if err := writeFileAtomicSys(path, []byte(openrcDefinitionEnv(name, label, cmd, a.configDir, envFile)), 0o755); err != nil {
		a.errf("OpenRC 服务定义落盘失败 %s：%v", path, err)
		a.fixf("确认 %s 可写且 OpenRC 已安装（apk add openrc），修好后重跑 generate-config", a.initdDir)
		os.Exit(1)
	}
	if !cmdOK("rc-update", "add", svc, "default") {
		a.warnf("rc-update add %s default 失败，开机自启可能未注册（手动：rc-update add %s default）", svc, svc)
	}
	os.Remove(filepath.Join(a.configDir, "run-"+name+".sh"))
}

// waitServiceDead 停服务后验进程已死（最多约 5 秒），仍活着上报 false。
func (a *app) waitServiceDead(name string) bool {
	for i := 0; i < 50; i++ {
		if !a.manualRunning(name) {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return !a.manualRunning(name)
}

func (a *app) openrcRemove(name string) {
	svc := openrcSvcName(name)
	pid := a.manualPID(name)
	cmdOK("rc-service", svc, "stop")
	if !a.waitServiceDead(name) {
		// pidfile 进程仍活：核对 cmdline 属本服务才 SIGKILL，防 pid 复用误杀
		if pid != "" {
			if cmdline, err := os.ReadFile("/proc/" + pid + "/cmdline"); err == nil &&
				(strings.Contains(string(cmdline), a.configDir) || strings.Contains(string(cmdline), svc)) {
				if n, err := strconv.Atoi(pid); err == nil {
					syscall.Kill(n, syscall.SIGKILL)
				}
			}
		}
		if !a.waitServiceDead(name) {
			a.warnf("%s 停止后进程仍存活（pid %s），服务定义仍将移除，请手动确认进程已死再删 %s", svc, pid, a.configDir)
		}
	}
	if !cmdOK("rc-update", "del", svc, "default") {
		a.warnf("rc-update del %s default 失败，开机自启项可能残留", svc)
	}
	for _, f := range []string{filepath.Join(a.initdDir, svc), filepath.Join(a.runDir, svc+".pid"),
		filepath.Join(a.configDir, "run-"+name+".sh"), filepath.Join(a.configDir, name+".pid")} {
		if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
			a.warnf("移除服务文件失败 %s：%v", f, err)
		}
	}
}
func (a *app) registerService(key, label, cmd string) {
	a.registerServiceEnv(key, label, cmd, "")
}

// registerServiceEnv：envFile 非空时以环境文件注入（Argo Token 走
// TUNNEL_TOKEN，不进服务定义文本与进程命令行）。定义落盘失败中止，
// enable/reload 失败上报。
func (a *app) registerServiceEnv(key, label, cmd, envFile string) {
	a.requireAgent()
	if a.isAlpine() {
		a.ensureOpenRC()
		a.writeOpenRCServiceEnv(key, label, cmd, envFile)
		return
	}
	unit := systemdUnitName(key)
	path := filepath.Join(a.systemdDir, unit+".service")
	if err := writeFileAtomicSys(path, []byte(systemdDefinitionEnv(key, cmd, a.configDir, envFile)), 0o644); err != nil {
		a.errf("systemd 服务定义落盘失败 %s：%v", path, err)
		a.fixf("确认 %s 可写，修好后重跑 generate-config", a.systemdDir)
		os.Exit(1)
	}
	if !cmdOK("systemctl", "daemon-reload") {
		a.warnf("systemctl daemon-reload 失败，%s 新定义可能未被 systemd 读到", unit)
	}
	if !cmdOK("systemctl", "enable", unit) {
		a.warnf("systemctl enable %s 失败，开机自启可能未注册（手动：systemctl enable %s）", unit, unit)
	}
}
func (a *app) removeServiceUnit(unit string) {
	cmdOK("systemctl", "stop", unit)
	// 验进程已死再删 unit 文件；仍活着先 SIGKILL 再等
	for i := 0; i < 50 && lookPath("systemctl") && cmdOK("systemctl", "is-active", "--quiet", unit); i++ {
		if i == 20 {
			cmdOK("systemctl", "kill", "-s", "SIGKILL", unit)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if lookPath("systemctl") && cmdOK("systemctl", "is-active", "--quiet", unit) {
		a.warnf("%s 停止后仍在运行，unit 文件仍将移除，请手动 systemctl kill %s 确认进程已死", unit, unit)
	}
	if lookPath("systemctl") {
		cmdOK("systemctl", "disable", unit)
	}
	if err := os.Remove(filepath.Join(a.systemdDir, unit+".service")); err != nil && !os.IsNotExist(err) {
		a.warnf("移除 systemd unit 失败 %s：%v", filepath.Join(a.systemdDir, unit+".service"), err)
	}
	if lookPath("systemctl") && !cmdOK("systemctl", "daemon-reload") {
		a.warnf("systemctl daemon-reload 失败（移除 %s 后）", unit)
	}
}
func (a *app) manualRunning(name string) bool {
	svc := openrcSvcName(name)
	if _, err := os.Stat(filepath.Join(a.initdDir, svc)); err != nil {
		return false
	}
	return cmdOK("rc-service", svc, "status")
}
func (a *app) manualStart(name, label string) bool {
	svc := openrcSvcName(name)
	a.ensureOpenRC()
	if _, err := os.Stat(filepath.Join(a.initdDir, svc)); err != nil {
		a.warnf("%s 的 OpenRC 服务未生成：%s（重跑 install 或 generate-config 会重新生成）", label, filepath.Join(a.initdDir, svc))
		return false
	}
	if a.manualRunning(name) {
		a.printf("%s 已在运行（pid %s）\n", label, a.manualPID(name))
		return true
	}
	os.Remove(filepath.Join(a.configDir, "run-"+name+".sh"))
	if cmdOK("rc-service", svc, "start") {
		time.Sleep(time.Second)
		if a.manualRunning(name) {
			a.printf("%s 已启动（pid %s，日志 %s/log/%s.log）\n", label, a.manualPID(name), a.configDir, name)
			return true
		}
	}
	a.warnf("%s 启动失败，看日志：tail -n 20 %s/log/%s.log", label, a.configDir, name)
	return false
}
func (a *app) manualStop(name, label string) {
	svc := openrcSvcName(name)
	pid := a.manualPID(name)
	if _, err := os.Stat(filepath.Join(a.initdDir, svc)); err == nil && a.manualRunning(name) {
		if !cmdOK("rc-service", svc, "stop") {
			a.warnf("%s 停止命令失败（rc-service %s stop）", label, svc)
		}
		if a.waitServiceDead(name) {
			a.printf("%s 已停止（pid %s）\n", label, pid)
		} else {
			a.warnf("%s 停止后进程仍存活（pid %s），请手动 kill 后再操作", label, pid)
		}
	}
}
func (a *app) manualRestart(name, label string) bool {
	a.manualStop(name, label)
	return a.manualStart(name, label)
}
func (a *app) alpineNote() string {
	return fmt.Sprintf("Alpine + OpenRC：服务已注册为 OpenRC 服务（/etc/init.d/sing-box*）并开机自启，\n日常用 sb -s（sing-box）/ sb -a（Argo+订阅）启停，或 rc-service sing-box start|stop|status，\n日志在 %s/log/*.log。\n", a.configDir)
}
func (a *app) serviceActive(name string) bool {
	if a.isAlpine() {
		switch name {
		case "sing-box", "argo", "argo-ws":
			return a.manualRunning(name)
		}
		return false
	}
	return lookPath("systemctl") && cmdOK("systemctl", "is-active", "--quiet", name)
}

// ---------- agent 自身 ----------

// fileOwnerUID 文件属主 uid（Linux Stat_t）；取不到返回 ok=false。
func fileOwnerUID(st os.FileInfo) (uint32, bool) {
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return sys.Uid, true
	}
	return 0, false
}

// implicitCandidateTrusted 隐式发现的本地二进制（脚本同目录/PATH/
// configDir/自身）信任判据：属主须 uid=0 且组/其他不可写。只拒
// world-writable 不够：非 root 用户放的 755 文件同样会被 root
// 执行并持久化为守护。显式 --agent-bin 指定除外（用户自担）。
func implicitCandidateTrusted(st os.FileInfo) bool {
	uid, ok := fileOwnerUID(st)
	return ok && uid == 0 && st.Mode()&0o022 == 0
}

// agentVersionOf 读二进制 --version 的 agent 版（"vX.Y.Z"）；
// 不是 sb-agent/读不到返回空。执行前调用方须先过信任校验。
func agentVersionOf(path string) string {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&0o111 == 0 {
		return ""
	}
	out := cmdOut(path, "--version")
	if !strings.Contains(out, "sb-agent") {
		return ""
	}
	if v := versionNumRe.FindString(out); v != "" {
		return "v" + v
	}
	return ""
}

func (a *app) resolveAgentMode() {
	if a.agentResolved {
		return
	}
	a.agentResolved = true
	a.agentMode = false
	self, _ := os.Executable()
	arch := strOr(a.arch, "amd64")
	dest := filepath.Join(a.configDir, "sb-agent")
	type candidate struct {
		path     string
		explicit bool // --agent-bin 显式指定：免 uid=0 与降级防护
	}
	var candidates []candidate
	if a.agentBinFlag != "" {
		candidates = append(candidates, candidate{a.agentBinFlag, true})
	}
	if self != "" {
		candidates = append(candidates, candidate{self, false})
		dir := filepath.Dir(self)
		candidates = append(candidates,
			candidate{filepath.Join(dir, "sb-agent-linux-"+arch), false},
			candidate{filepath.Join(dir, "sb-agent/sb-agent"), false},
			candidate{filepath.Join(dir, "sb-agent"), false})
	}
	candidates = append(candidates, candidate{dest, false})
	if p, err := exec.LookPath("sb-agent"); err == nil {
		candidates = append(candidates, candidate{p, false})
	}
	// 现有 dest 版本（降级防护基准）：dest 本身先过隐式信任校验
	// 才执行探版，不可信的 dest 不作为基准也不被执行。
	destVer := ""
	if st, err := os.Stat(dest); err == nil && st.Mode().IsRegular() &&
		st.Mode()&0o111 != 0 && implicitCandidateTrusted(st) {
		destVer = agentVersionOf(dest)
	}
	for _, cand := range candidates {
		if cand.path == "" {
			continue
		}
		// 本机候选/PATH 二进制执行前校验：须为普通可执行文件、非
		// world-writable（防他人可写文件被 root 执行）；隐式候选
		// 另须 uid=0 且组/其他不可写。--version 输出须含 sb-agent
		// 标识与版本号（不只看退出码）。
		st, err := os.Stat(cand.path)
		if err != nil || !st.Mode().IsRegular() || st.Mode()&0o111 == 0 {
			continue
		}
		if st.Mode()&0o002 != 0 {
			a.warnf("跳过 world-writable 的 sb-agent 候选 %s（权限 %o），请 chmod 755 并确认来源", cand.path, st.Mode().Perm())
			continue
		}
		if !cand.explicit && !implicitCandidateTrusted(st) {
			uid, _ := fileOwnerUID(st)
			a.warnf("跳过非 root 属主/组可写的 sb-agent 候选 %s（uid %d，权限 %o）：隐式候选须 chown root 且 chmod 755，或 --agent-bin 显式指定", cand.path, uid, st.Mode().Perm())
			continue
		}
		candVer := agentVersionOf(cand.path)
		if candVer == "" {
			continue
		}
		candReal, _ := filepath.EvalSymlinks(cand.path)
		destReal, _ := filepath.EvalSymlinks(dest)
		// 降级防护：旧脚本同目录/PATH 的旧 agent 不得覆盖 configDir
		// 里已装的新版（显式 --agent-bin 除外，用户自担降级）。
		if destVer != "" && candReal != destReal &&
			versionCompare(strings.TrimPrefix(candVer, "v"), strings.TrimPrefix(destVer, "v")) < 0 {
			if !cand.explicit {
				a.warnf("跳过旧版 sb-agent 候选 %s（%s，现有 %s 更高，不降级覆盖）", cand.path, candVer, destVer)
				continue
			}
			a.warnf("--agent-bin 指定版 %s 低于现有 %s，按显式指定降级覆盖", candVer, destVer)
		}
		a.ensureDirs()
		if candReal != destReal {
			// 原子 rename 拷贝：替换运行中 agent 不触发 ETXTBSY，写错上报
			if err := copyFileAtomicSys(cand.path, dest, 0o755); err != nil {
				a.warnf("拷贝 sb-agent 候选 %s 到 %s 失败：%v，试下一个候选", cand.path, dest, err)
				continue
			}
			if agentVersionOf(dest) == "" {
				a.warnf("拷贝后的 sb-agent %s 校验失败，试下一个候选", dest)
				continue
			}
		}
		a.agentBin = dest
		a.agentMode = true
		a.infof("sb-agent 已启用（sb-agent %s，订阅/分流/watcher/统计单进程）", agentVersionOf(a.agentBin))
		return
	}
	if a.agentURL != "" {
		if err := validateHTTPSURL(a.agentURL); err != nil {
			a.warnf("sb-agent 下载地址非法，已拒绝下载：%v", err)
			a.fixf("改用 https:// 地址（--agent-url https://.../sb-agent-linux-{arch}），或 --agent-bin 指定本地二进制")
			return
		}
		url := strings.ReplaceAll(a.agentURL, "{arch}", arch)
		a.infof("下载 sb-agent（%s）...", arch)
		a.ensureDirs()
		// 下载版同样不降级覆盖现有 dest
		verify := func(p string) bool {
			v := agentVersionOf(p)
			if v == "" {
				return false
			}
			if destVer != "" && versionCompare(strings.TrimPrefix(v, "v"), strings.TrimPrefix(destVer, "v")) < 0 {
				a.warnf("下载到的 sb-agent %s 低于现有 %s，拒绝降级覆盖", v, destVer)
				return false
			}
			return true
		}
		if a.downloadBinarySHA(url, dest, verify, fetchAgentSHA(a.agentURL, arch)) {
			a.agentBin = dest
			a.agentMode = true
			a.infof("sb-agent 已下载启用（sb-agent %s）", agentVersionOf(a.agentBin))
			return
		}
		a.warnf("sb-agent 下载/校验失败（%s）", url)
		a.fixf("检查网络/GitHub 可达性（直连失败会自动试镜像，SB_GH_MIRROR 可换镜像），或 --agent-bin 指定本地二进制")
	}
}
func (a *app) requireAgent() {
	a.resolveAgentMode()
	if a.agentMode {
		return
	}
	a.errf("未找到 sb-agent 二进制，订阅/流量统计/Argo 分流无法工作")
	a.fixf("把 sb-agent-linux-<arch> 放到脚本同目录，或 --agent-bin <路径> 指定，或 --agent-url <URL> 下载（支持 {arch} 占位符）；已有旧版可 sb update-agent")
	os.Exit(1)
}
func (a *app) agentNeeded() bool {
	return a.subscribeEnabled || a.stats == "true" ||
		(a.argoType == "temp" && a.argoTunnel) ||
		(a.argoType == "token" && a.argoEnabled)
}
func (a *app) tunnelRestartCmd(name string) string {
	if a.isAlpine() {
		return "rc-service," + openrcSvcName(name) + ",restart"
	}
	return "systemctl,restart," + name
}
func (a *app) setupAgentService() {
	a.resolveAgentMode()
	if !a.agentNeeded() {
		a.removeAgentService()
		return
	}
	a.requireAgent()
	a.ensureSubscribeToken()
	if a.stats == "true" {
		a.ensureStatsSecret()
	}
	watch := "false"
	restartCmd := ""
	if a.argoType == "temp" && a.argoTunnel {
		watch = "true"
		restartCmd = a.tunnelRestartCmd("argo")
	}
	if a.argoType == "token" && a.argoEnabled {
		watch = "true"
		restartCmd = a.tunnelRestartCmd("argo-ws")
	}
	serverIP := a.genServerIP
	if serverIP == "" {
		serverIP = a.serverIP
	}
	// 守护 argv 字段级校验（last-args 带空格/控制字符的值不得注入
	// 额外 flag）：serverIP 只认合法 IP/占位符，开关只认 true/false，
	// 其余一律回退默认并上报；拼 cmd 时每参数再 svcQuoteArg 引用。
	if serverIP != "" && serverIP != "SERVER_IP" && net.ParseIP(strings.Trim(serverIP, "[]")) == nil {
		a.warnf("服务器 IP 非法（%q），守护 --server-ip 已清空（sb -d 第 7 项改对或恢复自动探测）", serverIP)
		serverIP = ""
	}
	boolArg := func(name, v, def string) string {
		if v == "" {
			return def
		}
		if v != "true" && v != "false" {
			a.warnf("%s 值非法（%q），守护参数回退 %s（只认 true/false）", name, v, def)
			return def
		}
		return v
	}
	agentCmd := fmt.Sprintf("%s --config-dir %s --dispatch-port %d --ws-origin 127.0.0.1:%d --metrics-port %d --stats-port %d --subscribe=%v --ws-proxy=%v %s %s %s %s %s %s",
		svcQuoteArg(a.agentBin), svcQuoteArg(a.configDir), agentPort, argoOriginPort, metricsPortWS, statsPort,
		a.subscribeEnabled, a.argoEnabled,
		svcQuoteArg("--watch="+watch),
		svcQuoteArg("--stats="+boolArg("STATS", a.stats, "true")),
		svcQuoteArg("--argo-restart-cmd="+restartCmd),
		svcQuoteArg("--server-ip="+serverIP),
		svcQuoteArg("--dynamic-sub="+boolArg("DYNAMIC_SUB", a.dynamicSub, "false")),
		svcQuoteArg("--auto-update="+boolArg("AUTO_UPDATE", a.autoUpdate, "false")))
	a.registerService("agent", "sb-agent 守护进程", agentCmd)
	if a.restartRegisteredService("agent", "sb-agent 守护进程", "sing-box-agent") && !a.isAlpine() {
		a.logf("sb-agent 已启动（sing-box-agent.service，分流 127.0.0.1:%d）", agentPort)
	}
}

// restartRegisteredService 重启已注册服务（Alpine OpenRC / systemd）
func (a *app) restartRegisteredService(key, label, unit string) bool {
	if a.isAlpine() {
		if !a.manualRestart(key, label) {
			a.warnf("%s 启动失败，看日志：tail -n 20 %s/log/%s.log", label, a.configDir, key)
			return false
		}
		return true
	}
	if !cmdOK("systemctl", "restart", unit) && !cmdOK("systemctl", "start", unit) {
		a.warnf("%s 启动失败，请用 systemctl status %s 查看", label, unit)
		return false
	}
	return true
}

// removeService 停用并移除服务（OpenRC + systemd 两套都清，兼容残留）
func (a *app) removeService(key, label, unit string) {
	if a.isAlpine() {
		a.manualStop(key, label)
		a.openrcRemove(key)
	}
	a.removeServiceUnit(unit)
}
func (a *app) removeAgentService() {
	a.removeService("agent", "sb-agent 守护进程", "sing-box-agent")
}
func (a *app) ensureSecretFile(name string, cur *string) {
	if *cur == "" {
		*cur = randHex(16)
	}
	a.ensureDirs()
	p := filepath.Join(a.configDir, name)
	// 内容相同且已是普通文件 0600 时跳过写（setupAgentService 等
	// 多处重复 ensure 不再反复落盘）；token 轮换时 *cur 已变、
	// 内容必不同，照常原子写。权限不对/symlink/读不到一律走
	// 原子写修复，不因跳写留下宽松权限或 symlink。
	if f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0); err == nil {
		if st, err := f.Stat(); err == nil && st.Mode().IsRegular() &&
			st.Mode().Perm() == 0o600 && st.Size() == int64(len(*cur)) {
			if data, err := io.ReadAll(io.LimitReader(f, int64(len(*cur))+1)); err == nil &&
				string(data) == *cur {
				f.Close()
				return
			}
		}
		f.Close()
	}
	if err := writeFileAtomicSys(p, []byte(*cur), 0o600); err != nil {
		a.errf("写入密钥文件失败 %s：%v", p, err)
		a.fixf("确认 %s 可写后重跑 generate-config", a.configDir)
		os.Exit(1)
	}
}
func (a *app) ensureSubscribeToken() { a.ensureSecretFile(".subscribe-token", &a.subscribeToken) }
func (a *app) ensureStatsSecret()    { a.ensureSecretFile(".stats-secret", &a.statsSecret) }

// ---------- Argo ----------
var (
	tunnelIDRe      = regexp.MustCompile(`"TunnelID"\s*:\s*"([^"]*)"`)
	tunnelIDShapeRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)
)

func (a *app) detectArgoType(protocols string) {
	a.argoEnabled, a.argoTunnel, a.subscribeEnabled = false, false, false
	a.argoType, a.argoRuns, a.argoDomainEff = "", "", ""
	if a.argo != "true" {
		return
	}
	hasWS := strings.Contains(protocols, "vless-ws-tls")
	if !hasWS && a.subscribeArgo != "true" {
		a.warnf("没选 vless-ws-tls 且订阅 Argo 已关闭，Argo 已跳过")
		return
	}
	// 固定域名进 tunnel.yml/链接前字段级校验：带空格/控制字符的
	// last-args 值不得注入 yml 或守护参数。
	if a.argoDomain != "" && !vDomain(a.argoDomain) {
		a.errf("Argo 固定域名非法：%q（须合法域名，如 tunnel.example.com）", a.argoDomain)
		a.fixf("sb -d 第 5 项改对 --argo-domain，或清空走临时隧道")
		os.Exit(1)
	}
	if !vArgoToken(a.argoAuth) {
		os.Remove(filepath.Join(a.configDir, ".argo-token"))
	}
	switch {
	case a.argoAuth != "" && strings.Contains(a.argoAuth, "TunnelSecret"):
		if a.argoDomain == "" {
			a.errf("Json 模式 Argo 需要 --argo-domain（固定隧道域名）")
			os.Exit(1)
		}
		a.argoType, a.argoDomainEff = "json", a.argoDomain
		var authObj map[string]any
		tunnelID := ""
		if json.Unmarshal([]byte(a.argoAuth), &authObj) == nil {
			tunnelID, _ = authObj["TunnelID"].(string)
		}
		if tunnelID == "" {
			if m := tunnelIDRe.FindStringSubmatch(a.argoAuth); m != nil {
				tunnelID = m[1]
			}
		}
		if tunnelID == "" {
			a.errf("Argo Json 里找不到 TunnelID，请检查 --argo-auth 的内容")
			os.Exit(1)
		}
		if !tunnelIDShapeRe.MatchString(tunnelID) {
			a.errf("Argo Json 里 TunnelID 形态非法：%q（拒绝拼进 tunnel.yml）", tunnelID)
			a.fixf("从 Cloudflare 面板重新复制隧道 Json 凭证后重跑")
			os.Exit(1)
		}
		a.ensureDirs()
		if err := writeFileAtomicSys(filepath.Join(a.configDir, "tunnel.json"), []byte(a.argoAuth), 0o600); err != nil {
			a.errf("写入 tunnel.json 失败：%v", err)
			os.Exit(1)
		}
		if a.subscribeArgo == "true" {
			a.ensureSubscribeToken()
		}
		yml := fmt.Sprintf("tunnel: %s\ncredentials-file: %s/tunnel.json\ningress:\n  - hostname: %s\n    service: http://127.0.0.1:%d\n  - service: http_status:404\n",
			tunnelID, a.configDir, a.argoDomainEff, agentPort)
		if err := writeFileAtomicSys(filepath.Join(a.configDir, "tunnel.yml"), []byte(yml), 0o644); err != nil {
			a.errf("写入 tunnel.yml 失败：%v", err)
			os.Exit(1)
		}
		a.argoRuns = fmt.Sprintf("%s tunnel --no-autoupdate --edge-ip-version auto --protocol http2 --config %s run", svcQuoteArg(a.cloudflaredBin()), svcQuoteArg(filepath.Join(a.configDir, "tunnel.yml")))
		a.infof("Argo：Json 模式，隧道域名 %s", a.argoDomainEff)
	case vArgoToken(a.argoAuth):
		if a.argoDomain == "" {
			a.errf("Token 模式 Argo 需要 --argo-domain（固定隧道域名）")
			os.Exit(1)
		}
		a.argoType, a.argoDomainEff = "token", ""
		a.ensureDirs()
		envPath := filepath.Join(a.configDir, ".argo-token")
		if err := writeFileAtomicSys(envPath, []byte("TUNNEL_TOKEN='"+strings.ReplaceAll(a.argoAuth, "'", "'\\''")+"'\n"), 0o600); err != nil {
			a.errf("写入 Argo Token 环境文件失败：%v", err)
			os.Exit(1)
		}
		a.argoRuns = fmt.Sprintf("%s tunnel --no-autoupdate --edge-ip-version auto --protocol http2 run", svcQuoteArg(a.cloudflaredBin()))
		a.infof("Argo：Token 模式，订阅走固定域名 %s（面板 ingress 请指向 http://127.0.0.1:%d），ws 走独立临时隧道", a.argoDomain, agentPort)
	case a.argoAuth == "" && a.argoDomain == "":
		a.argoType, a.argoDomainEff = "temp", ""
		a.argoRuns = a.tempTunnelCmd()
		a.infof("Argo：临时隧道模式，域名将从启动日志里抓（trycloudflare.com，每次重启都会变）")
	case a.argoDomain != "" && a.argoAuth == "":
		a.errf("给了 --argo-domain 却没给 --argo-auth：固定隧道需要 Json 或 Token 认证；想用临时隧道就别给域名，用 --argo-temp")
		os.Exit(1)
	default:
		a.errf("ARGO_AUTH 无法识别：要么是含 TunnelSecret 的 Json，要么是 120-250 字符的 Token；API 建隧道那套本脚本没做")
		os.Exit(1)
	}
	a.argoEnabled = hasWS
	a.subscribeEnabled = a.subscribeArgo == "true"
	a.argoTunnel = true
}
func (a *app) tempTunnelCmd() string {
	return fmt.Sprintf("%s tunnel --edge-ip-version auto --protocol http2 --no-autoupdate --metrics 127.0.0.1:%d --url http://127.0.0.1:%d", svcQuoteArg(a.cloudflaredBin()), metricsPortWS, agentPort)
}
func (a *app) installCloudflared() bool {
	if !a.argoTunnel {
		return true
	}
	if st, err := os.Stat(a.cloudflaredBin()); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 && implicitCandidateTrusted(st) {
		if strings.Contains(cmdOut(a.cloudflaredBin(), "--version"), "cloudflared") {
			a.infof("cloudflared 已安装")
			return true
		}
		a.warnf("现有 cloudflared %s 无法执行、标识不符或非 root 属主/可写，重新下载（哈希校验）", a.cloudflaredBin())
	}
	cfArch := map[string]string{"amd64": "amd64", "arm64": "arm64", "armv7": "arm", "armv6": "arm"}[a.arch]
	if cfArch == "" {
		a.warnf("未知架构 %s，装不了 cloudflared，Argo 跳过", a.arch)
		return false
	}
	a.infof("下载 cloudflared（Argo 用）...")
	a.ensureDirs()
	if a.downloadBinarySHA("https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-"+cfArch, a.cloudflaredBin(), verifyExecVersion, githubAssetDigest("cloudflare/cloudflared", "latest", "cloudflared-linux-"+cfArch)) {
		a.infof("cloudflared 已安装")
		return true
	}
	a.warnf("cloudflared 下载/校验失败，Argo 服务跳过（订阅/ws 隧道暂不可用）")
	a.fixf("检查网络后重跑 generate-config，或 sb -a 重启 Argo")
	return false
}
func (a *app) setupStatsService() {
	// 调用点恒为 setupArgo 后：隧道开时 setupArgo 已 setupAgentService（含
	// ensureStatsSecret），此处不重复注册/重启 agent
	if a.argoTunnel {
		return
	}
	a.resolveAgentMode()
	if a.stats == "true" {
		a.requireAgent()
		a.ensureStatsSecret()
	}
	a.setupAgentService()
}
func (a *app) queryTempDomain() string {
	if d := fetchTempDomainFrom(metricsPortWS); d != "" {
		return d
	}
	if a.isAlpine() {
		return ""
	}
	for _, unit := range []string{"argo", "argo-ws"} {
		out := cmdOut("journalctl", "-u", unit, "--no-pager", "-n", "500")
		matches := journalTempDomainRe.FindAllStringSubmatch(out, -1)
		if len(matches) > 0 {
			return matches[len(matches)-1][1]
		}
	}
	return ""
}

var journalTempDomainRe = regexp.MustCompile(`https://([a-zA-Z0-9.-]+\.trycloudflare\.com)`)

// applyTempDomain 刷新订阅/ws 链接里的临时域名；写失败上报并
// 返回 false，不更新 argoDomainEff、不报假成功（守护 watcher
// 下周期见 .argo-domain 仍不一致会自动重试）。
func (a *app) applyTempDomain(domain string) bool {
	if domain == "" {
		return false
	}
	if err := refreshTempDomainFiles(a.configDir, domain); err != nil {
		a.warnf("Argo 临时域名 %s 写入订阅文件失败：%v（链接暂仍是旧域名，守护会重试）", domain, err)
		a.fixf("确认 %s/sub 可写后 sb -n 查看；持续失败重跑 generate-config", a.configDir)
		return false
	}
	a.argoDomainEff = domain
	return true
}
func (a *app) fetchTempDomain() {
	domain := ""
	for i := 0; i < 30; i++ {
		domain = a.queryTempDomain()
		if domain != "" {
			break
		}
		time.Sleep(time.Second)
	}
	if domain == "" {
		a.warnf("还没取到 ws 临时隧道域名（Argo 可能还在连 Cloudflare），sb-agent 守护会继续盯，拿到后自动回填")
		a.fixf("稍后 sb -n 查看；持续无域名则 sb -a 重启 Argo，并看日志（systemd: journalctl -u argo -u argo-ws；Alpine: tail %s/log/argo.log %s/log/argo-ws.log）", a.configDir, a.configDir)
		return
	}
	if a.applyTempDomain(domain) {
		a.logf("Argo ws 临时隧道域名：%s（重启后会变）", domain)
	}
}
func (a *app) refreshTempDomainLive() {
	if d := a.queryTempDomain(); d != "" {
		a.applyTempDomain(d)
	}
}
func (a *app) startCloudflaredService(name, cmd, label string) {
	envFile := ""
	if name == "argo" && a.argoType == "token" {
		envFile = filepath.Join(a.configDir, ".argo-token")
	}
	a.registerServiceEnv(name, label, cmd, envFile)
	if a.restartRegisteredService(name, label, name) && !a.isAlpine() {
		a.logf("%s 服务已启动（%s.service）", label, name)
	}
}
func (a *app) stopCloudflaredService(name, label string) {
	a.removeService(name, label, name)
}
func (a *app) setupArgo() {
	a.resolveAgentMode()
	if !a.argoTunnel {
		a.stopCloudflaredService("argo", "Argo")
		a.stopCloudflaredService("argo-ws", "ws 临时隧道")
		return
	}
	a.requireAgent()
	// 不再单独 setupSubscribeService：setupAgentService 已覆盖
	// resolveAgentMode/requireAgent/ensureSubscribeToken 三件套
	// （agentNeeded 在订阅开启时恒真；订阅关时旧调用本就早退，
	// temp/token+ws 时 agentNeeded 亦真、token 照常 ensure）。
	a.setupAgentService()
	if !a.installCloudflared() {
		a.warnf("cloudflared 不可用，Argo 隧道未启动（订阅/ws 不可达）")
		a.fixf("检查网络后重跑 generate-config，或 sb -d 第 5 项重新配置 Argo")
		return
	}
	switch a.argoType {
	case "temp":
		a.stopCloudflaredService("argo-ws", "ws 临时隧道")
		a.startCloudflaredService("argo", a.argoRuns, "Argo")
		a.fetchTempDomain()
	case "json":
		a.stopCloudflaredService("argo-ws", "ws 临时隧道")
		a.startCloudflaredService("argo", a.argoRuns, "Argo")
	case "token":
		if a.subscribeEnabled {
			a.startCloudflaredService("argo", a.argoRuns, "Argo 固定隧道（订阅）")
		} else {
			a.stopCloudflaredService("argo", "Argo 固定隧道（订阅）")
		}
		if a.argoEnabled {
			wsCmd := a.tempTunnelCmd()
			a.startCloudflaredService("argo-ws", wsCmd, "ws 临时隧道")
			a.fetchTempDomain()
		} else {
			a.stopCloudflaredService("argo-ws", "ws 临时隧道")
		}
	}
}
func (a *app) setupSystemd() {
	// 服务定义已存在也刷新（覆盖 deb 包自带/旧版定义，确保参数与当前一致）
	a.registerService("sing-box", "sing-box", a.singboxCmd())
	if a.isAlpine() {
		a.infof("Alpine + OpenRC：已生成 /etc/init.d/sing-box 并开机自启，安装后自动启动，sb -s 可启停")
	}
}

// singboxCmd sing-box 服务 argv（路径引用防空格注入额外参数）
func (a *app) singboxCmd() string {
	return fmt.Sprintf("%s run -c %s", svcQuoteArg(a.binPath), svcQuoteArg(a.configFile()))
}
func (a *app) startService() {
	if a.isAlpine() {
		a.registerService("sing-box", "sing-box", a.singboxCmd())
		if a.manualRestart("sing-box", "sing-box") {
			a.logf("sing-box 运行中 ✅（pid %s，日志 %s/log/sing-box.log，sb -s 可启停）", a.manualPID("sing-box"), a.configDir)
			return
		}
		a.errf("sing-box 启动失败（常见：端口被占用/配置错误）")
		a.fixf("看日志 tail -n 50 %s/log/sing-box.log；端口占用则 sb -d 第 1 项换端口，配置问题重跑 generate-config", a.configDir)
		if data, err := os.ReadFile(filepath.Join(a.configDir, "log/sing-box.log")); err == nil {
			lines := strings.Split(string(data), "\n")
			if len(lines) > 50 {
				lines = lines[len(lines)-50:]
			}
			a.println(strings.Join(lines, "\n"))
		}
		os.Exit(1)
	}
	if err := runCmd("systemctl", "restart", "sing-box"); err != nil {
		// 与 bash set -e 一致：restart 失败直接退出（sandbox 无 systemd 时 exit 非 0）
		os.Exit(5)
	}
	time.Sleep(2 * time.Second)
	if cmdOK("systemctl", "is-active", "--quiet", "sing-box") {
		a.logf("sing-box 运行中 ✅")
		out := cmdOut("systemctl", "status", "sing-box", "--no-pager", "-l")
		lines := strings.Split(out, "\n")
		if len(lines) > 20 {
			lines = lines[:20]
		}
		a.println(strings.Join(lines, "\n"))
	} else {
		a.errf("sing-box 启动失败（常见：端口被占用/配置错误）")
		a.fixf("看日志 journalctl -u sing-box -n 50 --no-pager；端口占用则 sb -d 第 1 项换端口，配置问题重跑 generate-config")
		a.println(cmdOut("journalctl", "-u", "sing-box", "-n", "50", "--no-pager"))
		os.Exit(1)
	}
}

// ---------- 流量统计展示 ----------
func fmtBytes(b float64) string {
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	i := 0
	for b >= 1024 && i < 5 {
		b /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d %s", int64(b), units[i])
	}
	return fmt.Sprintf("%.2f %s", b, units[i])
}

type protoRow struct {
	tag      string
	up, down int64
}

// protoRows 按协议行：修复旧状态 "tag\tup\tdown" 键、同 tag 合并、按总量降序
func protoRows(proto map[string]*protoState) []protoRow {
	merged := map[string]*protoRow{}
	for key, v := range proto {
		if v == nil {
			v = &protoState{}
		}
		tag, up, down := normalizeProtoKey(key, v.Up, v.Down)
		r := merged[tag]
		if r == nil {
			r = &protoRow{tag: tag}
			merged[tag] = r
		}
		r.up += up
		r.down += down
	}
	rows := make([]protoRow, 0, len(merged))
	for _, r := range merged {
		rows = append(rows, *r)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].up+rows[i].down > rows[j].up+rows[j].down })
	return rows
}

func (a *app) showStats(action string) int {
	if !a.loadLastArgsIfExists() {
		if _, err := os.Stat(a.configFile()); err != nil {
			a.println("sing-box 还没有安装，请先安装。")
			return 1
		}
	}
	// stats 开关以 config 反推为准（与 derive 一致）
	a.deriveStateFromConfig()
	if a.stats != "true" {
		a.println("流量统计已关闭（sb -d 第 11 项或 --stats true 可开启，开启后重新生成配置生效）。")
		return 0
	}
	secretB, err := os.ReadFile(filepath.Join(a.configDir, ".stats-secret"))
	if err != nil {
		a.println("流量统计还没生效：当前配置是旧版本生成的，没有统计段。重跑一次 generate-config（或 sb -d 改任意参数）即可开启，凭证不变。")
		return 0
	}
	agentPath := filepath.Join(a.configDir, "sb-agent")
	if action == "reset" {
		a.dangerf("重置将清零累计流量与按协议统计，历史用量不可恢复（配置与节点不受影响）")
		if _, err := os.Stat(agentPath); err == nil &&
			cmdOK(agentPath, "--config-dir", a.configDir, "--stats-port", strconv.Itoa(statsPort), "--reset") {
			a.println("流量统计已重置，从现在起重新累计。")
			return 0
		}
		a.println("重置失败（sb-agent 不可用或需要 root 写 " + a.configDir + "/.stats-state.json，请确认 agent 已安装并用 sudo sb -t reset）。")
		return 1
	}
	if _, err := os.Stat(agentPath); err == nil {
		cmdOK(agentPath, "--config-dir", a.configDir, "--stats-port", strconv.Itoa(statsPort), "--once")
	}
	live, _ := fetchConnections(statsPort, strings.TrimSpace(string(secretB)))
	a.println("==================================================")
	a.println(" 流量统计（本地统计，不上报；上传=客户端→服务器，下载=服务器→客户端）")
	a.println("==================================================")
	if live == nil {
		a.printf("sing-box 未运行或统计 API（127.0.0.1:%d）不可达，下面是采样守护最后记录的累计值。\n修复：sb -s 启动 sing-box 后再 sb -t；仍不可达重跑 generate-config。\n", statsPort)
	}
	stateData, err := os.ReadFile(filepath.Join(a.configDir, ".stats-state.json"))
	if err != nil {
		a.println("还没有采样数据（采样守护刚启动或 sing-box 还没跑起来），稍后再 sb -t。")
		return 0
	}
	var state statsState
	json.Unmarshal(stateData, &state)
	since := strOr(state.Since, "未知")
	cumUp := state.OffsetUp + state.LastUp
	cumDown := state.OffsetDown + state.LastDown
	a.printf("统计起始：%s（跨 sing-box 重启累计，sb -t reset 重置）\n", since)
	a.printf("累计上传：%s\n", fmtBytes(float64(cumUp)))
	a.printf("累计下载：%s\n", fmtBytes(float64(cumDown)))
	a.printf("累计合计：%s\n", fmtBytes(float64(cumUp+cumDown)))
	activeByTag := map[string]int{}
	if live != nil {
		a.printf("本次启动：上传 %s / 下载 %s\n", fmtBytes(float64(live.UploadTotal)), fmtBytes(float64(live.DownloadTotal)))
		a.printf("当前连接：%d\n", len(live.Connections))
		for _, c := range live.Connections {
			activeByTag[connTag(c.Metadata.Type)]++
		}
	}
	a.println("")
	a.println("按协议累计（采样聚合，连接在采样间隔内关闭会少计最后几秒）：")
	a.printf("  %-16s %14s %14s %8s\n", "协议", "上传", "下载", "连接")
	for _, r := range protoRows(state.Proto) {
		a.printf("  %-16s %14s %14s %8d\n", r.tag, fmtBytes(float64(r.up)), fmtBytes(float64(r.down)), activeByTag[r.tag])
	}
	return 0
}
