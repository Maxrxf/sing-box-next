package main

// 系统层：检测/依赖/sysctl/防火墙/下载安装/证书/服务注册/Argo/统计展示。
// 等价原 bash 第 6/7/8/10/10b/10c/11/12 节。

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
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

func (a *app) checkRoot() {
	if os.Geteuid() != 0 {
		a.errf("请用 root 权限执行：sudo bash %s", a.prog)
		os.Exit(1)
	}
	os.MkdirAll(filepath.Dir(a.logFile), 0o755)
	for _, d := range []string{"conf", "sub", "cert", "log"} {
		os.MkdirAll(filepath.Join(a.configDir, d), 0o755)
	}
	if f, err := os.OpenFile(a.logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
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

func (a *app) isAlpine() bool {
	if a.pkg != "" {
		return a.pkg == "apk"
	}
	data, _ := os.ReadFile("/etc/os-release")
	return regexp.MustCompile(`(?m)^ID="?alpine"?$`).Match(data)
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
	a.infof("安装依赖：curl jq tar openssl...")
	switch a.pkg {
	case "deb":
		runCmd("apt-get", "update", "-qq")
		runCmd("apt-get", "install", "-y", "-qq", "curl", "jq", "tar", "openssl", "ca-certificates")
	case "rpm":
		if runCmd("dnf", "install", "-y", "-q", "curl", "jq", "tar", "openssl", "ca-certificates") != nil {
			runCmd("yum", "install", "-y", "-q", "curl", "jq", "tar", "openssl", "ca-certificates")
		}
	case "apk":
		runCmd("apk", "add", "--no-cache", "bash", "curl", "jq", "tar", "openssl", "ca-certificates", "openrc")
	case "arch":
		runCmd("pacman", "-Sy", "--noconfirm", "curl", "jq", "tar", "openssl", "ca-certificates")
	default:
		a.warnf("未知包管理器，请手动确保 curl / jq / tar 已安装")
	}
}

// ---------- 安装状态记录 ----------
var sysctlKeys = []string{"net.core.default_qdisc", "net.ipv4.tcp_congestion_control", "net.ipv4.tcp_fastopen", "net.core.rmem_max", "net.core.wmem_max", "fs.file-max"}
var sysctlVals = []string{"fq", "bbr", "3", "16777216", "16777216", "1000000"}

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
	for _, d := range []string{"conf", "sub", "cert", "log"} {
		os.MkdirAll(filepath.Join(a.configDir, d), 0o755)
	}
	f, err := os.OpenFile(a.installStateFile(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	fmt.Fprintln(f, line)
	f.Close()
	os.Chmod(a.installStateFile(), 0o600)
}
func (a *app) recordSysctlState() {
	if a.stateRecorded("sysctl|") {
		return
	}
	data, _ := os.ReadFile(a.sysctlConf)
	lines := strings.Split(string(data), "\n")
	for _, key := range sysctlKeys {
		val, found := "", false
		re := regexp.MustCompile(`^\s*` + regexp.QuoteMeta(key) + `=`)
		for _, line := range lines {
			if re.MatchString(line) {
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
		for i, key := range sysctlKeys {
			re := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(key) + `=` + regexp.QuoteMeta(sysctlVals[i]) + `$`)
			if !re.MatchString(content) {
				fmt.Fprintf(&add, "%s=%s\n", key, sysctlVals[i])
			}
		}
		if f, err := os.OpenFile(a.sysctlConf, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			f.WriteString(add.String())
			f.Close()
		}
	}
	cmdOK("sysctl", "-p")
	if !a.isAlpine() {
		dir := filepath.Join(a.systemdDir, "sing-box.service.d")
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, "limits.conf"), []byte("[Service]\nLimitNOFILE=1000000\nLimitNPROC=100000\n"), 0o644)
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
func (a *app) atomVersions(stableOnly bool) []string {
	body := a.httpGet("https://github.com/SagerNet/sing-box/releases.atom", 10*time.Second)
	var out []string
	for _, m := range regexp.MustCompile(`releases/tag/v([0-9][^"<]*)`).FindAllStringSubmatch(body, -1) {
		v := m[1]
		if stableOnly {
			if regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(v) {
				out = append(out, v)
			}
		} else if regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`).MatchString(v) {
			out = append(out, v)
		}
	}
	return out
}
func (a *app) getLatestStable() string {
	if v := maxVersion(a.atomVersions(true)); v != "" {
		return v
	}
	body := a.httpGet("https://api.github.com/repos/SagerNet/sing-box/releases/latest", 15*time.Second)
	if m := regexp.MustCompile(`"tag_name":\s*"v([^"]*)"`).FindStringSubmatch(body); m != nil &&
		regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(m[1]) {
		return m[1]
	}
	a.warnf("atom 和 API 都抓不到最新稳定版，用 fallback：v%s", fallbackVersion)
	return fallbackVersion
}
func (a *app) getLatestAny() string {
	if v := maxVersion(a.atomVersions(false)); v != "" {
		return v
	}
	body := a.httpGet("https://api.github.com/repos/SagerNet/sing-box/releases?per_page=20", 15*time.Second)
	var out []string
	for _, m := range regexp.MustCompile(`"tag_name":\s*"v([^"]*)"`).FindAllStringSubmatch(body, -1) {
		if regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`).MatchString(m[1]) {
			out = append(out, m[1])
		}
	}
	return maxVersion(out)
}
func (a *app) installedVersion() string {
	if st, err := os.Stat(a.binPath); err != nil || st.Mode()&0o111 == 0 {
		return ""
	}
	out := cmdOut(a.binPath, "version")
	first := strings.SplitN(out, "\n", 2)[0]
	if m := regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?`).FindString(first); m != "" {
		return m
	}
	return ""
}

// ---------- 下载 ----------
func (a *app) downloadBinary(url, dest string, verify func(string) bool) bool {
	if url == "" || dest == "" {
		return false
	}
	if verify == nil {
		verify = func(p string) bool {
			st, err := os.Stat(p)
			return err == nil && st.Size() > 0
		}
	}
	mirror := envOr("SB_GH_MIRROR", "https://gh-proxy.com/")
	if mirror == "none" || mirror == "off" || mirror == "-" {
		mirror = ""
	}
	urls := []string{url}
	if mirror != "" && (strings.HasPrefix(url, "https://github.com/") || strings.HasPrefix(url, "https://raw.githubusercontent.com/")) {
		urls = append(urls, strings.TrimSuffix(mirror, "/")+"/"+url)
	}
	os.MkdirAll(filepath.Dir(dest), 0o755)
	tmp := fmt.Sprintf("%s.tmp.%d", dest, os.Getpid())
	for i, u := range urls {
		if i > 0 {
			a.warnf("直连下载失败，改试镜像：%s", u)
		}
		os.Remove(tmp)
		if !a.httpDownload(u, tmp) {
			continue
		}
		os.Chmod(tmp, 0o755)
		if verify(tmp) {
			if os.Rename(tmp, dest) == nil {
				return true
			}
		}
		a.warnf("下载校验失败：%s", u)
	}
	os.Remove(tmp)
	return false
}
func (a *app) httpDownload(url, dest string) bool {
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(2 * time.Second)
		}
		client := &http.Client{Timeout: 300 * time.Second}
		resp, err := client.Get(url)
		if err != nil {
			continue
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			continue
		}
		f, err := os.Create(dest)
		if err != nil {
			resp.Body.Close()
			return false
		}
		_, err = io.Copy(f, resp.Body)
		resp.Body.Close()
		f.Close()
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

func (a *app) installSingboxTar(version, workDir string) bool {
	suffix := ""
	if isMusl() && (a.arch == "amd64" || a.arch == "arm64" || a.arch == "armv7") {
		suffix = "-musl"
	}
	base := fmt.Sprintf("sing-box-%s-linux-%s%s", version, a.arch, suffix)
	tarPath := filepath.Join(workDir, base+".tar.gz")
	if !a.downloadBinary(fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/v%s/%s.tar.gz", version, base), tarPath, verifyTarGz) {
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
		if err == io.EOF {
			break
		}
		if err != nil {
			return false
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		target := filepath.Join(workDir, hdr.Name)
		if !strings.HasPrefix(target, workDir) {
			continue
		}
		os.MkdirAll(filepath.Dir(target), 0o755)
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(hdr.Mode))
		if err != nil {
			return false
		}
		io.Copy(out, tr)
		out.Close()
	}
	src := filepath.Join(workDir, base, "sing-box")
	data, err := os.ReadFile(src)
	if err != nil {
		return false
	}
	os.MkdirAll(filepath.Dir(a.binPath), 0o755)
	return os.WriteFile(a.binPath, data, 0o755) == nil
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
		if !a.downloadBinary(fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/v%s/%s", version, deb), debPath, nil) {
			rc = false
		} else if runCmd("dpkg", "-i", debPath) != nil && runCmd("apt-get", "install", "-f", "-y", "-qq") != nil {
			rc = false
		}
	case "rpm":
		rpmArch := map[string]string{"amd64": "x86_64", "arm64": "aarch64", "armv7": "armv7hl", "armv6": "armv6hl"}[a.arch]
		rpm := fmt.Sprintf("sing-box_%s_linux_%s.rpm", version, rpmArch)
		rpmPath := filepath.Join(tmp, rpm)
		if !a.downloadBinary(fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/v%s/%s", version, rpm), rpmPath, nil) {
			rc = false
		} else if runCmd("rpm", "-Uvh", rpmPath) != nil && runCmd("dnf", "install", "-y", rpmPath) != nil {
			rc = false
		}
	default:
		rc = a.installSingboxTar(version, tmp)
	}
	if rc && (a.pkg == "deb" || a.pkg == "rpm") {
		if data, err := os.ReadFile("/usr/bin/sing-box"); err == nil {
			os.MkdirAll(filepath.Dir(a.binPath), 0o755)
			if os.WriteFile(a.binPath, data, 0o755) != nil {
				rc = false
			}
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
func (a *app) ensureCert() (string, string) {
	cert := filepath.Join(a.configDir, "cert/cert.pem")
	key := filepath.Join(a.configDir, "cert/key.pem")
	if _, e1 := os.Stat(cert); e1 != nil {
		if _, e2 := os.Stat(key); e2 != nil {
			sni := strOr(a.sni, "www.microsoft.com")
			exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", key, "-out", cert,
				"-days", "3650", "-nodes", "-subj", "/CN="+sni).Run()
			os.Chmod(key, 0o600)
			os.Chmod(cert, 0o644)
			fmt.Fprintf(a.errOut, "%s[INFO] 已生成自签证书 %s（客户端需 allow insecure / 跳过验证）%s\n", blue, cert, nc)
		}
	}
	return cert, key
}
func (a *app) ensureCert200() string {
	cert200 := filepath.Join(a.configDir, "cert/cert_200.pem")
	key := filepath.Join(a.configDir, "cert/key.pem")
	sni := strOr(a.sni, "www.microsoft.com")
	need := false
	data, err := os.ReadFile(cert200)
	if err != nil {
		need = true
	} else {
		block, _ := pem.Decode(data)
		if block == nil {
			need = true
		} else if c, err := x509.ParseCertificate(block.Bytes); err != nil {
			need = true
		} else {
			if time.Now().After(c.NotAfter) {
				need = true
			}
			sanOK := false
			for _, d := range c.DNSNames {
				if d == sni {
					sanOK = true
				}
			}
			if !sanOK {
				need = true
			}
		}
	}
	if need {
		exec.Command("openssl", "req", "-x509", "-new", "-key", key, "-out", cert200,
			"-days", "200", "-nodes", "-subj", "/CN="+sni, "-addext", "subjectAltName=DNS:"+sni).Run()
		os.Chmod(cert200, 0o644)
		fmt.Fprintf(a.errOut, "%s[INFO] 已生成 Naive 专用 200 天自签证书 %s（SAN=%s，到期需重跑 generate-config 刷新）%s\n", blue, cert200, sni, nc)
	}
	return cert200
}
func certPins(certPath string) (string, string) {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return "", ""
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return "", ""
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", ""
	}
	spki := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	leaf := sha256.Sum256(c.Raw)
	return base64.StdEncoding.EncodeToString(spki[:]), hex.EncodeToString(leaf[:])
}

// ---------- 防火墙 ----------
func addIptablesRule(proto, dport string) {
	if !lookPath("iptables") {
		return
	}
	if cmdOK("iptables", "-C", "INPUT", "-p", proto, "--dport", dport, "-j", "ACCEPT") {
		return
	}
	line := ""
	for _, l := range strings.Split(cmdOut("iptables", "-L", "INPUT", "--line-numbers", "-n"), "\n") {
		if strings.Contains(l, "REJECT") || strings.Contains(l, "DROP") {
			fields := strings.Fields(l)
			if len(fields) > 0 {
				line = fields[0]
			}
			break
		}
	}
	if line != "" {
		if cmdOK("iptables", "-I", "INPUT", line, "-p", proto, "--dport", dport, "-j", "ACCEPT") {
			return
		}
	}
	cmdOK("iptables", "-A", "INPUT", "-p", proto, "--dport", dport, "-j", "ACCEPT")
}
func (a *app) openFirewall(port, proto string) {
	if proto == "" {
		proto = "both"
	}
	if proto == "tcp" || proto == "both" {
		a.recordFWState("tcp", port)
	}
	if proto == "udp" || proto == "both" {
		a.recordFWState("udp", port)
	}
	if lookPath("ufw") && strings.Contains(cmdOut("ufw", "status"), "Status: active") {
		if proto == "tcp" || proto == "both" {
			cmdOK("ufw", "allow", port+"/tcp")
		}
		if proto == "udp" || proto == "both" {
			cmdOK("ufw", "allow", port+"/udp")
		}
		a.infof("ufw 已放行 %s/%s", port, proto)
	} else if lookPath("firewall-cmd") && strings.Contains(cmdOut("firewall-cmd", "--state"), "running") {
		if proto == "tcp" || proto == "both" {
			cmdOK("firewall-cmd", "--permanent", "--add-port="+port+"/tcp")
		}
		if proto == "udp" || proto == "both" {
			cmdOK("firewall-cmd", "--permanent", "--add-port="+port+"/udp")
		}
		cmdOK("firewall-cmd", "--reload")
		a.infof("firewalld 已放行 %s/%s", port, proto)
	} else {
		a.infof("未检测到启用中的防火墙，尝试 iptables 直插")
	}
	if proto == "tcp" || proto == "both" {
		addIptablesRule("tcp", port)
	}
	if proto == "udp" || proto == "both" {
		addIptablesRule("udp", port)
	}
}
func (a *app) openProtocolFirewall(proto string, port int) {
	if proto == "vless-ws-tls" {
		if a.cdnHost != "" {
			a.openFirewall(strconv.Itoa(port), "tcp")
		}
		return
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
func (a *app) setupHoppingRedirect(rng string, port int) {
	if !regexp.MustCompile(`^[0-9]+:[0-9]+$`).MatchString(rng) {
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
		for _, d := range []string{"conf", "sub", "cert", "log"} {
			os.MkdirAll(filepath.Join(a.configDir, d), 0o755)
		}
		os.WriteFile(filepath.Join(a.configDir, "hy2-hopping.state"), []byte(fmt.Sprintf("%s %d\n", rng, port)), 0o644)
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
func (a *app) ensureOpenRC() {
	if !a.isAlpine() {
		return
	}
	if !a.hasOpenRC() {
		a.infof("Alpine 缺 OpenRC，安装 openrc 包...")
		exec.Command("apk", "add", "--no-cache", "openrc").Run()
	}
	if a.hasOpenRC() && !regexp.MustCompile(`(?m)^openrc`).MatchString(cmdOut("rc-service", "--list")) {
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
func (a *app) writeOpenRCService(name, label, cmd string) {
	svc := openrcSvcName(name)
	os.WriteFile(filepath.Join(a.initdDir, svc), []byte(openrcDefinition(name, label, cmd, a.configDir)), 0o755)
	os.Chmod(filepath.Join(a.initdDir, svc), 0o755)
	cmdOK("rc-update", "add", svc, "default")
	os.Remove(filepath.Join(a.configDir, "run-"+name+".sh"))
}
func (a *app) openrcRemove(name string) {
	svc := openrcSvcName(name)
	cmdOK("rc-service", svc, "stop")
	cmdOK("rc-update", "del", svc, "default")
	os.Remove(filepath.Join(a.initdDir, svc))
	os.Remove(filepath.Join(a.runDir, svc+".pid"))
	os.Remove(filepath.Join(a.configDir, "run-"+name+".sh"))
	os.Remove(filepath.Join(a.configDir, name+".pid"))
}
func (a *app) registerService(key, label, cmd string) {
	a.requireAgent()
	if a.isAlpine() {
		a.ensureOpenRC()
		a.writeOpenRCService(key, label, cmd)
		return
	}
	unit := systemdUnitName(key)
	os.MkdirAll(a.systemdDir, 0o755)
	os.WriteFile(filepath.Join(a.systemdDir, unit+".service"), []byte(systemdDefinition(key, cmd, a.configDir)), 0o644)
	cmdOK("systemctl", "daemon-reload")
	cmdOK("systemctl", "enable", unit)
}
func (a *app) removeServiceUnit(unit string) {
	cmdOK("systemctl", "stop", unit)
	cmdOK("systemctl", "disable", unit)
	os.Remove(filepath.Join(a.systemdDir, unit+".service"))
	cmdOK("systemctl", "daemon-reload")
}
func (a *app) legacyPIDRunning(name string) bool {
	b, err := os.ReadFile(filepath.Join(a.configDir, name+".pid"))
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	return err == nil && pid > 0 && syscall.Kill(pid, 0) == nil
}
func (a *app) legacyPIDStop(name string) {
	pidFile := filepath.Join(a.configDir, name+".pid")
	b, _ := os.ReadFile(pidFile)
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if pid <= 0 || syscall.Kill(pid, 0) != nil {
		os.Remove(pidFile)
		return
	}
	syscall.Kill(pid, syscall.SIGTERM)
	for i := 0; i < 25 && syscall.Kill(pid, 0) == nil; i++ {
		time.Sleep(200 * time.Millisecond)
	}
	if syscall.Kill(pid, 0) == nil {
		syscall.Kill(pid, syscall.SIGKILL)
		time.Sleep(500 * time.Millisecond)
	}
	os.Remove(pidFile)
}
func (a *app) manualRunning(name string) bool {
	svc := openrcSvcName(name)
	if _, err := os.Stat(filepath.Join(a.initdDir, svc)); err == nil {
		return cmdOK("rc-service", svc, "status")
	}
	return a.legacyPIDRunning(name)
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
	a.legacyPIDStop(name)
	os.Remove(filepath.Join(a.configDir, name+".pid"))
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
		cmdOK("rc-service", svc, "stop")
		a.printf("%s 已停止（pid %s）\n", label, pid)
	}
	a.legacyPIDStop(name)
	os.Remove(filepath.Join(a.configDir, name+".pid"))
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
		case "sing-box", "argo", "argo-ws", "argo-subscribe":
			return a.manualRunning(name)
		case "sing-box-agent":
			return a.manualRunning("agent")
		}
		return false
	}
	return lookPath("systemctl") && cmdOK("systemctl", "is-active", "--quiet", name)
}

// ---------- agent 自身 ----------
func (a *app) resolveAgentMode() {
	if a.agentResolved {
		return
	}
	a.agentResolved = true
	a.agentMode = false
	self, _ := os.Executable()
	arch := strOr(a.arch, "amd64")
	var candidates []string
	if a.agentBinFlag != "" {
		candidates = append(candidates, a.agentBinFlag)
	}
	if self != "" {
		candidates = append(candidates, self)
		dir := filepath.Dir(self)
		candidates = append(candidates,
			filepath.Join(dir, "sb-agent-linux-"+arch),
			filepath.Join(dir, "sb-agent/sb-agent"),
			filepath.Join(dir, "sb-agent"))
	}
	candidates = append(candidates, filepath.Join(a.configDir, "sb-agent"))
	if p, err := exec.LookPath("sb-agent"); err == nil {
		candidates = append(candidates, p)
	}
	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		if st, err := os.Stat(cand); err != nil || st.Mode()&0o111 == 0 {
			continue
		}
		if !cmdOK(cand, "--version") {
			continue
		}
		for _, d := range []string{"conf", "sub", "cert", "log"} {
			os.MkdirAll(filepath.Join(a.configDir, d), 0o755)
		}
		dest := filepath.Join(a.configDir, "sb-agent")
		candReal, _ := filepath.EvalSymlinks(cand)
		destReal, _ := filepath.EvalSymlinks(dest)
		if candReal != destReal {
			if data, err := os.ReadFile(cand); err == nil {
				os.WriteFile(dest, data, 0o755)
			}
		}
		a.agentBin = dest
		a.agentMode = true
		a.infof("sb-agent 已启用（%s，订阅/分流/watcher/统计单进程）", strings.TrimSpace(cmdOut(a.agentBin, "--version")))
		return
	}
	if a.agentURL != "" {
		url := strings.ReplaceAll(a.agentURL, "{arch}", arch)
		a.infof("下载 sb-agent（%s）...", arch)
		for _, d := range []string{"conf", "sub", "cert", "log"} {
			os.MkdirAll(filepath.Join(a.configDir, d), 0o755)
		}
		dest := filepath.Join(a.configDir, "sb-agent")
		if a.downloadBinary(url, dest, verifyExecVersion) {
			a.agentBin = dest
			a.agentMode = true
			a.infof("sb-agent 已下载启用（%s）", strings.TrimSpace(cmdOut(a.agentBin, "--version")))
			return
		}
		a.warnf("sb-agent 下载/校验失败（%s）", url)
	}
}
func (a *app) requireAgent() {
	a.resolveAgentMode()
	if a.agentMode {
		return
	}
	a.errf("未找到 sb-agent 二进制，订阅/流量统计/Argo 分流无法工作。获取方式任选其一：把 sb-agent-linux-<arch> 放到脚本同目录；或 --agent-bin <路径> 指定；或 --agent-url <URL> 下载（URL 支持 {arch} 占位符）。")
	os.Exit(1)
}
func (a *app) agentNeeded() bool {
	return a.subscribeEnabled || a.stats == "true" ||
		(a.argoType == "temp" && a.argoTunnel) ||
		(a.argoType == "token" && a.argoEnabled)
}
func (a *app) cleanupLegacy() {
	pairs := [][2]string{
		{"subscribe", "sing-box-subscribe"}, {"stats", "sing-box-stats"},
		{"argo-ws-temp-watch", "argo-ws-temp-watch"}, {"argo-sub-temp-watch", "argo-sub-temp-watch"},
		{"argo-subscribe", "argo-subscribe"},
	}
	for _, p := range pairs {
		if a.isAlpine() {
			a.manualStop(p[0], "旧服务 "+p[0])
			a.openrcRemove(p[0])
		}
		a.removeServiceUnit(p[1])
		os.Remove(filepath.Join(a.configDir, "run-"+p[0]+".sh"))
		os.Remove(filepath.Join(a.configDir, p[0]+".pid"))
	}
	for _, f := range []string{"subscribe-server.py", "stats-sampler.py", "argo-ws-temp-watch.sh", "argo-sub-temp-watch.sh"} {
		os.Remove(filepath.Join(a.configDir, f))
	}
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
	agentCmd := fmt.Sprintf("%s --config-dir %s --dispatch-port %d --subscribe-port %d --ws-origin 127.0.0.1:%d --metrics-port %d --stats-port %d --subscribe=%v --ws-proxy=%v --watch=%s --stats=%s --argo-restart-cmd=%s --server-ip=%s --dynamic-sub=%s",
		a.agentBin, a.configDir, agentPort, subscribePort, argoOriginPort, metricsPortWS, statsPort,
		a.subscribeEnabled, a.argoEnabled, watch, strOr(a.stats, "true"), restartCmd, serverIP, strOr(a.dynamicSub, "false"))
	a.registerService("agent", "sb-agent 守护进程", agentCmd)
	if a.isAlpine() {
		if !a.manualRestart("agent", "sb-agent 守护进程") {
			a.warnf("sb-agent 启动失败，看日志：tail -n 20 %s/log/agent.log", a.configDir)
		}
		return
	}
	if !cmdOK("systemctl", "restart", "sing-box-agent") && !cmdOK("systemctl", "start", "sing-box-agent") {
		a.warnf("sb-agent 启动失败，请用 systemctl status sing-box-agent 查看")
		return
	}
	a.logf("sb-agent 已启动（sing-box-agent.service，分流 127.0.0.1:%d）", agentPort)
}
func (a *app) removeAgentService() {
	if a.isAlpine() {
		a.manualStop("agent", "sb-agent 守护进程")
		a.openrcRemove("agent")
	}
	a.removeServiceUnit("sing-box-agent")
	os.Remove(filepath.Join(a.configDir, "run-agent.sh"))
	os.Remove(filepath.Join(a.configDir, "agent.pid"))
}
func (a *app) ensureSubscribeToken() {
	if a.subscribeToken == "" {
		a.subscribeToken = randHex(16)
	}
	for _, d := range []string{"conf", "sub", "cert", "log"} {
		os.MkdirAll(filepath.Join(a.configDir, d), 0o755)
	}
	p := filepath.Join(a.configDir, ".subscribe-token")
	os.WriteFile(p, []byte(a.subscribeToken), 0o600)
	os.Chmod(p, 0o600)
}
func (a *app) ensureStatsSecret() {
	if a.statsSecret == "" {
		a.statsSecret = randHex(16)
	}
	for _, d := range []string{"conf", "sub", "cert", "log"} {
		os.MkdirAll(filepath.Join(a.configDir, d), 0o755)
	}
	p := filepath.Join(a.configDir, ".stats-secret")
	os.WriteFile(p, []byte(a.statsSecret), 0o600)
	os.Chmod(p, 0o600)
}

// ---------- Argo ----------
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
			if m := regexp.MustCompile(`"TunnelID"\s*:\s*"([^"]*)"`).FindStringSubmatch(a.argoAuth); m != nil {
				tunnelID = m[1]
			}
		}
		if tunnelID == "" {
			a.errf("Argo Json 里找不到 TunnelID，请检查 --argo-auth 的内容")
			os.Exit(1)
		}
		for _, d := range []string{"conf", "sub", "cert", "log"} {
			os.MkdirAll(filepath.Join(a.configDir, d), 0o755)
		}
		os.WriteFile(filepath.Join(a.configDir, "tunnel.json"), []byte(a.argoAuth), 0o600)
		os.Chmod(filepath.Join(a.configDir, "tunnel.json"), 0o600)
		if a.subscribeArgo == "true" {
			a.ensureSubscribeToken()
		}
		yml := fmt.Sprintf("tunnel: %s\ncredentials-file: %s/tunnel.json\ningress:\n  - hostname: %s\n    service: http://127.0.0.1:%d\n  - service: http_status:404\n",
			tunnelID, a.configDir, a.argoDomainEff, agentPort)
		os.WriteFile(filepath.Join(a.configDir, "tunnel.yml"), []byte(yml), 0o644)
		a.argoRuns = fmt.Sprintf("%s tunnel --edge-ip-version auto --protocol http2 --config %s/tunnel.yml run", a.cloudflaredBin(), a.configDir)
		a.infof("Argo：Json 模式，隧道域名 %s", a.argoDomainEff)
	case vArgoToken(a.argoAuth):
		if a.argoDomain == "" {
			a.errf("Token 模式 Argo 需要 --argo-domain（固定隧道域名）")
			os.Exit(1)
		}
		a.argoType, a.argoDomainEff = "token", ""
		a.argoRuns = fmt.Sprintf("%s tunnel --edge-ip-version auto --protocol http2 run --token %s", a.cloudflaredBin(), a.argoAuth)
		a.infof("Argo：Token 模式，订阅走固定域名 %s（面板 ingress 请指向 http://127.0.0.1:%d），ws 走独立临时隧道", a.argoDomain, agentPort)
	case a.argoAuth == "" && a.argoDomain == "":
		a.argoType, a.argoDomainEff = "temp", ""
		a.argoRuns = fmt.Sprintf("%s tunnel --edge-ip-version auto --protocol http2 --no-autoupdate --metrics 127.0.0.1:%d --url http://127.0.0.1:%d", a.cloudflaredBin(), metricsPortWS, agentPort)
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
func (a *app) installCloudflared() bool {
	if !a.argoTunnel {
		return true
	}
	if st, err := os.Stat(a.cloudflaredBin()); err == nil && st.Mode()&0o111 != 0 {
		a.infof("cloudflared 已安装")
		return true
	}
	cfArch := map[string]string{"amd64": "amd64", "arm64": "arm64", "armv7": "arm", "armv6": "arm"}[a.arch]
	if cfArch == "" {
		a.warnf("未知架构 %s，装不了 cloudflared，Argo 跳过", a.arch)
		return false
	}
	a.infof("下载 cloudflared（Argo 用）...")
	for _, d := range []string{"conf", "sub", "cert", "log"} {
		os.MkdirAll(filepath.Join(a.configDir, d), 0o755)
	}
	if a.downloadBinary("https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-"+cfArch, a.cloudflaredBin(), verifyExecVersion) {
		a.infof("cloudflared 已安装")
		return true
	}
	a.warnf("cloudflared 下载/校验失败，Argo 服务跳过")
	return false
}
func (a *app) setupSubscribeService() {
	a.resolveAgentMode()
	if !a.subscribeEnabled {
		a.cleanupLegacy()
		return
	}
	a.requireAgent()
	a.ensureSubscribeToken()
	a.cleanupLegacy()
}
func (a *app) setupStatsService() {
	a.resolveAgentMode()
	if a.stats != "true" {
		a.cleanupLegacy()
	} else {
		a.requireAgent()
		a.ensureStatsSecret()
	}
	a.setupAgentService()
}
func (a *app) queryTempDomain() string {
	body := a.httpGet(fmt.Sprintf("http://127.0.0.1:%d/quicktunnel", metricsPortWS), 3*time.Second)
	if m := regexp.MustCompile(`[a-zA-Z0-9.-]+\.trycloudflare\.com`).FindString(body); m != "" {
		return m
	}
	for _, unit := range []string{"argo", "argo-ws"} {
		out := cmdOut("journalctl", "-u", unit, "--no-pager", "-n", "500")
		matches := regexp.MustCompile(`https://([a-zA-Z0-9.-]+\.trycloudflare\.com)`).FindAllStringSubmatch(out, -1)
		if len(matches) > 0 {
			return matches[len(matches)-1][1]
		}
	}
	return ""
}
func (a *app) applyTempDomain(domain string) {
	if domain == "" {
		return
	}
	oldB, _ := os.ReadFile(filepath.Join(a.configDir, ".argo-domain"))
	old := strings.TrimSpace(string(oldB))
	for _, f := range []string{"sub/subscription.txt", "sub/subscription-info.txt", "sub/sing-box.json"} {
		p := filepath.Join(a.configDir, f)
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		s := strings.ReplaceAll(string(data), "TRY_CLOUDFLARE_WS", domain)
		s = strings.ReplaceAll(s, "TRY_CLOUDFLARE_SUB", domain)
		if old != "" && old != domain {
			s = strings.ReplaceAll(s, old, domain)
		}
		os.WriteFile(p, []byte(s), 0o600)
	}
	if data, err := os.ReadFile(filepath.Join(a.configDir, "sub/subscription.txt")); err == nil {
		os.WriteFile(filepath.Join(a.configDir, "sub/subscription.b64"),
			[]byte(base64.StdEncoding.EncodeToString(data)), 0o600)
	}
	os.WriteFile(filepath.Join(a.configDir, ".argo-domain"), []byte(domain), 0o644)
	a.argoDomainEff = domain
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
		a.warnf("还没取到 ws 临时隧道域名（Argo 可能还在连 Cloudflare），sb-agent 守护会继续盯，拿到后自动回填；也可稍后看日志（systemd: journalctl -u argo -u argo-ws；Alpine: tail %s/log/argo.log %s/log/argo-ws.log）", a.configDir, a.configDir)
		return
	}
	a.applyTempDomain(domain)
	a.logf("Argo ws 临时隧道域名：%s（重启后会变）", domain)
}
func (a *app) refreshTempDomainLive() {
	if d := a.queryTempDomain(); d != "" {
		a.applyTempDomain(d)
	}
}
func (a *app) startCloudflaredService(name, cmd, label string) {
	a.registerService(name, label, cmd)
	if a.isAlpine() {
		if !a.manualRestart(name, label) {
			a.warnf("%s 启动失败，看日志：tail -n 20 %s/log/%s.log", label, a.configDir, name)
		}
		return
	}
	if !cmdOK("systemctl", "restart", name) && !cmdOK("systemctl", "start", name) {
		a.warnf("%s 服务启动失败，请用 systemctl status %s 查看", name, name)
		return
	}
	a.logf("%s 服务已启动（%s.service）", label, name)
}
func (a *app) stopCloudflaredService(name, label string) {
	if a.isAlpine() {
		a.manualStop(name, label)
		a.openrcRemove(name)
	}
	a.removeServiceUnit(name)
}
func (a *app) setupArgo() {
	a.resolveAgentMode()
	if !a.argoTunnel {
		a.cleanupLegacy()
		a.stopCloudflaredService("argo", "Argo")
		a.stopCloudflaredService("argo-ws", "ws 临时隧道")
		return
	}
	a.requireAgent()
	a.setupSubscribeService()
	a.setupAgentService()
	if !a.installCloudflared() {
		a.warnf("cloudflared 不可用，Argo 隧道未启动（修好网络后重跑 generate-config）")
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
			wsCmd := fmt.Sprintf("%s tunnel --edge-ip-version auto --protocol http2 --no-autoupdate --metrics 127.0.0.1:%d --url http://127.0.0.1:%d", a.cloudflaredBin(), metricsPortWS, agentPort)
			a.startCloudflaredService("argo-ws", wsCmd, "ws 临时隧道")
			a.fetchTempDomain()
		} else {
			a.stopCloudflaredService("argo-ws", "ws 临时隧道")
		}
	}
}
func (a *app) setupSystemd() {
	if a.isAlpine() {
		a.registerService("sing-box", "sing-box", fmt.Sprintf("%s run -c %s", a.binPath, a.configFile()))
		a.infof("Alpine + OpenRC：已生成 /etc/init.d/sing-box 并开机自启，安装后自动启动，sb -s 可启停")
		return
	}
	_, e1 := os.Stat(filepath.Join(a.systemdDir, "sing-box.service"))
	_, e2 := os.Stat("/lib/systemd/system/sing-box.service")
	if e1 != nil && e2 != nil {
		a.registerService("sing-box", "sing-box", fmt.Sprintf("%s run -c %s", a.binPath, a.configFile()))
	} else {
		cmdOK("systemctl", "daemon-reload")
		cmdOK("systemctl", "enable", "sing-box")
	}
}
func (a *app) startService() {
	if a.isAlpine() {
		a.registerService("sing-box", "sing-box", fmt.Sprintf("%s run -c %s", a.binPath, a.configFile()))
		if a.manualRestart("sing-box", "sing-box") {
			a.logf("sing-box 运行中 ✅（pid %s，日志 %s/log/sing-box.log，sb -s 可启停）", a.manualPID("sing-box"), a.configDir)
			return
		}
		a.errf("sing-box 启动失败，看日志：tail -n 50 %s/log/sing-box.log", a.configDir)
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
		a.errf("启动失败，看 log：journalctl -u sing-box -n 50 --no-pager")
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
func (a *app) showStats(action string) int {
	lastArgs := filepath.Join(a.configDir, "conf/last-args.conf")
	if _, e1 := os.Stat(lastArgs); e1 != nil {
		if _, e2 := os.Stat(a.configFile()); e2 != nil {
			a.println("sing-box 还没有安装，请先安装。")
			return 1
		}
	}
	if _, err := os.Stat(lastArgs); err == nil {
		save := a.loadMigrate
		a.loadMigrate = false
		a.loadLastArgsFile(lastArgs)
		a.loadMigrate = save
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
	secret := strings.TrimSpace(string(secretB))
	live := ""
	req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/connections", statsPort), nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	if resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req); err == nil {
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == 200 {
			live = string(data)
		}
	}
	a.println("==================================================")
	a.println(" 流量统计（本地统计，不上报；上传=客户端→服务器，下载=服务器→客户端）")
	a.println("==================================================")
	if live == "" {
		a.printf("sing-box 未运行或统计 API（127.0.0.1:%d）不可达，下面是采样守护最后记录的累计值。\n", statsPort)
	}
	stateData, err := os.ReadFile(filepath.Join(a.configDir, ".stats-state.json"))
	if err != nil {
		a.println("还没有采样数据（采样守护刚启动或 sing-box 还没跑起来），稍后再 sb -t。")
		return 0
	}
	var state struct {
		Since      string  `json:"since"`
		OffsetUp   float64 `json:"offset_up"`
		OffsetDown float64 `json:"offset_down"`
		LastUp     float64 `json:"last_up"`
		LastDown   float64 `json:"last_down"`
		Proto      map[string]struct {
			Up   float64 `json:"up"`
			Down float64 `json:"down"`
		} `json:"proto"`
	}
	json.Unmarshal(stateData, &state)
	since := state.Since
	if since == "" {
		since = "未知"
	}
	cumUp := state.OffsetUp + state.LastUp
	cumDown := state.OffsetDown + state.LastDown
	a.printf("统计起始：%s（跨 sing-box 重启累计，sb -t reset 重置）\n", since)
	a.printf("累计上传：%s\n", fmtBytes(cumUp))
	a.printf("累计下载：%s\n", fmtBytes(cumDown))
	a.printf("累计合计：%s\n", fmtBytes(cumUp+cumDown))
	activeByTag := map[string]int{}
	if live != "" {
		var lv struct {
			UploadTotal   float64 `json:"uploadTotal"`
			DownloadTotal float64 `json:"downloadTotal"`
			Connections   []struct {
				Metadata struct {
					Type string `json:"type"`
				} `json:"metadata"`
			} `json:"connections"`
		}
		json.Unmarshal([]byte(live), &lv)
		a.printf("本次启动：上传 %s / 下载 %s\n", fmtBytes(lv.UploadTotal), fmtBytes(lv.DownloadTotal))
		a.printf("当前连接：%d\n", len(lv.Connections))
		for _, c := range lv.Connections {
			parts := strings.Split(c.Metadata.Type, "/")
			activeByTag[parts[len(parts)-1]]++
		}
	}
	a.println("")
	a.println("按协议累计（采样聚合，连接在采样间隔内关闭会少计最后几秒）：")
	a.printf("  %-16s %14s %14s %8s\n", "协议", "上传", "下载", "连接")
	type kv struct {
		tag      string
		up, down float64
	}
	var rows []kv
	for tag, v := range state.Proto {
		rows = append(rows, kv{tag, v.Up, v.Down})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].up+rows[i].down > rows[j].up+rows[j].down })
	for _, r := range rows {
		a.printf("  %-16s %14s %14s %8d\n", r.tag, fmtBytes(r.up), fmtBytes(r.down), activeByTag[r.tag])
	}
	return 0
}
