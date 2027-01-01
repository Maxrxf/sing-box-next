package main

// 平台层：命令执行、安全 HTTP 客户端、原子写、系统/架构检测、依赖安装。

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
