package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// 平台层：命令执行、安全 HTTP 客户端、原子写、系统/架构检测、依赖安装。

// runCmd 前台执行（包管理/check/服务重启）：10 分钟上限防挂死持
// CLI 锁，DEBIAN_FRONTEND 防 dpkg conffile 交互提问卡住 install。
// 编排层测试缝（生产默认值不变）：resolveAgentMode 的信任判定
// 读 os.Executable、detectOS 读 os-release，沙盒里指向假路径
// 才能覆盖候选选择/发行版判定，不碰真机文件。
var (
	osExecutable  = os.Executable
	osReleasePath = "/etc/os-release"
)

// runCmd 的 stdio 注入缝（生产恒为进程 stdio）：包管理/check
// 输出直达终端是交互语义，测试时换 buffer 才能断言输出且不
// 污染测试日志。只许测试改写，生产不赋值。
var (
	cmdStdin  io.Reader = os.Stdin
	cmdStdout io.Writer = os.Stdout
	cmdStderr io.Writer = os.Stderr
)

func runCmd(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.Stdout, c.Stderr, c.Stdin = cmdStdout, cmdStderr, cmdStdin
	c.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	c.WaitDelay = 5 * time.Second
	return c.Run()
}

// limitedBuffer 截断保存子进程输出（超限丢弃后续，防狂输出吃内存）。
type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.buf.Len(); room > 0 {
		if len(p) > room {
			b.buf.Write(p[:room])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

// cmdOut 捕获输出：30 秒超时 + 1MB 上限。验证/探测类调用挂死或
// 狂输出不能拖死调用方（曾无超时无界，候选二进制可挂死整个 CLI）。
func cmdOut(name string, args ...string) string {
	return cmdOutTimeout(30*time.Second, name, args...)
}

// cmdOutTimeout 带超时的 cmdOut（新二进制 --version 复验等）。
func cmdOutTimeout(timeout time.Duration, name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	out := &limitedBuffer{max: 1 << 20}
	c.Stdout = out
	c.WaitDelay = 5 * time.Second
	_ = c.Run()
	return out.buf.String()
}

// cmdOK 只看退出码：60 秒超时（systemctl enable --now 等服务
// 操作留足），输出丢弃；WaitDelay 防孙进程占管道不 EOF。
func cmdOK(name string, args ...string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.WaitDelay = 5 * time.Second
	return c.Run() == nil
}

// cmdCombined 合并 stdout+stderr 捕获：超时 + 1MB 上限（check/
// status/重启命令等裸 exec 统一走这里，不无界不挂死）。
func cmdCombined(timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	out := &limitedBuffer{max: 1 << 20}
	c.Stdout, c.Stderr = out, out
	c.WaitDelay = 5 * time.Second
	err := c.Run()
	return out.buf.Bytes(), err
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
		a.fatalf("", "请用 root 权限执行：sudo bash %s", a.prog)
	}
	if !configDirSafe(a.configDir) {
		a.fatalf("", "CONFIG_DIR=%s 不安全（须为绝对路径的专用目录，如 /etc/sing-box；浅路径/相对路径/系统目录/空格引号等特殊字符一律拒绝，卸载会整目录删除）", a.configDir)
	}
	a.configDir = filepath.Clean(a.configDir)
	if err := os.MkdirAll(a.configDir, 0o700); err != nil {
		a.fatalf("", "创建配置目录失败 %s：%v", a.configDir, err)
	}
	if err := os.Chmod(a.configDir, 0o700); err != nil { // 含凭证/订阅 token，目录仅 root
		a.fatalf("", "配置目录权限收紧失败 %s（应为 700）：%v", a.configDir, err)
	}
	os.MkdirAll(filepath.Dir(a.logFile), 0o755)
	a.ensureDirs()
	if f, err := os.OpenFile(a.logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		f.Close()
	}
}

func (a *app) detectOS() {
	a.osID, a.osLike = "unknown", ""
	if data, err := os.ReadFile(osReleasePath); err == nil {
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
		a.fatalf("", "不支持的架构：%s", m)
	}
}

var alpineIDRe = regexp.MustCompile(`(?m)^ID="?alpine"?$`)

func (a *app) isAlpine() bool {
	if a.pkg != "" {
		return a.pkg == "apk"
	}
	data, _ := os.ReadFile(osReleasePath)
	return alpineIDRe.Match(data)
}
func isMusl() bool {
	matches, _ := filepath.Glob("/lib/ld-musl-*.so.1")
	if len(matches) > 0 {
		return true
	}
	out, _ := cmdCombined(10*time.Second, "ldd", "--version")
	return strings.Contains(strings.ToLower(string(out)), "musl")
}

// installDeps 装 curl/ca-certificates 等依赖（证书 Go 原生生成，
// 不再依赖 openssl），返回是否就绪：包管理失败但 curl 已在 PATH
// 里算就绪；没有则上报失败，调用方聚合进退出码，
// 不再只警告后结尾报完成。
func (a *app) installDeps() bool {
	var err error
	switch a.pkg {
	case "deb":
		runCmd("apt-get", "update", "-qq")
		err = runCmd("apt-get", "install", "-y", "-qq", "curl", "ca-certificates")
	case "rpm":
		if err = runCmd("dnf", "install", "-y", "-q", "curl", "ca-certificates"); err != nil {
			err = runCmd("yum", "install", "-y", "-q", "curl", "ca-certificates")
		}
	case "apk":
		err = runCmd("apk", "add", "--no-cache", "bash", "curl", "ca-certificates", "openrc")
	case "arch":
		err = runCmd("pacman", "-Sy", "--noconfirm", "curl", "ca-certificates")
	default:
		a.warnf("未知包管理器，请手动确保 curl 已安装")
		err = os.ErrNotExist // 只认 PATH 里真有 curl
	}
	if err == nil || lookPath("curl") {
		return true
	}
	a.warnf("依赖安装失败，curl 未就绪")
	return false
}

// 安装状态记录：sysctl/防火墙原值记录与系统优化，卸载据此恢复。

// ---------- 安装状态记录 ----------
var sysctlPairs = []struct{ key, val string }{
	{"net.core.default_qdisc", "fq"}, {"net.ipv4.tcp_congestion_control", "bbr"},
	{"net.ipv4.tcp_fastopen", "3"}, {"net.core.rmem_max", "16777216"},
	{"net.core.wmem_max", "16777216"}, {"fs.file-max", "1000000"},
}

// sysctlKeyRes/sysctlPairRes 与 sysctlPairs 一一对应，包级预编译：
// key 版判某行是否设置该键，pair 版判整文件是否已有目标值。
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
func (a *app) stateAppend(line string) bool {
	a.ensureDirs()
	f, err := os.OpenFile(a.installStateFile(), os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err == nil {
		_, err = fmt.Fprintln(f, line)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err == nil {
		err = os.Chmod(a.installStateFile(), 0o600)
	}
	if err != nil {
		a.warnf("安装状态记录写入失败（%s）：%v，卸载时可能无法精确恢复 sysctl/防火墙", a.installStateFile(), err)
		return false
	}
	return true
}
func (a *app) recordSysctlState() bool {
	if a.stateRecorded("sysctl|") {
		return true
	}
	ok := true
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
		existed := 0
		if found {
			existed = 1
		}
		ok = a.stateAppend(fmt.Sprintf("sysctl|%s|%d|%s", key, existed, val)) && ok
	}
	return ok
}

// ufwPrefixRuleExists (?m)^prefix\s+ALLOW（\s 含换行，ALLOW 可在
// 下一行）；v6 行形态 port/proto (v6)\s+ALLOW，ufw 未开 IPv6 时无。
func ufwPrefixRuleExists(out, prefix string) bool {
	return regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(prefix) + `\s+ALLOW`).MatchString(out)
}

// firewalldRunning 精确比对 --state 输出：未运行时输出
// "not running"，子串包含判定会误判为运行中。
func firewalldRunning() bool {
	return strings.TrimSpace(cmdOut("firewall-cmd", "--state")) == "running"
}

func fwRuleExists(backend, proto, port string) bool {
	switch backend {
	case "iptables", "ip6tables":
		return lookPath(backend) && cmdOK(backend, "-C", "INPUT", "-p", proto, "--dport", port, "-j", "ACCEPT")
	case "ufw":
		return lookPath("ufw") && ufwPrefixRuleExists(cmdOut("ufw", "status"), port+"/"+proto)
	case "firewalld":
		return lookPath("firewall-cmd") && cmdOK("firewall-cmd", "--permanent", "--query-port="+port+"/"+proto)
	}
	return false
}

// recordFWBackend 只记录实际将触碰的后端（触碰前查 existed）：
// 未用后端不入状态，卸载不会误删用户后来加的同名规则。
func (a *app) recordFWBackend(backend, proto, port string) bool {
	if a.stateRecorded(fmt.Sprintf("fw|%s|%s|%s|", backend, proto, port)) {
		return true
	}
	existed := 0
	if fwRuleExists(backend, proto, port) {
		existed = 1
	}
	return a.stateAppend(fmt.Sprintf("fw|%s|%s|%s|%d", backend, proto, port, existed))
}

// optimizeSystem 返回落盘类子项是否全成（sysctl/limits 写失败、
// 状态记录失败计失败；BBR 内核不支持只警告不计，sing-box 照常跑）。
func (a *app) optimizeSystem() bool {
	ok := a.recordSysctlState()
	data, _ := os.ReadFile(a.sysctlConf)
	content := string(data)
	// 逐项判缺失（注释行不算已设置）：曾以 qdisc 子串短路整组，
	// 只有 qdisc 或注释行时其余 5 项全被跳过。
	var add strings.Builder
	for i, kv := range sysctlPairs {
		if !sysctlPairRes[i].MatchString(content) {
			fmt.Fprintf(&add, "%s=%s\n", kv.key, kv.val)
		}
	}
	if add.Len() > 0 {
		f, err := os.OpenFile(a.sysctlConf, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o644)
		if err == nil {
			_, err = f.WriteString(add.String())
			if cerr := f.Close(); err == nil {
				err = cerr
			}
		}
		if err != nil {
			a.warnf("写入 %s 失败：%v，BBR 等优化项可能未生效", a.sysctlConf, err)
			ok = false
		}
	}
	cmdOK("sysctl", "-p")
	if !a.isAlpine() {
		dir := filepath.Join(a.systemdDir, "sing-box.service.d")
		if err := writeFileAtomicSys(filepath.Join(dir, "limits.conf"), []byte("[Service]\nLimitNOFILE=1000000\nLimitNPROC=100000\n"), 0o644); err != nil {
			a.warnf("写入 systemd limits drop-in 失败：%v，文件上限可能不生效", err)
			ok = false
		}
	}
	if !strings.Contains(cmdOut("sysctl", "net.ipv4.tcp_congestion_control"), "bbr") {
		a.warnf("BBR 未生效（可能 VPS 内核不支持，不影响 sing-box 运行）")
	}
	return ok
}

// 防火墙：协议端口放行、hy2 端口跳跃 REDIRECT。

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

// iptables 持久化文件目录（测试改指临时目录）。
var fwRulesDir, fwSysconfigDir = "/etc/iptables", "/etc/sysconfig"

// firewalld 配置目录（测试改指临时目录）：二进制已卸但配置
// 目录仍在时，永久规则可能随重装 firewalld 复活。
var fwFirewalldDir = "/etc/firewalld"

func writeIptablesSave(backend, path string) bool {
	out := cmdOut(backend + "-save")
	return strings.Contains(out, "COMMIT") &&
		writeFileAtomicSys(path, []byte(out), 0o644) == nil
}

// persistIptablesOne 单后端落盘：Alpine OpenRC 服务 save 并注册
// boot；Debian rules.v4|v6 只在 /etc/iptables 目录已存在时写
// （目录由 iptables-persistent 建，无目录写了也无人读）；RHEL
// sysconfig 文件已存在才写并 enable 对应服务。
func (a *app) persistIptablesOne(backend string) bool {
	v6 := backend == "ip6tables"
	if a.isAlpine() {
		if _, err := os.Stat(filepath.Join(a.initdDir, backend)); err != nil {
			return false
		}
		name := "rules-save"
		if v6 {
			name = "rules6-save"
		}
		saved := cmdOK("rc-service", backend, "save") ||
			writeIptablesSave(backend, filepath.Join(fwRulesDir, name))
		return saved && (rcInRunlevel(backend, "boot") ||
			cmdOK("rc-update", "add", backend, "boot"))
	}
	name := "rules.v4"
	if v6 {
		name = "rules.v6"
	}
	if st, err := os.Stat(fwRulesDir); err == nil && st.IsDir() &&
		writeIptablesSave(backend, filepath.Join(fwRulesDir, name)) {
		return true
	}
	path := filepath.Join(fwSysconfigDir, backend)
	if _, err := os.Stat(path); err == nil && writeIptablesSave(backend, path) {
		return !lookPath("systemctl") || cmdOK("systemctl", "enable", backend)
	}
	return false
}

// persistIptables 运行时规则落盘、重启不丢：netfilter-persistent
// 一把存双栈，其余逐后端。无机制/落盘失败明确警告不计失败
// （运行时已放行、节点当前可用，计失败极简机每次生成恒报部分
// 失败）；警告给出装机制后重跑的修复路径。
func (a *app) persistIptables(backends []string) {
	if len(backends) == 0 || !a.isAlpine() && lookPath("netfilter-persistent") &&
		cmdOK("netfilter-persistent", "save") {
		return
	}
	var failed []string
	for _, b := range backends {
		if !a.persistIptablesOne(b) {
			failed = append(failed, b)
		}
	}
	if len(failed) > 0 {
		a.warnf("%s 规则未能持久化，重启后失效；装 iptables-persistent（Alpine: iptables-openrc 并 rc-update add iptables boot；RHEL: iptables-services）后重跑 generate-config", strings.Join(failed, "/"))
	}
}

// stripPersistedFW 从持久化文件只删自有规则行，其余原样保留：
// port 非空删恰为自插形态的 INPUT 放行行（-A INPUT -p tcp
// [-m tcp] --dport 443 -j ACCEPT，带源/接口限定的同端口行不
// 删）；port 空删自有标记的 hopping REDIRECT 行。文件不存在
// 跳过，写失败返回 false。
func stripPersistedFW(proto, port string) bool {
	ok := true
	files := []string{filepath.Join(fwRulesDir, "rules.v4"), filepath.Join(fwRulesDir, "rules.v6"),
		filepath.Join(fwRulesDir, "rules-save"), filepath.Join(fwRulesDir, "rules6-save"),
		filepath.Join(fwSysconfigDir, "iptables"), filepath.Join(fwSysconfigDir, "ip6tables")}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		lines := strings.Split(string(data), "\n")
		kept, changed := lines[:0], false
		for _, l := range lines {
			fields := strings.Fields(l)
			own := false
			if port == "" {
				own = len(fields) > 2 && fields[0] == "-A" && fields[1] == "PREROUTING" &&
					strings.Contains(l, "sing-box-hy2-hopping") && strings.Contains(l, "-j REDIRECT")
			} else {
				if len(fields) == 10 && fields[4] == "-m" && fields[5] == proto {
					fields = append(fields[:4], fields[6:]...)
				}
				own = len(fields) == 8 && fields[0] == "-A" && fields[1] == "INPUT" &&
					fields[2] == "-p" && fields[3] == proto && fields[4] == "--dport" &&
					fields[5] == port && fields[6] == "-j" && fields[7] == "ACCEPT"
			}
			if own {
				changed = true
				continue
			}
			kept = append(kept, l)
		}
		if changed && writeFileAtomicSys(f, []byte(strings.Join(kept, "\n")), 0o644) != nil {
			ok = false
		}
	}
	return ok
}

// openFirewall 放行单端口。ufw/firewalld 成功即止（本身持久化、
// firewalld 双栈；ufw 无 (v6) 行时只补 ip6tables，不双插 v4）；
// 失败才直插 iptables/ip6tables 并落盘。无任何后端（ufw/
// firewalld 未运行且无 iptables）无拦截证据，警告不计失败；
// 有后端却全失败计失败。单栈失败另一栈成功只警告（v6 内核
// 禁用机 ip6tables 恒失败不应拖垮整次生成）。
func (a *app) openFirewall(port, proto string) bool {
	activeFailed := false
	if lookPath("ufw") && strings.Contains(cmdOut("ufw", "status"), "Status: active") {
		ok := a.recordFWBackend("ufw", proto, port)
		if cmdOK("ufw", "allow", port+"/"+proto) {
			if ufwPrefixRuleExists(cmdOut("ufw", "status"), port+"/"+proto+" (v6)") {
				return ok
			}
			if !lookPath("ip6tables") {
				a.warnf("ufw 未覆盖 IPv6（无 %s/%s (v6) 规则）且无 ip6tables 可补，IPv6 入站可能被拦；/etc/default/ufw 设 IPV6=yes 后 ufw reload", port, proto)
				return ok
			}
			ok = a.recordFWBackend("ip6tables", proto, port) && ok
			if addIptablesRule("ip6tables", proto, port) {
				a.persistIptables([]string{"ip6tables"})
			} else {
				a.warnf("ip6tables 补放行 %s/%s 失败，IPv6 入站可能被拦", port, proto)
			}
			return ok
		}
		a.warnf("ufw 放行 %s/%s 失败，改走 iptables/ip6tables 直插", port, proto)
		activeFailed = true
	} else if lookPath("firewall-cmd") && firewalldRunning() {
		ok := a.recordFWBackend("firewalld", proto, port)
		if cmdOK("firewall-cmd", "--permanent", "--add-port="+port+"/"+proto) {
			if cmdOK("firewall-cmd", "--reload") {
				return ok
			}
			// 永久规则已落盘，再直插 iptables 重启后成双份；如实报失败
			a.warnf("firewalld 已永久放行 %s/%s 但 reload 失败，运行时未生效；手动 firewall-cmd --reload", port, proto)
			return false
		}
		a.warnf("firewalld 放行 %s/%s 失败，改走 iptables/ip6tables 直插", port, proto)
		activeFailed = true
	}
	ok, present := true, false
	var opened []string
	for _, b := range []string{"iptables", "ip6tables"} {
		if !lookPath(b) {
			continue
		}
		present = true
		ok = a.recordFWBackend(b, proto, port) && ok
		if addIptablesRule(b, proto, port) {
			opened = append(opened, b)
		} else {
			a.warnf("%s 放行 %s/%s 失败，入站可能被拦（手动：%s -I INPUT -p %s --dport %s -j ACCEPT）", b, port, proto, b, proto, port)
		}
	}
	if len(opened) == 0 {
		if !present && !activeFailed {
			a.warnf("未检测到本机防火墙后端（ufw/firewalld 未运行且无 iptables），未做本机放行；云安全组/上游防火墙如有拦截请手动放行 %s/%s", port, proto)
			return true
		}
		a.warnf("端口 %s/%s 未能通过任何防火墙后端放行，节点可能连不通；确认云厂商安全组与本机防火墙后重跑 generate-config", port, proto)
		return false
	}
	a.persistIptables(opened)
	return ok
}
func (a *app) openProtocolFirewall(proto string, port int) bool {
	if proto == "vless-ws-tls" {
		return true // ws 只走 Argo 回环 18081，不占公网端口、不开防火墙
	}
	ok := true
	transports := []string{transportOf(proto)}
	if transports[0] == "both" {
		transports = []string{"tcp", "udp"}
	}
	for _, tp := range transports {
		ok = a.openFirewall(strconv.Itoa(port), tp) && ok
	}
	if proto == "hysteria2" && a.hy2Hopping != "" {
		ok = a.openFirewall(a.hy2Hopping, "udp") && ok
		ok = a.setupHoppingRedirect(a.hy2Hopping, port) && ok
	}
	return ok
}
func (a *app) clearHoppingRedirect() bool {
	state := a.hoppingStateFile()
	data, err := os.ReadFile(state)
	if err != nil {
		return true
	}
	fields := strings.Fields(string(data))
	if len(fields) != 2 || !validHopping(fields[0]) || !vPort(fields[1]) {
		// 内容损坏：不把未校验字段拼进 iptables argv；状态文件
		// 保留并警告，人工核对后删（规则可能仍在）。
		a.warnf("端口跳跃状态文件内容异常（%s），未清理 nat 规则，请人工核对 iptables -t nat 后删除该文件", state)
		return false
	}
	rng, port := fields[0], fields[1]
	cleared := true
	for _, cmd := range []string{"iptables", "ip6tables"} {
		if !lookPath(cmd) {
			continue
		}
		for cmdOK(cmd, "-t", "nat", "-C", "PREROUTING", "-p", "udp", "--dport", rng, "-m", "comment", "--comment", "sing-box-hy2-hopping", "-j", "REDIRECT", "--to-ports", port) {
			if !cmdOK(cmd, "-t", "nat", "-D", "PREROUTING", "-p", "udp", "--dport", rng, "-m", "comment", "--comment", "sing-box-hy2-hopping", "-j", "REDIRECT", "--to-ports", port) {
				cleared = false
				break
			}
		}
	}
	// 运行时删净后同步删持久化文件中的自有行，重启不复活；
	// 删行失败保留状态文件供下次再清。
	if cleared && !stripPersistedFW("", "") {
		cleared = false
	}
	if cleared {
		os.Remove(state)
	} else {
		// 删规则失败保留状态文件，下次生成/卸载还能再清，不丢记录。
		a.warnf("端口跳跃 nat 规则删除失败，状态文件保留（%s）供下次清理", state)
	}
	return cleared
}

func (a *app) setupHoppingRedirect(rng string, port int) bool {
	if !validHopping(rng) {
		a.warnf("端口跳跃范围格式不对（应为 起:止，如 50000:51000）：%s，跳过重定向", rng)
		return false
	}
	clearOK := a.clearHoppingRedirect()
	var opened []string
	for _, cmd := range []string{"iptables", "ip6tables"} {
		if !lookPath(cmd) {
			continue
		}
		p := strconv.Itoa(port)
		if cmdOK(cmd, "-t", "nat", "-C", "PREROUTING", "-p", "udp", "--dport", rng, "-m", "comment", "--comment", "sing-box-hy2-hopping", "-j", "REDIRECT", "--to-ports", p) ||
			cmdOK(cmd, "-t", "nat", "-A", "PREROUTING", "-p", "udp", "--dport", rng, "-m", "comment", "--comment", "sing-box-hy2-hopping", "-j", "REDIRECT", "--to-ports", p) {
			opened = append(opened, cmd)
		}
	}
	if len(opened) > 0 {
		a.persistIptables(opened)
		a.ensureDirs()
		if err := writeFileAtomicSys(a.hoppingStateFile(), []byte(fmt.Sprintf("%s %d\n", rng, port)), 0o644); err != nil {
			a.warnf("端口跳跃状态文件写入失败：%v（规则已加，卸载/清理时可能漏删 nat 规则）", err)
			clearOK = false
		}
		a.logf("Hy2 端口跳跃已启用：UDP %s -> %d", rng, port)
	} else {
		a.warnf("端口跳跃重定向规则添加失败（无 iptables 或权限不足），跳跃端口将无法连通")
	}
	return len(opened) > 0 && clearOK
}

// 证书：自签 cert.pem/cert_200.pem 生成、配对校验、pin 指纹。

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
	a.fatalf(fmt.Sprintf("确认 %s/cert 可写，删掉 %s/cert 下残缺的 cert.pem/key.pem/cert_200.pem 后重跑 generate-config", a.configDir, a.configDir), "%s：%v", what, err)
}

var sniSafeRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)

// certError 证书链错误（what+err 分开保 CLI certFatal 文案原样）：
// 守护复用 ensureCert200At 时以 error 返回重试，不带 CLI fatal 语义。
type certError struct {
	what string
	err  error
}

func (e *certError) Error() string { return e.what + "：" + e.err.Error() }

func certSNIE(sni string) (string, error) {
	sni = strOr(sni, defaultSNI)
	if !sniSafeRe.MatchString(sni) {
		return "", &certError{"SNI 含非法字符，拒绝签进证书", fmt.Errorf("%q", sni)}
	}
	return sni, nil
}

func (a *app) certSNI() string {
	sni, err := certSNIE(a.sni)
	if err != nil {
		if ce, ok := err.(*certError); ok {
			a.certFatal(ce.what, ce.err)
		}
		a.certFatal("SNI 校验失败", err)
	}
	return sni
}

// selfSignedPEM Go 原生自签证书（crypto/x509 已被 tls 拉入，不增
// 体积，删 openssl 外部依赖）：CN 与唯一 SAN 都是 sni（旧 openssl
// 主证书只有 CN，补 SAN 后 pin/校验口径不变），总有效期恰 days 天
// （NotBefore 回拨 1 分钟容时钟偏差，cert_200 不超 200 天上限）。
func selfSignedPEM(sni string, key crypto.Signer, days int) ([]byte, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now().Add(-time.Minute).Truncate(time.Second)
	tpl := &x509.Certificate{
		SerialNumber: serial.Add(serial, big.NewInt(1)),
		Subject:      pkix.Name{CommonName: sni},
		DNSNames:     []string{sni},
		NotBefore:    now,
		NotAfter:     now.Add(time.Duration(days) * 24 * time.Hour),
		// IsCA+CertSign 与旧 openssl req -x509 默认一致：钉整证的
		// 客户端（naive）把自签证当信任锚验链，无 CA 标记会被拒。
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// parsePrivateKeyPEM 解析存量私钥（PKCS#8/PKCS#1/EC，openssl 与
// Go 生成的都认），供 cert_200 用同一把 key 重签。
func parsePrivateKeyPEM(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("私钥不是 PEM")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if signer, ok := k.(crypto.Signer); ok {
			return signer, nil
		}
		return nil, fmt.Errorf("私钥类型不支持签名")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return x509.ParseECPrivateKey(block.Bytes)
}

func (a *app) ensureCert() (string, string) {
	cert := a.certFile()
	key := a.keyFile()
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
		keyObj, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			a.certFatal("生成证书私钥失败", err)
		}
		certPEM, err := selfSignedPEM(sni, keyObj, 3650)
		if err != nil {
			a.certFatal("生成自签证书失败", err)
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(keyObj)})
		if err := writeFileAtomicSys(tmpKey, keyPEM, 0o600); err != nil {
			a.certFatal("创建私钥临时文件失败", err)
		}
		if err := writeFileAtomicSys(tmpCert, certPEM, 0o644); err != nil {
			a.certFatal("创建证书临时文件失败", err)
		}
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
		fmt.Fprintf(a.errW(), "%s[INFO] 已生成自签证书 %s（CN=%s，客户端需 allow insecure / 跳过验证）%s\n", blue, cert, sni, nc)
	}
	// 存量证书也做最终配对校验，不配对不放行
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		a.certFatal("证书与私钥不配对或缺失，已中止生成", err)
	}
	return cert, key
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

// ensureCert200At cert_200 生成/复用核心（error 化，CLI 与守护共用）：
// 不构造 app、不 fatal；失败返回 certError，调用方决定中止或重试。
func ensureCert200At(p paths, sni string, errOut io.Writer) (string, error) {
	cert200 := p.cert200File()
	key := p.keyFile()
	sni, err := certSNIE(sni)
	if err != nil {
		return "", err
	}
	if !cert200Reusable(cert200, key, sni) {
		os.MkdirAll(p.certDir(), 0o700)
		keyData, err := os.ReadFile(key)
		if err != nil {
			return "", &certError{"Naive 200 天证书需要已有私钥 " + key + "，但它不存在（先生成主证书）", err}
		}
		keyObj, err := parsePrivateKeyPEM(keyData)
		if err != nil {
			return "", &certError{"Naive 200 天证书私钥不可解析", err}
		}
		certPEM, err := selfSignedPEM(sni, keyObj, 200)
		if err != nil {
			return "", &certError{"生成 Naive 200 天证书失败", err}
		}
		tmpCert := atomicTmpPath(cert200)
		defer os.Remove(tmpCert)
		if err := writeFileAtomicSys(tmpCert, certPEM, 0o644); err != nil {
			return "", &certError{"创建 Naive 证书临时文件失败", err}
		}
		// 落盘前按守护复用判据全验（配对/SNI/有效期），不过不替换旧证
		if !cert200Reusable(tmpCert, key, sni) {
			return "", &certError{"新生成的 Naive 证书校验不通过（配对/SNI/有效期），已中止（旧证书未动）", fmt.Errorf("cert_200 与 key/SNI %s 不符或有效期异常", sni)}
		}
		if err := os.Rename(tmpCert, cert200); err != nil {
			return "", &certError{"Naive 证书落盘失败", err}
		}
		syncDir(filepath.Dir(cert200))
		fmt.Fprintf(errOut, "%s[INFO] 已生成 Naive 专用 200 天自签证书 %s（SAN=%s，临期守护自动重签）%s\n", blue, cert200, sni, nc)
	}
	os.Chmod(key, 0o600)
	// 最终保证：留下的证书守护可直接复用/临期重签
	if !cert200Reusable(cert200, key, sni) {
		return "", &certError{"Naive 证书与私钥不配对或 SNI/有效期不符，已中止生成", fmt.Errorf("cert_200 不可复用（SNI %s）", sni)}
	}
	return cert200, nil
}

func (a *app) ensureCert200() string {
	cert200, err := ensureCert200At(a.paths, a.sni, a.errW())
	if err != nil {
		if ce, ok := err.(*certError); ok {
			a.certFatal(ce.what, ce.err)
		}
		a.certFatal("Naive 证书生成失败", err)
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

// agent 自身：二进制定位/下载、守护服务注册、订阅/统计 secret 文件。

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
// agentVerCache 同一二进制（path+size+mtime）只探版一次：
// resolve 一次曾把同一文件执行最多 4 遍。
var agentVerCache sync.Map

func agentVersionOf(path string) string {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&0o111 == 0 {
		return ""
	}
	key := fmt.Sprintf("%s|%d|%d", path, st.Size(), st.ModTime().UnixNano())
	if v, ok := agentVerCache.Load(key); ok {
		return v.(string)
	}
	ver := ""
	// 只认首行 "sb-agent vX.Y.Z"（--version 实际输出），任意位置
	// 含 sb-agent+版本号的无关输出不认，防降级基准被污染。
	out := cmdOutTimeout(10*time.Second, path, "--version")
	if line, _, _ := strings.Cut(out, "\n"); strings.HasPrefix(strings.TrimSpace(line), "sb-agent ") {
		if v := versionNumRe.FindString(line); v != "" {
			ver = "v" + v
		}
	}
	agentVerCache.Store(key, ver)
	return ver
}

func (a *app) resolveAgentMode() {
	if a.agentResolved {
		return
	}
	a.agentResolved = true
	a.agentMode = false
	self, _ := osExecutable()
	arch := strOr(a.arch, "amd64")
	dest := a.agentFile()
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
		return
	}
	if a.agentURL != "" && a.agentURL != "-" {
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
	a.fatalf("把 sb-agent-linux-<arch> 放到脚本同目录，或 --agent-bin <路径> 指定，或 --agent-url <URL> 下载（支持 {arch} 占位符）；已有旧版可 sb update-agent", "未找到 sb-agent 二进制，订阅/流量统计/Argo 分流无法工作")
}
func (a *app) agentNeeded() bool {
	return a.subscribeEnabled || a.stats.or(false) ||
		(a.argoType == "temp" && a.argoTunnel) ||
		(a.argoType == "token" && a.argoEnabled)
}
func (a *app) tunnelRestartCmd(name string) string {
	if a.isAlpine() {
		return "rc-service," + openrcSvcName(name) + ",restart"
	}
	return "systemctl,restart," + name
}
func (a *app) setupAgentService() bool {
	a.resolveAgentMode()
	if !a.agentNeeded() {
		return a.removeService("agent", "sb-agent 守护进程", "sing-box-agent")
	}
	a.requireAgent()
	a.ensureSubscribeToken()
	if a.stats.or(false) {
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
	if _, ok := parseIP(strings.Trim(serverIP, "[]")); serverIP != "" && serverIP != "SERVER_IP" && !ok {
		a.warnf("服务器 IP 非法（%q），守护 --server-ip 已清空（sb -d 第 7 项改对或恢复自动探测）", serverIP)
		serverIP = ""
	}
	boolArg := func(name string, v triState, def string) string {
		if v == triUnset {
			return def
		}
		if v != triTrue && v != triFalse {
			a.warnf("%s 值非法（%q），守护参数回退 %s（只认 true/false）", name, string(v), def)
			return def
		}
		return string(v)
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
	ok := a.registerService("agent", "sb-agent 守护进程", agentCmd)
	restarted := a.restartRegisteredService("agent", "sb-agent 守护进程", "sing-box-agent")
	if restarted && !a.isAlpine() {
		a.logf("sb-agent 已启动（sing-box-agent.service）")
	}
	return ok && restarted
}

// restartRegisteredService 重启已注册服务并验活（Alpine OpenRC
// manualStart 内已验；systemd restart 退出 0 不算数，须 is-active
// 为真——进程秒崩进 auto-restart 时 restart 照样报成功）。
func (a *app) restartRegisteredService(key, label, unit string) bool {
	if a.isAlpine() {
		return a.manualRestart(key, label)
	}
	// 与 Alpine manualStart 同持久语义：重启同时确保开机自启，
	// enable 失败不报假成功（进程活但重启后不会自启）。
	ok := cmdOK("systemctl", "enable", unit)
	if !ok {
		a.warnf("%s 开机自启注册失败（systemctl enable %s），重启后不会自启", label, unit)
	}
	if cmdOK("systemctl", "restart", unit) || cmdOK("systemctl", "start", unit) {
		for i := 0; i < 10 && !cmdOK("systemctl", "is-active", "--quiet", unit); i++ {
			time.Sleep(svcPollInterval)
		}
		if cmdOK("systemctl", "is-active", "--quiet", unit) {
			return ok
		}
	}
	a.warnf("%s 启动失败，请用 systemctl status %s 查看", label, unit)
	return false
}

// removeService 停用并移除服务（OpenRC + systemd 两套都清，兼容残留）
func (a *app) removeService(key, label, unit string) bool {
	ok := true
	if a.isAlpine() {
		ok = a.manualStop(key, label)
		ok = a.openrcRemove(key) && ok
	}
	return a.removeServiceUnit(unit) && ok
}
func (a *app) ensureSecretFile(name string, cur *string) {
	if *cur == "" {
		*cur = randHex(16)
	}
	a.ensureDirs()
	p := a.join(name)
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
		a.fatalf(fmt.Sprintf("确认 %s 可写后重跑 generate-config", a.configDir), "写入密钥文件失败 %s：%v", p, err)
	}
}
func (a *app) ensureSubscribeToken() { a.ensureSecretFile(".subscribe-token", &a.subscribeToken) }
func (a *app) ensureStatsSecret()    { a.ensureSecretFile(".stats-secret", &a.statsSecret) }
