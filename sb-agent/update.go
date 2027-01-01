package main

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

import (
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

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
		strings.HasPrefix(rawURL, "https://raw.githubusercontent.com/") {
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
	agent := ""
	for _, f := range fields[1:] {
		if strings.HasPrefix(f, "v") && strings.Contains(f, ".") {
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
		body, _ := io.ReadAll(io.LimitReader(resp.Body, limit))
		resp.Body.Close()
		if resp.StatusCode != 200 {
			lastErr = fmt.Errorf("%s 返回 %d", u, resp.StatusCode)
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
		out := cmdOut(p, "--version")
		if !strings.Contains(out, "sb-agent") {
			return false
		}
		if wantAgentVer != "" && !strings.Contains(out, wantAgentVer) {
			return false
		}
		// 降级防护：下载到的版本低于现有 dest 不覆盖
		if destVer != "" {
			if got := versionNumRe.FindString(out); got == "" ||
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
	a := &app{out: os.Stdout, errOut: os.Stderr, logFile: os.DevNull}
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
func updateAgentCore(agentURL, configDir string) (bool, string) {
	if err := validateHTTPSURL(agentURL); err != nil {
		return false, fmt.Sprintf("agent 下载地址非法：%v", err)
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return false, fmt.Sprintf("创建配置目录失败 %s：%v", configDir, err)
	}
	lock, err := tryFlockFile(filepath.Join(configDir, ".agent-update.lock"), 0)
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
	dest := filepath.Join(configDir, "sb-agent")
	if !downloadAgentBinary(agentURL, dest, wantAgent) {
		return false, fmt.Sprintf("下载/校验新版 v%s 失败，现有二进制未动", remote)
	}
	return true, fmt.Sprintf("已更新到 v%s", remote)
}

// sb update-agent：手动立即更新 + 重启守护
func (a *app) doUpdateAgent() int {
	a.checkRoot()
	a.loadLastArgs()
	if a.agentURL == "" {
		a.errf("agent 下载 URL 已禁用（--agent-url -），无法自动更新")
		a.fixf("去掉 --agent-url - 恢复默认 Release 地址，或手动下载新版二进制覆盖 %s/sb-agent", a.configDir)
		return 1
	}
	if err := validateHTTPSURL(a.agentURL); err != nil {
		a.errf("agent 下载地址非法：%v", err)
		a.fixf("改用 https:// 地址（--agent-url https://.../sb-agent-linux-{arch}，同目录须有 VERSION 与 SHA256SUMS），或去掉 --agent-url 恢复默认 Release")
		return 1
	}
	a.infof("当前 %s（%s），检查 Release 最新版...", scriptVersion, version)
	updated, msg := updateAgentCore(a.agentURL, a.configDir)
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

// startDaemonRestart 拉起 detached 重启命令（sleep 1 后重启本
// 服务，避开自杀竞态）；Start 失败返回错误，调用方不得假装已
// 重启而退出（systemd Restart=on-failure 对 exit 0 不拉起）。
func startDaemonRestart() error {
	restart := "systemctl restart sing-box-agent"
	if _, err := os.Stat("/etc/init.d/sing-box-agent"); err == nil {
		restart = "rc-service sing-box-agent restart"
	}
	cmd := exec.Command("sh", "-c", "sleep 1; "+restart)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("拉起守护重启命令失败（%s）：%w", restart, err)
	}
	return nil
}

// daemonAutoUpdate 守护周期检查（开启时每 24h）：仅当远端版本高于
// 当前（updateAgentCore 内 versionCompare 把关，永不降版本）且
// SHA256SUMS 哈希校验通过（fail-closed，永不降级）才替换；替换后
// 拉起 detached 重启命令再退出本进程，由 init 用新二进制拉起。
// 重启命令拉起失败则不退出：旧进程继续跑，下周期检查会重试
// （运行版仍低于远端，不会被误判已最新）。
func daemonAutoUpdate() {
	agentURL := normalizeAgentURL(envOr("SB_AGENT_URL", defaultAgentURL))
	updated, msg := updateAgentCore(agentURL, cfg.configDir)
	if !updated {
		log.Printf("agent 自动更新检查：%s", msg)
		return
	}
	log.Printf("agent 自动更新：%s，重启守护进程", msg)
	if err := startDaemonRestart(); err != nil {
		log.Printf("agent 自动更新已替换二进制但%v；本进程继续运行旧版，下周期重试重启，也可手动重启 sing-box-agent 服务", err)
		return
	}
	os.Exit(0)
}
