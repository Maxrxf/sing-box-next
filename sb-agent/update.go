package main

// agent 自动更新：仓库根 VERSION 文件（"vX.Y sb-agent vA.B.C"）
// 与当前 scriptVersion 比对；新版下载对应架构二进制、SHA256SUMS
// 哈希 fail-closed 校验（取不到哈希拒绝更新，守护自动更新永不降级、
// 永不降版本）、校验 --version、备份旧二进制后原子替换、替换后
// 复验失败回滚，并重启守护服务。
// 手动 sb update-agent 立即更新；守护周期检查默认关，sb -d 第 14 项
// 或 --auto-update true 开启后每 24h 检查并自动更新。

import (
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const defaultVersionURL = "https://raw.githubusercontent.com/Maxrxf/sing-box-next/main/VERSION"

// agentVersionURL 版本文件 URL：SB_AGENT_VERSION_URL 覆盖；否则由 agent
// 下载 URL 推导（.../sb-agent-linux-{arch} -> .../VERSION），自定义 URL
// 推导不出时回退默认仓库。
func agentVersionURL(agentURL string) string {
	if v := os.Getenv("SB_AGENT_VERSION_URL"); v != "" {
		return v
	}
	if strings.Contains(agentURL, "sb-agent-linux-{arch}") {
		return strings.Replace(agentURL, "sb-agent-linux-{arch}", "VERSION", 1)
	}
	return defaultVersionURL
}

// mirrorURLs 直连 + GitHub 镜像 fallback（downloadBinary 与版本检查共用）
func mirrorURLs(url string) []string {
	urls := []string{url}
	mirror := envOr("SB_GH_MIRROR", "https://gh-proxy.com/")
	if mirror == "none" || mirror == "off" || mirror == "-" {
		mirror = ""
	}
	if mirror != "" && (strings.HasPrefix(url, "https://github.com/") ||
		strings.HasPrefix(url, "https://raw.githubusercontent.com/")) {
		urls = append(urls, strings.TrimSuffix(mirror, "/")+"/"+url)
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

func fetchRemoteVersion(agentURL string) (string, string, error) {
	var lastErr error
	for _, u := range mirrorURLs(agentVersionURL(agentURL)) {
		client := secureHTTPClient(30 * time.Second)
		resp, err := client.Get(u)
		if err != nil {
			lastErr = err
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode != 200 {
			lastErr = fmt.Errorf("%s 返回 %d", u, resp.StatusCode)
			continue
		}
		script, agent := parseVersionFile(string(body))
		if script == "" {
			lastErr = fmt.Errorf("%s 内容无法解析", u)
			continue
		}
		return script, agent, nil
	}
	return "", "", lastErr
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

// fetchAgentSHA 从 agent 下载 URL 同目录的 SHA256SUMS 取对应架构哈希；
// 推导不出或拉不到返回空，调用方 fail-closed 拒绝下载/更新（不降级）。
func fetchAgentSHA(agentURL, arch string) string {
	sumsURL := ""
	switch {
	case strings.Contains(agentURL, "sb-agent-linux-{arch}"):
		sumsURL = strings.Replace(agentURL, "sb-agent-linux-{arch}", "SHA256SUMS", 1)
	case strings.Contains(agentURL, "sb-agent-linux-"+arch):
		sumsURL = strings.Replace(agentURL, "sb-agent-linux-"+arch, "SHA256SUMS", 1)
	default:
		return ""
	}
	for _, u := range mirrorURLs(sumsURL) {
		client := secureHTTPClient(15 * time.Second)
		resp, err := client.Get(u)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if resp.StatusCode != 200 {
			continue
		}
		if sha := parseSHA256SUMS(string(body), "sb-agent-linux-"+arch); sha != "" {
			return sha
		}
	}
	return ""
}

// downloadAgentBinary 下载并原子替换 dest；SHA256SUMS 哈希取不到即
// fail-closed 拒绝（守护自动更新同样永不降级）。替换前备份旧二进制，
// 替换后复验 --version 失败则回滚旧版。失败不动/恢复现有 dest。
func downloadAgentBinary(agentURL, dest, wantAgentVer string) bool {
	arch := agentArch()
	if arch == "" || agentURL == "" {
		return false
	}
	sha := fetchAgentSHA(agentURL, arch)
	if !isSHA256Hex(sha) {
		log.Printf("agent 更新拒绝：未取得 SHA256SUMS 校验和（%s），fail-closed 不下载未验证二进制；检查网络/GitHub 可达性后重试", agentURL)
		return false
	}
	url := strings.ReplaceAll(agentURL, "{arch}", arch)
	verify := func(p string) bool {
		out := cmdOut(p, "--version")
		if !strings.Contains(out, "sb-agent") {
			return false
		}
		return wantAgentVer == "" || strings.Contains(out, wantAgentVer)
	}
	// 备份旧二进制（同目录随机名），供替换后复验失败回滚
	backup := ""
	if st, err := os.Stat(dest); err == nil && st.Mode().IsRegular() {
		backup = atomicTmpPath(dest + ".bak")
		if err := copyFileAtomicSys(dest, backup, 0o755); err != nil {
			log.Printf("agent 更新中止：备份旧二进制失败 %s：%v", dest, err)
			return false
		}
		defer os.Remove(backup)
	}
	a := &app{out: os.Stdout, errOut: os.Stderr, logFile: os.DevNull}
	if !a.downloadBinarySHA(url, dest, verify, sha) {
		return false
	}
	if !verify(dest) {
		log.Printf("agent 更新后复验 --version 失败，回滚旧二进制")
		if backup != "" {
			if err := os.Rename(backup, dest); err != nil {
				log.Printf("agent 回滚失败（旧版备份在 %s）：%v，请手动 mv 回 %s", backup, err, dest)
				// 保留备份文件供手动恢复：取消 defer 删除靠改名标记
				os.Rename(backup, dest+".bak.rollback")
			}
		} else {
			os.Remove(dest)
		}
		return false
	}
	return true
}

// updateAgentCore 检查并（有新版时）更新；返回 (已更新, 错误说明)
func updateAgentCore(agentURL, configDir string) (bool, string) {
	remote, wantAgent, err := fetchRemoteVersion(agentURL)
	if err != nil {
		return false, fmt.Sprintf("查最新版失败：%v", err)
	}
	cur := strings.TrimPrefix(scriptVersion, "v")
	if versionCompare(remote, cur) <= 0 {
		return false, fmt.Sprintf("已是最新版 %s（仓库 v%s）", scriptVersion, remote)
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
		a.fixf("去掉 --agent-url - 恢复默认仓库地址，或手动下载新版二进制覆盖 %s/sb-agent", a.configDir)
		return 1
	}
	a.infof("当前 %s（%s），检查仓库最新版...", scriptVersion, version)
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

// daemonAutoUpdate 守护周期检查（开启时每 24h）：仅当远端版本高于
// 当前（updateAgentCore 内 versionCompare 把关，永不降版本）且
// SHA256SUMS 哈希校验通过（fail-closed，永不降级）才替换；替换后
// 拉起 detached 重启命令再退出本进程，由 init 用新二进制拉起。
func daemonAutoUpdate() {
	agentURL := envOr("SB_AGENT_URL", defaultAgentURL)
	updated, msg := updateAgentCore(agentURL, cfg.configDir)
	if !updated {
		log.Printf("agent 自动更新检查：%s", msg)
		return
	}
	log.Printf("agent 自动更新：%s，重启守护进程", msg)
	restart := "systemctl restart sing-box-agent"
	if _, err := os.Stat("/etc/init.d/sing-box-agent"); err == nil {
		restart = "rc-service sing-box-agent restart"
	}
	cmd := exec.Command("sh", "-c", "sleep 1; "+restart)
	cmd.Start()
	os.Exit(0)
}
