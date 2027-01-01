package main

// agent 自身：二进制定位/下载、守护服务注册、订阅/统计 secret 文件。

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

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
