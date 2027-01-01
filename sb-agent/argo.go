package main

// Argo 隧道：类型判定、cloudflared 安装、临时域名获取、服务编排与统计展示。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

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
