package main

// 生成编排：等价原 bash generate_config 全流程，核心产物由 gen 逻辑（gen.go/gen2.go）
// 在进程内直接生成（不再组 params.json 调子进程）。

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (a *app) prepareRealityKeys() {
	if !a.protosInclude("xtls-reality") && !a.protosInclude("anytls-reality") {
		return
	}
	if a.realityPriv != "" {
		a.genPriv = a.realityPriv
		a.genPub = realityPubFromPriv(a.realityPriv) // 恒由私钥推导，不信任保存的公钥
		if a.genPub == "" {
			a.errf("保存的 Reality 私钥无法推导公钥，请检查配置或重装生成新密钥")
			os.Exit(1)
		}
		return
	}
	out := cmdOut(a.binPath, "generate", "reality-keypair")
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "PrivateKey:" {
			a.genPriv = fields[1]
		}
	}
	a.genPub = realityPubFromPriv(a.genPriv)
	if a.genPriv == "" || a.genPub == "" {
		a.verifySingboxBin()
		a.errf("无法生成 Reality 密钥对（sing-box generate reality-keypair 无有效输出）")
		a.fixf("重跑 install 修复 sing-box 二进制，再重跑 generate-config；agent 本身可 sb update-agent 更新")
		os.Exit(1)
	}
}

// genFatal 生成期致命错误统一收尾：errf -> fixf（fix 非空时，
// 已格式化文本）-> RemoveAll(genTmp) -> Exit(1)，顺序与原各站点
// 一致。只用于原本就是这四步的站点；RemoveAll 在 errf 之前或
// 无 RemoveAll 的站点保持原样（保清理/输出顺序不变），
// writeGeneratedOutputs 的 unlock fail 因先解锁同样保留。
func (a *app) genFatal(fix, format string, args ...any) {
	a.errf(format, args...)
	if fix != "" {
		a.fixf("%s", fix)
	}
	os.RemoveAll(a.genTmp)
	os.Exit(1)
}

func (a *app) prepareCerts() {
	// 只 hy2/tuic/naive 用自签证书（ws 走 Argo TLS，不需要）
	if a.protosInclude("hysteria2") || a.protosInclude("tuic") || a.protosInclude("naive") {
		a.genCert, a.genKey = a.ensureCert()
		a.pinB64, a.pinHex = certPins(a.genCert)
	}
	if (a.protosInclude("hysteria2") || a.protosInclude("tuic")) && (a.pinB64 == "" || a.pinHex == "") {
		a.errf("hy2/tuic 证书 pin 为空（证书 %s 不可解析），拒绝生成 insecure 兜底配置", a.genCert)
		a.fixf("确认 openssl 可用并删除损坏的 cert/cert.pem 后重跑 generate-config 重新签发")
		os.Exit(1)
	}
	if a.protosInclude("naive") {
		a.genCert200 = a.ensureCert200()
	}
}

// prepareClientTemplate 准备客户端模板到 genTmp。generate 流程里
// 以暂存目录为 configDir 调用（见 genStaging），缓存写入先落暂存、
// check 通过后才提交到真实 configDir；直接调用时行为不变。
// 模板本体写失败返回 false（不假装可用）；缓存写失败只警告，
// 本次模板仍可用，下次重新拉取。
func (a *app) prepareClientTemplate() bool {
	out := filepath.Join(a.genTmp, "client-template.json")
	cache := filepath.Join(a.configDir, "conf/client-template.json")
	cacheSrc := filepath.Join(a.configDir, ".client-template-source")
	a.ensureDirs()
	writeOut := func(data []byte) bool {
		if err := writeFileAtomicSys(out, data, 0o600); err != nil {
			a.errf("客户端模板写入临时文件失败：%v", err)
			return false
		}
		return true
	}
	if a.clientTemplate != "" {
		var data []byte
		if strings.HasPrefix(a.clientTemplate, "http://") {
			a.errf("自定义客户端模板拒绝 http:// 明文拉取：%s", a.clientTemplate)
			a.fixf("改用 https:// 地址或本地文件路径，或 sb -d 第 9 项恢复默认模板")
			return false
		}
		if strings.HasPrefix(a.clientTemplate, "https://") {
			data = a.httpDownloadRetry(a.clientTemplate)
			if data == nil {
				a.errf("自定义客户端模板拉取失败：%s", a.clientTemplate)
				a.fixf("检查网络与模板 URL，或 sb -d 第 9 项恢复默认模板")
				return false
			}
		} else {
			var err error
			data, err = os.ReadFile(a.clientTemplate)
			if err != nil {
				a.errf("自定义客户端模板文件不存在：%s", a.clientTemplate)
				a.fixf("确认模板文件路径，或 sb -d 第 9 项恢复默认模板")
				return false
			}
		}
		if !validateTemplateData(data) {
			a.errf("自定义客户端模板非法：需为 JSON 对象，outbounds 含 \"<OUTBOUND_REPLACE>\" 且分组含 \"<NODE_REPLACE>\" 占位符（%s）", a.clientTemplate)
			return false
		}
		if !writeOut(data) {
			return false
		}
		a.templateSource = "自定义模板 " + a.clientTemplate
		return true
	}
	if data := a.httpDownloadRetry(defaultTemplateURL); data != nil {
		if validateTemplateData(data) {
			if !writeOut(data) {
				return false
			}
			if err := writeFileAtomicSys(cache, data, 0o600); err != nil {
				a.warnf("客户端模板缓存写入失败（本次仍用新拉模板）：%v", err)
			} else if err := writeFileAtomicSys(cacheSrc, []byte(defaultTemplateURL), 0o600); err != nil {
				a.warnf("客户端模板缓存来源写入失败（下次将重新拉取）：%v", err)
			}
			a.templateSource = "默认模板 Maxrxf/client_template（已缓存到 client-template.json）"
			return true
		}
		a.warnf("默认客户端模板不可用，改走缓存/内嵌模板")
	}
	if _, err := os.Stat(cache); err == nil {
		src, _ := os.ReadFile(cacheSrc)
		if string(src) != defaultTemplateURL {
			a.warnf("缓存模板来源与当前默认模板（Maxrxf/client_template）不一致，已作废旧缓存")
			os.Remove(cache)
			os.Remove(cacheSrc)
		}
	}
	if data, err := os.ReadFile(cache); err == nil && validateTemplateData(data) {
		a.warnf("默认客户端模板拉取失败，改用缓存模板 conf/client-template.json")
		if !writeOut(data) {
			return false
		}
		a.templateSource = "缓存模板 client-template.json（默认模板拉取失败）"
		return true
	}
	a.warnf("默认客户端模板拉取失败且无可用缓存，改用脚本内嵌 Maxrxf 模板")
	if !writeOut([]byte(embeddedTemplate)) {
		return false
	}
	a.templateSource = "内嵌 Maxrxf 模板（默认模板拉取失败且无缓存）"
	return true
}

// httpDownloadRetry 拉取 URL（3 次重试，空 body 视为失败），失败返回 nil
func (a *app) httpDownloadRetry(url string) []byte {
	for i := 0; i < 3; i++ {
		if i > 0 {
			time.Sleep(time.Second)
		}
		if body := a.httpGet(url, 15*time.Second); body != "" {
			return []byte(body)
		}
	}
	return nil
}

// sortedBackups 配置备份按修改时间新->旧（Stat 失败排最后，不 panic）
func (a *app) sortedBackups() []string {
	baks, _ := filepath.Glob(a.configFile() + ".bak.*")
	sort.Slice(baks, func(i, j int) bool {
		si, ei := os.Stat(baks[i])
		sj, ej := os.Stat(baks[j])
		if ei != nil || ej != nil {
			return ei == nil
		}
		return si.ModTime().After(sj.ModTime())
	})
	return baks
}

// checkConfig 跑 sing-box check，返回输出与是否通过
func (a *app) checkConfig(file string) ([]byte, bool) {
	out, err := exec.Command(a.binPath, "check", "-c", file).CombinedOutput()
	return out, err == nil
}

// writeFileAtomic600 原子落盘（600）：统一走 writeFileAtomicSys
// （随机 tmp、O_EXCL|O_NOFOLLOW、fsync+rename），不再用可预测
// tmp 名（预置 symlink 可抢占重定向写入）。
func writeFileAtomic600(dst string, data []byte) bool {
	return writeFileAtomicSys(dst, data, 0o600) == nil
}

func (a *app) installTmpFile600(name, dst string) bool {
	data, err := os.ReadFile(filepath.Join(a.genTmp, name))
	if err != nil {
		return false
	}
	return writeFileAtomic600(dst, data)
}

// ---------- generate 事务暂存（副作用后移到 check 通过后）----------
//
// token/stats secret、cert/key/cert_200、tunnel 凭据、模板缓存
// 以前在 sing-box check 之前就落盘：check 失败时旧配置还在跑，
// 凭据却已轮换，订阅链接/证书与运行配置对不上。现在这些副作用
// 先落 genTmp/stage（镜像 configDir 布局的暂存目录）：
// detectArgoType/prepareCerts/prepareClientTemplate 以暂存目录为
// configDir 调用，复用 system.go 既有逻辑（ensureCert/
// ensureCert200 的验新证、detectArgoType 的模式判定）但写只进
// 暂存；暂存预置现有 cert/模板缓存/.argo-token，使"复用现有
// 证书、缓存命中、切模式删旧 token"等判定与直写时一致。
// checkGeneratedOutputs 通过后，writeGeneratedOutputs 持 state
// 锁把暂存文件与生成产物一并提交；check 失败则真实 configDir
// 凭据原样未动（agent 二进制拷贝是安装前置、非凭据，仍在
// check 前由 resolveAgentMode 完成）。
// genStage 为单进程 CLI 的当前暂存（菜单内可多次 generate，
// 每次 generateConfig 重置、提交后清空）；直接调用
// writeGeneratedOutputs（无暂存）时只落生成产物，不碰凭据文件。
type genStaging struct {
	app      *app
	stageDir string // genTmp/stage，镜像 configDir 布局
}

var genStage *genStaging

// withStageDir 临时把 configDir 切到暂存目录执行 fn（副作用只进
// 暂存），返回后恢复真实 configDir。fn 内 os.Exit 时进程直接
// 退出、真实目录未被触碰，暂存随 genTmp 留在 /tmp（0700）。
func (a *app) withStageDir(stage string, fn func()) {
	real := a.configDir
	a.configDir = stage
	defer func() { a.configDir = real }()
	fn()
}

// seedStaging 把现有 cert/模板缓存/.argo-token 复制进暂存，
// 使暂存侧的复用/删除判定与直写真实目录时一致。文件不存在跳过；
// 存在但读不了报错中止（不能当不存在而静默换新证书/缓存）。
func (a *app) seedStaging(stage string) error {
	for _, rel := range []string{
		"cert/cert.pem", "cert/key.pem", "cert/cert_200.pem",
		"conf/client-template.json", ".client-template-source",
		".argo-token",
	} {
		data, err := os.ReadFile(filepath.Join(a.configDir, rel))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("读取现有 %s 失败：%w", rel, err)
		}
		perm := os.FileMode(0o600)
		if strings.HasSuffix(rel, ".pem") && !strings.HasSuffix(rel, "key.pem") {
			perm = 0o644
		}
		if err := writeFileAtomicSys(filepath.Join(stage, rel), data, perm); err != nil {
			return fmt.Errorf("暂存现有 %s 失败：%w", rel, err)
		}
	}
	return nil
}

// commitStagedLocked check 通过后、持 state 锁时提交暂存副作用：
// cert/tunnel/模板缓存按暂存内容安装（内容未变跳过、只修正权限），
// .argo-token/模板缓存按暂存存在性同步删除（切模式/缓存作废），
// subscribe token/stats secret 以内存值为准落盘。
// 任一步失败返回错误，调用方报错退出不报成功；已提交部分与旧
// 配置可能暂时不一致，重跑 generate-config 可自愈（凭据从文件
// 读回、证书配对校验会触发重签）。
func (a *app) commitStagedLocked(st *genStaging) error {
	type stagedFile struct {
		rel          string
		perm         os.FileMode
		syncPresence bool // 暂存不存在 => 删除真实文件
		replaceStage bool // 内容里暂存路径换回真实 configDir（tunnel.yml）
	}
	for _, f := range []stagedFile{
		{"cert/key.pem", 0o600, false, false},
		{"cert/cert.pem", 0o644, false, false},
		{"cert/cert_200.pem", 0o644, false, false},
		{"tunnel.json", 0o600, false, false},
		{"tunnel.yml", 0o644, false, true},
		{".argo-token", 0o600, true, false},
		{"conf/client-template.json", 0o600, true, false},
		{".client-template-source", 0o600, true, false},
	} {
		stagePath := filepath.Join(st.stageDir, f.rel)
		dst := filepath.Join(a.configDir, f.rel)
		data, err := os.ReadFile(stagePath)
		if err != nil {
			if os.IsNotExist(err) {
				if f.syncPresence {
					if rerr := os.Remove(dst); rerr != nil && !os.IsNotExist(rerr) {
						return fmt.Errorf("删除旧 %s 失败：%w", f.rel, rerr)
					}
				}
				continue
			}
			return fmt.Errorf("读取暂存 %s 失败：%w", f.rel, err)
		}
		if f.replaceStage {
			data = []byte(strings.ReplaceAll(string(data), st.stageDir, a.configDir))
		}
		if cur, err := os.ReadFile(dst); err == nil && string(cur) == string(data) {
			// 内容未变不重写（不换 inode/mtime），但权限收紧到位
			if info, err := os.Stat(dst); err == nil && info.Mode().Perm() != f.perm {
				if err := os.Chmod(dst, f.perm); err != nil {
					return fmt.Errorf("修正 %s 权限失败：%w", f.rel, err)
				}
			}
			continue
		}
		if err := writeFileAtomicSys(dst, data, f.perm); err != nil {
			return fmt.Errorf("落盘 %s 失败：%w", f.rel, err)
		}
	}
	// token/secret：内存值（读回的旧值或本次新生成）check 后才落盘，
	// check 失败时旧 token 继续有效、订阅不断链
	if a.subscribeToken != "" {
		if err := writeFileAtomicSys(filepath.Join(a.configDir, ".subscribe-token"),
			[]byte(a.subscribeToken), 0o600); err != nil {
			return fmt.Errorf("落盘 .subscribe-token 失败：%w", err)
		}
	}
	if a.stats == "true" && a.statsSecret != "" {
		if err := writeFileAtomicSys(filepath.Join(a.configDir, ".stats-secret"),
			[]byte(a.statsSecret), 0o600); err != nil {
			return fmt.Errorf("落盘 .stats-secret 失败：%w", err)
		}
	}
	return nil
}

// printCheckOut 输出 sing-box check 原文到 errOut；alsoLog 时
// 另追加 logFile（服务端失败记日志，客户端警告不记，与原行为一致）
func (a *app) printCheckOut(out []byte, alsoLog bool) {
	if len(out) == 0 {
		return
	}
	fmt.Fprint(a.errOut, string(out))
	if alsoLog {
		if f, e := os.OpenFile(a.logFile, os.O_APPEND|os.O_WRONLY, 0o600); e == nil {
			f.Write(out)
			f.Close()
		}
	}
}

// checkGeneratedOutputs 落盘前在临时目录校验 server+client（事务化：
// server check 不过不写 config/subscription/info/last-args，旧文件原样保留）。
// 返回 client 是否分发；client check 不过只警告，仍分发。
func (a *app) checkGeneratedOutputs() bool {
	if !cmdOK(a.binPath, "version") {
		a.verifySingboxBin()
		a.genFatal("重跑 install 修复二进制后重跑 generate-config（凭证沿用）；或 sb -v 更新 sing-box",
			"新配置无法验证：sing-box 二进制跑不起来，与配置内容无关；现有配置未改动")
	}
	// check 用暂存路径副本：证书等副作用还在 stage 未提交，
	// 真实 configDir 下全新安装尚无 cert，直接 check 会误报缺文件。
	checkFile := filepath.Join(a.genTmp, "config.json")
	if genStage != nil {
		if data, err := os.ReadFile(checkFile); err == nil {
			alt := filepath.Join(a.genTmp, "config-check.json")
			if writeFileAtomicSys(alt, []byte(strings.ReplaceAll(string(data), a.configDir, genStage.stageDir)), 0o600) == nil {
				checkFile = alt
			}
		}
	}
	if out, ok := a.checkConfig(checkFile); !ok {
		// errf 标题 -> check 输出 -> fixf/清理/退出：输出夹在中间，
		// 不能套 genFatal（会把标题挪到输出后），保持原顺序手写尾段
		a.errf("新服务端配置校验失败，sing-box check 输出：")
		a.printCheckOut(out, true)
		a.fixf("按上面 sing-box check 输出改参数（sb -d 对应项，如端口第 1 项/SNI 第 2 项），或恢复默认后重跑 generate-config；现有配置未改动，服务未中断")
		os.RemoveAll(a.genTmp)
		os.Exit(1)
	}
	a.logf("服务端配置校验通过（sing-box check）")
	clientTmp := filepath.Join(a.genTmp, "sing-box.json")
	if _, err := os.Stat(clientTmp); err != nil {
		if a.clientTemplate != "" {
			os.RemoveAll(a.genTmp)
			a.errf("客户端配置生成失败（自定义模板 %s）：现有服务端配置与旧 sing-box.json 均未改动；修好模板后重跑 generate-config 即可", a.clientTemplate)
			os.Exit(1)
		}
		a.warnf("客户端配置生成失败，旧 sing-box.json（如有）保留未动；服务端配置不受影响")
		return false
	}
	if out, ok := a.checkConfig(clientTmp); !ok {
		a.warnf("客户端配置校验未通过，仍分发新 sing-box.json；sing-box check 输出：")
		a.printCheckOut(out, false)
		return true
	}
	a.logf("客户端配置校验通过（sing-box check）")
	return true
}

// writeGeneratedOutputs check 通过后持 state 锁一次性落盘：
// 暂存凭据（cert/tunnel/token/secret/模板缓存）+ config/sub/info/
// client/last-args。锁序恒 CLI 锁（调用方 interact 已持有）->
// state 锁；守护 watcher/cert 同步/统计只拿 state 锁、永不拿
// CLI 锁，无反序死锁。check（sing-box check 较慢）在锁外做，
// 不堵守护采样与 watcher。落盘任一步失败报错退出、不报成功，
// 防火墙等后续副作用也不执行；已落盘部分重跑 generate-config
// 可自愈。防火墙/清 hopping 在锁外（iptables 慢，不占 state 锁）。
func (a *app) writeGeneratedOutputs() {
	clientOK := a.checkGeneratedOutputs()
	a.ensureDirs()
	// generate 是用户显式操作，state 锁多等一会（守护持锁段都
	// 很短）；超时仍拿不到则中止且不写任何文件。
	lock, err := tryFlockFile(filepath.Join(a.configDir, stateLockName), 30*time.Second)
	if err != nil {
		a.genFatal(fmt.Sprintf("稍后重跑 generate-config；持续失败检查 %s 可写且无残留 sb 进程", a.configDir),
			"拿不到状态锁 %s（守护 watcher/cert 同步/统计正占用或锁文件不可写）：%v，未落盘任何文件", stateLockName, err)
	}
	fail := func(format string, args ...any) {
		unlockFlock(lock)
		a.errf(format, args...)
		a.fixf("已落盘部分可能与旧配置暂时不一致，修好原因后重跑 generate-config 自愈（凭证从文件读回）")
		os.RemoveAll(a.genTmp)
		os.Exit(1)
	}
	// 校验全过后才备份旧配置并一次性落盘（config/sub/info/client/last-args）
	if data, err := os.ReadFile(a.configFile()); err == nil {
		bak := a.configFile() + ".bak." + time.Now().Format("20060102150405")
		if err := writeFileAtomicSys(bak, data, 0o600); err != nil {
			fail("旧配置备份落盘失败（%s）：%v，未覆盖现有配置", bak, err)
		}
		if baks := a.sortedBackups(); len(baks) > 1 {
			for _, old := range baks[1:] {
				if err := os.Remove(old); err != nil {
					a.warnf("清理旧配置备份 %s 失败（不影响本次生成）：%v", old, err)
				}
			}
		}
		a.warnf("旧配置已备份（只保留最近 1 个）")
	}
	// 暂存副作用（cert/tunnel/token/secret/模板缓存）先于 config
	// 提交：新 config 引用的证书路径内容先到位
	if genStage != nil && genStage.app == a {
		if err := a.commitStagedLocked(genStage); err != nil {
			fail("凭据/证书落盘失败：%v", err)
		}
	}
	if !a.installTmpFile600("config.json", a.configFile()) {
		fail("服务端配置落盘失败：%s", a.configFile())
	}
	if a.subscribe != "false" {
		if !a.installTmpFile600("links.txt", filepath.Join(a.configDir, "sub/subscription.txt")) {
			fail("订阅链接落盘失败：%s/sub/subscription.txt", a.configDir)
		}
		if !a.installTmpFile600("subscription.b64", filepath.Join(a.configDir, "sub/subscription.b64")) {
			fail("订阅 base64 落盘失败：%s/sub/subscription.b64", a.configDir)
		}
	}
	if !a.installTmpFile600("info.txt", filepath.Join(a.configDir, "sub/subscription-info.txt")) {
		fail("节点信息落盘失败：%s/sub/subscription-info.txt", a.configDir)
	}
	if clientOK {
		if !a.installTmpFile600("sing-box.json", filepath.Join(a.configDir, "sub/sing-box.json")) {
			fail("客户端配置落盘失败：%s/sub/sing-box.json（服务端配置已落盘）", a.configDir)
		}
		a.logf("已生成完整客户端配置 %s/sub/sing-box.json（模板来源：%s）", a.configDir, a.templateSource)
	}
	a.saveLastArgs()
	// 旧版临时域名状态文件清理也后移到落盘段（check 失败不动状态）
	os.Remove(filepath.Join(a.configDir, ".argo-temp-domain"))
	os.Remove(filepath.Join(a.configDir, ".argo-subscribe-temp-domain"))
	unlockFlock(lock)
	genStage = nil
	os.RemoveAll(a.genTmp)
	// 副作用延后到校验+落盘后：日志轮转、清旧 hopping 重定向、开新协议防火墙
	for _, name := range logRotateFiles {
		rotateLogFile(filepath.Join(a.configDir, name))
	}
	a.clearHoppingRedirect()
	for i, proto := range a.protosArr {
		if proto == "vless-ws-tls" && !a.wsEnabled {
			continue
		}
		if i < len(a.effPorts) {
			a.openProtocolFirewall(proto, a.effPorts[i])
		}
	}
	a.logf("已生成 %d 个协议的配置，详情见 %s/sub/subscription-info.txt", len(a.protosArr), a.configDir)
}

var realmIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// resolveServerIP SERVER_IP：显式/保存值优先（ParseIP 校验），否则 https 探测
// （删 http 明文回退）；探测结果也过 ParseIP，非法/失败用占位符并警告。
func (a *app) resolveServerIP() {
	explicit := strings.TrimSpace(strOr(a.serverIPOver, a.serverIP))
	if explicit == "SERVER_IP" {
		explicit = ""
	}
	if explicit != "" {
		ip := net.ParseIP(strings.Trim(explicit, "[]"))
		if ip == nil {
			a.errf("服务器 IP 非法：%s（须合法 IPv4/IPv6）", explicit)
			a.fixf("sb -d 第 7 项改对或输入 - 恢复自动探测，或 --server-ip 传合法 IP")
			os.Exit(1)
		}
		a.genServerIP = ip.String()
		a.serverIP = a.genServerIP
		return
	}
	fetched := strings.TrimSpace(a.httpGet("https://ifconfig.me", 5*time.Second))
	if ip := net.ParseIP(fetched); ip != nil {
		a.genServerIP = ip.String()
		a.serverIP = a.genServerIP
		return
	}
	a.warnf("未能探测公网 IP（https://ifconfig.me 无合法 IP 返回），链接地址暂用占位符 SERVER_IP")
	a.fixf("sb -d 第 7 项手动填服务器 IP，或 --server-ip 指定后重跑 generate-config")
	a.genServerIP = "SERVER_IP"
	a.serverIP = ""
}

var hoppingRangeRe = regexp.MustCompile(`^([0-9]+):([0-9]+)$`)

// validateGenerateInputs 生成入口统一字段校验：拒空白/控制/注入字符，
// 在任何落盘副作用前执行（SNI/UUID/域名/CDN 已在 parseCDN/节点名/realm 等）。
func (a *app) validateGenerateInputs() {
	fail := func(format string, args ...any) {
		a.errf(format, args...)
		a.fixf("改对该参数后重跑 generate-config（sb -d 对应项或命令行参数）")
		os.Exit(1)
	}
	if !validDomainName(a.genSNI) && net.ParseIP(a.genSNI) == nil {
		fail("SNI 非法：%s（须合法域名）", a.genSNI)
	}
	if !validUUID(a.genUUID) {
		fail("UUID 非法：%s（须标准 UUID 格式）", a.genUUID)
	}
	if a.argoDomain != "" && !validDomainName(a.argoDomain) {
		fail("Argo 域名非法：%s（须合法域名）", a.argoDomain)
	}
	a.nodeName = strings.TrimSpace(a.nodeName)
	if hasControl(a.nodeName) || len([]rune(a.nodeName)) > 64 {
		fail("节点名非法：含控制字符或超过 64 字符")
	}
	if hasControl(a.clientTemplate) {
		fail("客户端模板含控制字符")
	}
	if strings.Contains(a.clientTemplate, "://") && !strings.HasPrefix(a.clientTemplate, "https://") {
		fail("客户端模板只接受 https:// URL 或本地文件路径：%s", a.clientTemplate)
	}
	if strings.HasPrefix(a.clientTemplate, "https://") {
		if strings.ContainsAny(a.clientTemplate, " \t") {
			fail("客户端模板 URL 含空白：%s", a.clientTemplate)
		}
		u, err := url.Parse(a.clientTemplate)
		if err != nil || !validHostOrIP(u.Hostname()) {
			fail("客户端模板 URL 非法：%s", a.clientTemplate)
		}
	}
	for _, kv := range [][2]string{{"ARGO", a.argo}, {"SUBSCRIBE", a.subscribe},
		{"SUBSCRIBE_ARGO", a.subscribeArgo}, {"DYNAMIC_SUB", a.dynamicSub},
		{"STATS", a.stats}, {"HY2_REALM", a.hy2Realm}} {
		if kv[1] != "" && kv[1] != "true" && kv[1] != "false" {
			fail("%s 只支持 true|false，当前：%s", kv[0], kv[1])
		}
	}
	if a.hy2Hopping != "" {
		m := hoppingRangeRe.FindStringSubmatch(a.hy2Hopping)
		if m == nil {
			fail("HY2_HOPPING 格式非法：%s（须 起:止 端口范围，如 20000:30000）", a.hy2Hopping)
		}
		lo, _ := strconv.Atoi(m[1])
		hi, _ := strconv.Atoi(m[2])
		if lo < 1 || hi > 65535 || lo >= hi {
			fail("HY2_HOPPING 端口范围非法：%s", a.hy2Hopping)
		}
		for _, rp := range []int{agentPort, argoOriginPort, metricsPortWS, statsPort} {
			if rp >= lo && rp <= hi {
				fail("HY2_HOPPING 范围 %s 覆盖本机保留口 %d", a.hy2Hopping, rp)
			}
		}
	}
	for _, kv := range [][2]string{{"HY2_UP", a.hy2Up}, {"HY2_DOWN", a.hy2Down}} {
		if kv[1] != "" {
			n, err := strconv.Atoi(kv[1])
			if err != nil || n < 0 || n > 100000 {
				fail("%s 非法：%s（须 0-100000 的 Mbps 整数）", kv[0], kv[1])
			}
		}
	}
	if a.hy2Realm == "true" {
		u, err := url.Parse(a.hy2RealmURL)
		if err != nil || u.Scheme != "https" || !validHostOrIP(u.Hostname()) || u.User != nil {
			fail("HY2_REALM_URL 非法：%s（须 https:// 合法域名）", a.hy2RealmURL)
		}
		if a.hy2RealmToken == "" || hasControl(a.hy2RealmToken) || strings.ContainsAny(a.hy2RealmToken, " \t") || len(a.hy2RealmToken) > 256 {
			fail("HY2_REALM_TOKEN 非法：含空白/控制字符或过长")
		}
		for _, stun := range splitNonEmpty(a.hy2RealmSTUN) {
			host, port, err := net.SplitHostPort(stun)
			if err != nil || !validHostOrIP(host) || !vPort(port) {
				fail("HY2_REALM_STUN 非法条目：%s（须 host:port）", stun)
			}
		}
	}
	if hasControl(a.agentURL) || strings.ContainsAny(a.agentURL, " \t") {
		fail("AGENT_URL 含空白/控制字符")
	}
}

// generateConfig 生成编排三段（只搬代码拆分，顺序/Exit 语义不变）：
// normalizeGenInputs 输入归一与校验 -> setupGenStage 暂存与
// 证书/端口准备 -> buildGenParams 组 genParams -> generate ->
// writeGeneratedOutputs（check+落盘事务）。
func (a *app) generateConfig() {
	a.normalizeGenInputs()
	cdnPreferred := a.setupGenStage()
	p := a.buildGenParams(cdnPreferred)
	genErr := generate(p, a.genTmp)
	if genErr != nil {
		a.genFatal("检查参数后重跑 generate-config；agent 过旧可 sb update-agent 更新",
			"配置生成失败：%v", genErr)
	}
	a.writeGeneratedOutputs()
}

// normalizeGenInputs generateConfig 第一段：损坏检查、默认值、
// 协议/SNI/IP/UUID 归一与字段校验、混淆/realm/token/secret 内存准备
// （check 通过前不落盘）。
func (a *app) normalizeGenInputs() {
	if a.configCorrupt {
		a.errf("现有配置 %s 损坏（%s），已中止生成，未做任何改动", a.configFile(), a.configCorruptErr)
		a.fixf("从 %s.bak.* 备份恢复后重跑；确认要全新安装（新凭证）请先卸载或 --fresh", a.configFile())
		os.Exit(1)
	}
	// 旧版临时域名状态文件清理后移到落盘段（writeGeneratedOutputs），
	// check 失败时不动任何状态
	genStage = nil
	if a.argo == "" {
		a.argo = "true"
	}
	protocolsStr := strOr(a.protocols, defaultProtocols())
	a.genSNI = strOr(a.sni, defaultSNI)
	a.sni = a.genSNI
	a.parseCDN()
	a.resolveServerIP()
	a.genUUID = a.uuidOverride
	if a.genUUID == "" {
		a.genUUID = randUUID()
	}
	a.validateProtocols(protocolsStr)
	a.validateGenerateInputs()
	if a.derivedObfsPass != "" && !hasControl(a.derivedObfsPass) {
		a.genObfsPass = a.derivedObfsPass // 混淆密码从现有 config 读回复用
	} else {
		raw := make([]byte, 18)
		rand.Read(raw)
		a.genObfsPass = strings.NewReplacer("/", "", "+", "", "=", "").Replace(base64.StdEncoding.EncodeToString(raw))
	}
	if !vObfs(a.hy2Obfs) {
		a.errf("HY2_OBFS 只支持 gecko / salamander / none，当前：%s", a.hy2Obfs)
		os.Exit(1)
	}
	if a.hy2Realm == "true" {
		if a.hy2Hopping != "" {
			a.errf("Hy2 Realm 与端口跳跃不能同时使用（二选一）：关掉 --hy2-hopping 或 --hy2-realm false")
			os.Exit(1)
		}
		if a.hy2RealmID == "" {
			a.hy2RealmID = randHex(16) // 独立随机，不用 UUID
		}
		if !realmIDRe.MatchString(a.hy2RealmID) {
			a.errf("HY2_REALM_ID 格式不对（1-64 字符，字母数字开头，可含 - _）：%s", a.hy2RealmID)
			os.Exit(1)
		}
		a.warnf("Hy2 Realm 已开启：经 %s 会合打洞（realm_id=%s），有公网入口时不建议用", a.hy2RealmURL, a.hy2RealmID)
	}
	if a.hy2Obfs != "none" {
		a.warnf("Hy2 混淆 %s 已开启：流量不再是标准 QUIC/HTTP3，靠混淆沉默抗探测", a.hy2Obfs)
	}
	// token/secret 只在内存生成/沿用，check 通过后才落盘
	// （commitStagedLocked）；check 失败旧 token 继续有效
	if a.subscribeToken == "" {
		a.subscribeToken = randHex(16)
	}
	if a.stats == "true" {
		if a.statsSecret == "" {
			a.statsSecret = randHex(16)
		}
		// 属主精确判定预检（只警告不中止）：有监听但不是 uid=0 的
		// sing-box 时 clash_api 可能起不来或被冒充；无监听是服务
		// 还没起的常态，不警告。守护采样侧另有 fail-closed 判定，
		// 不会把 secret 发给冒充者。
		if listener, err := checkPortOwner(statsPort, "sing-box"); listener && err != nil {
			a.warnf("流量统计端口属主异常：%v，clash_api 可能启动失败", err)
			a.fixf("释放该端口后重跑 generate-config，或 sb -d 第 11 项关闭流量统计")
		}
	}
}

// setupGenStage generateConfig 第二段：agent 就绪、genTmp/stage
// 暂存、Argo/模板/密钥/证书在暂存侧准备、节点名/端口/ws 开关，
// 返回 CDN 优选地址（空=不用优选）。
func (a *app) setupGenStage() string {
	a.resolveAgentMode()
	a.requireAgent()
	tmp, err := os.MkdirTemp("", "sing-box-gen-*")
	if err != nil {
		a.errf("创建临时目录失败：%v", err)
		os.Exit(1)
	}
	a.genTmp = tmp
	stage := filepath.Join(tmp, "stage")
	if err := os.MkdirAll(stage, 0o700); err != nil {
		a.genFatal("", "创建生成暂存目录失败：%v", err)
	}
	if err := a.seedStaging(stage); err != nil {
		a.genFatal(fmt.Sprintf("确认 %s 下 cert/conf 可读后重跑 generate-config", a.configDir),
			"生成暂存失败：%v（现有配置与凭据未改动）", err)
	}
	genStage = &genStaging{app: a, stageDir: stage}
	// Argo 模式判定在暂存侧做：tunnel.json/tunnel.yml/.argo-token
	// 先落暂存，check 通过后提交；argoRuns 里的暂存路径换回真实目录
	realDir := a.configDir
	a.withStageDir(stage, func() {
		a.detectArgoType(strings.Join(a.protosArr, ","))
	})
	a.argoRuns = strings.ReplaceAll(a.argoRuns, stage, realDir)
	templateOK := false
	a.withStageDir(stage, func() {
		templateOK = a.prepareClientTemplate()
	})
	if !templateOK {
		os.RemoveAll(a.genTmp)
		a.errf("客户端模板不可用，已中止生成：服务端现有配置未改动，旧 sing-box.json（如有）保留。修好模板来源后重跑，或 --client-template default 恢复默认模板")
		os.Exit(1)
	}
	a.genPriv, a.genPub, a.genCert, a.genKey, a.genCert200 = "", "", "", "", ""
	a.prepareRealityKeys()
	// 证书在暂存侧 ensure（复用现有/重签都只写暂存），生成产物里
	// 写真实路径；pin 由暂存证书计算，check 通过后证书才提交
	a.withStageDir(stage, func() {
		a.prepareCerts()
	})
	if a.genCert != "" {
		a.genCert = filepath.Join(realDir, "cert/cert.pem")
		a.genKey = filepath.Join(realDir, "cert/key.pem")
	}
	if a.genCert200 != "" {
		a.genCert200 = filepath.Join(realDir, "cert/cert_200.pem")
	}
	a.resolveNodeName()
	if hasControl(a.genNodeName) || len([]rune(a.genNodeName)) > 80 {
		a.genFatal("", "节点名非法：含控制字符或过长")
	}
	a.portsArr = nil
	if a.ports != "" {
		a.portsArr = strings.Split(a.ports, ",")
	}
	// PORT_MAP 按名 remap：协议子集变化且映射未被 CLI/向导改动时，
	// 按旧对齐协议串把外网端口迁到新子集（改动过的视为已对齐当前协议）
	if cur := strings.Join(a.protosArr, ","); a.portMap != "" && a.portMapAligned != "" &&
		a.portMapAligned != cur && a.portMap == a.loadedPortMap {
		a.portMap = trimJoined(strings.Split(remapPortsFor(a.portMapAligned, a.portMap, cur), ","))
		a.portMapAligned, a.loadedPortMap = cur, a.portMap
	}
	a.mapArr = nil
	if a.portMap != "" {
		a.mapArr = strings.Split(a.portMap, ",")
	}
	a.prepareEffectivePorts()
	a.normalizePortMap()
	a.wsEnabled = a.argoEnabled
	if a.protosInclude("vless-ws-tls") && !a.wsEnabled {
		if len(a.protosArr) == 1 {
			a.genFatal("sb -d 第 5 项开启 Argo，或 sb -r 改选 xtls-reality/anytls-reality",
				"只选了 vless-ws-tls 但没开 Argo：ws 只走 Argo 隧道")
		}
		a.warnf("vless-ws-tls 未开 Argo，已跳过（ws 只走 Argo 隧道；直连请用 xtls-reality/anytls-reality）")
	}
	// Argo ws 连接地址默认走 CDN 优选（未设置取候选第一个，--cdn 可换，--cdn off 关）
	cdnPreferred := ""
	if a.argoEnabled && a.cdn != "off" {
		cdnPreferred = a.cdnHost
		if cdnPreferred == "" {
			cdnPreferred = cdnDomains[0]
		}
	}
	return cdnPreferred
}

// buildGenParams generateConfig 第三段：组 genParams（WARP 注册、
// 证书内容、各协议端口/ShortID、info 状态），进程内调 gen 核心。
func (a *app) buildGenParams(cdnPreferred string) *genParams {
	// 组 genParams（进程内调 gen 核心）
	p := &genParams{
		UUID: a.genUUID, SNI: a.genSNI, ServerIP: a.genServerIP,
		NodeName: a.genNodeName, NodeNameEnc: a.genNodeEnc,
		Priv: a.genPriv, Pub: a.genPub, Cert: a.genCert, Key: a.genKey, Cert200: a.genCert200,
		PinB64: a.pinB64, PinHex: a.pinHex,
		Hy2Obfs: a.hy2Obfs, Hy2ObfsPassword: a.genObfsPass,
		Hy2Hopping: a.hy2Hopping, Hy2Realm: a.hy2Realm == "true",
		Hy2RealmURL: a.hy2RealmURL, Hy2RealmToken: a.hy2RealmToken,
		Hy2RealmID: a.hy2RealmID, Hy2RealmSTUN: a.hy2RealmSTUN,
		ArgoType: a.argoType, ArgoDomainEff: a.argoDomainEff,
		CDNPreferred:  cdnPreferred,
		AnyTLSPadding: a.derivedAnyTLSPad,
		WsPath:        strOr(a.derivedWsPath, "/"+randHex(16)+"-vless"),
		TemplateFile:  filepath.Join(a.genTmp, "client-template.json"),
		StatsEnabled:  a.stats == "true", StatsSecret: a.statsSecret, StatsPort: statsPort,
	}
	if a.warp == "true" {
		w, err := a.ensureWarp()
		if err != nil {
			a.genFatal("检查外网后重跑 generate-config；或 --warp false 关闭 WARP 出站",
				"WARP 注册失败：%v", err)
		}
		p.Warp = w
	}
	p.Hy2Up, _ = strconv.Atoi(a.hy2Up)
	p.Hy2Down, _ = strconv.Atoi(a.hy2Down)
	p.CDNPort, _ = strconv.Atoi(strOr(a.cdnPort, "443"))
	if a.genCert200 != "" {
		// 证书内容读暂存侧新证（真实路径此时可能还是旧证，
		// check 通过后才提交替换）
		cert200Src := a.genCert200
		if genStage != nil && genStage.app == a {
			cert200Src = filepath.Join(genStage.stageDir, "cert/cert_200.pem")
		}
		if data, err := os.ReadFile(cert200Src); err == nil {
			p.Cert200Content = string(data)
		}
	}
	for i, proto := range a.protosArr {
		port := a.effPorts[i]
		linkPort := port
		if i < len(a.mapArr) && a.mapArr[i] != "" {
			linkPort, _ = strconv.Atoi(a.mapArr[i])
		}
		enabled := !(proto == "vless-ws-tls" && !a.wsEnabled)
		sid := a.derivedShortIDs[proto] // 各自 ShortID 读回复用，无则新生成
		if sid == "" {
			sid = randHex(8) // 新装 16 hex 字符（8 字节上限），存量读回复用
		}
		p.Protocols = append(p.Protocols, genProto{
			Name: proto, Port: port, LinkPort: linkPort,
			ShortID: sid, Enabled: enabled,
		})
	}
	alpineNote := ""
	if a.isAlpine() {
		alpineNote = a.alpineNote()
	}
	p.Info = &genInfo{
		ConfigDir: a.configDir, PortsLabel: a.portsLabel(), TemplateSource: a.templateSource,
		ArgoTunnelEnabled: a.argoTunnel, ArgoDomain: a.argoDomain,
		SubscribeFiles: a.subscribe != "false", PortMap: a.portMap,
		SubscribeEnabled: a.subscribeEnabled, SubscribeToken: a.subscribeToken,
		DynamicSub: a.dynamicSub == "true", ArgoFlag: a.argo == "true",
		SubscribeArgo: a.subscribeArgo == "true", WarpEnabled: a.warp == "true",
		AlpineNote: alpineNote,
	}
	return p
}
