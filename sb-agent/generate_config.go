package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// 生成编排：generate-config 全流程（凭证/证书准备、事务暂存、check 后原子提交）。
// 核心产物由 inbound.go 等逻辑在进程内直接生成。

var (
	obfsPassRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	realmIDRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
)

// templateRetrySleep 模板拉取重试间隔（var 供测试缩短，生产 1s）。
var templateRetrySleep = time.Second

func (a *app) prepareRealityKeys() {
	if !a.protosInclude("xtls-reality") && !a.protosInclude("anytls-reality") {
		return
	}
	if a.realityPriv != "" {
		a.genPriv = a.realityPriv
		a.genPub = realityPubFromPriv(a.realityPriv) // 恒由私钥推导，不信任保存的公钥
		if a.genPub == "" {
			a.fatalf("", "保存的 Reality 私钥无法推导公钥，请检查配置或重装生成新密钥")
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
		a.fatalf("重跑 install 修复 sing-box 二进制，再重跑 generate-config；agent 本身可 sb update-agent 更新", "无法生成 Reality 密钥对（sing-box generate reality-keypair 无有效输出）")
	}
}

// genFatal 生成期致命错误统一收尾：errf -> fixf（fix 非空时，
// 已格式化文本）-> RemoveAll(genTmp) -> exitNow(1)，顺序与原各站点
// 一致。只用于原本就是这四步的站点；RemoveAll 在 errf 之前或
// 无 RemoveAll 的站点保持原样（保清理/输出顺序不变），
// writeGeneratedOutputs 的 unlock fail 因先解锁同样保留。
func (a *app) genFatal(fix, format string, args ...any) {
	a.errf(format, args...)
	if fix != "" {
		a.fixf("%s", fix)
	}
	os.RemoveAll(a.genTmp)
	exitNow(1)
}

func (a *app) prepareCerts() {
	// 只 hy2/tuic/naive 用自签证书（ws 走 Argo TLS，不需要）
	if a.protosInclude("hysteria2") || a.protosInclude("tuic") || a.protosInclude("naive") {
		a.genCert, a.genKey = a.ensureCert()
		a.pinB64, a.pinHex = certPins(a.genCert)
	}
	if (a.protosInclude("hysteria2") || a.protosInclude("tuic")) && (a.pinB64 == "" || a.pinHex == "") {
		a.fatalf("删除损坏的 cert/cert.pem 后重跑 generate-config 重新签发", "hy2/tuic 证书 pin 为空（证书 %s 不可解析），拒绝生成 insecure 兜底配置", a.genCert)
	}
	if a.protosInclude("naive") {
		a.genCert200 = a.ensureCert200()
	}
}

// templateCacheTTL 默认模板缓存新鲜期：模板变更低频，24h 内
// generate 零网络；想强制刷新删 conf/client-template.json。
const templateCacheTTL = 24 * time.Hour

// prepareClientTemplate 准备客户端模板到 genTmp。generate 流程里
// 以暂存目录为 configDir 调用（见 genStaging），缓存写入先落暂存、
// check 通过后才提交到真实 configDir；直接调用时行为不变。
// 模板本体写失败返回 false（不假装可用）；缓存写失败只警告，
// 本次模板仍可用，下次重新拉取。
func (a *app) prepareClientTemplate() bool {
	out := filepath.Join(a.genTmp, "client-template.json")
	cache := a.clientTemplateCacheFile()
	cacheSrc := a.clientTemplateSourceFile()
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
	// 默认模板缓存 TTL 24h：新鲜缓存零网络直接用（每次 generate
	// 无条件下载最坏等 ~47s）；过期才拉取，拉取失败/非法用旧缓存
	// 兜底且不续期（下次继续尝试刷新）。自定义模板不走缓存。
	// 来源不一致先作废，TTL 内也不能误用旧来源缓存。
	if _, err := os.Stat(cache); err == nil {
		src, _ := os.ReadFile(cacheSrc)
		if string(src) != defaultTemplateURL {
			a.warnf("缓存模板来源与当前默认模板（Maxrxf/client_template）不一致，已作废旧缓存")
			os.Remove(cache)
			os.Remove(cacheSrc)
		}
	}
	cacheData, cacheErr := os.ReadFile(cache)
	cacheOK := cacheErr == nil && validateTemplateData(cacheData)
	if cacheOK {
		if st, err := os.Stat(cache); err == nil {
			if age := time.Since(st.ModTime()); age >= 0 && age < templateCacheTTL {
				if !writeOut(cacheData) {
					return false
				}
				a.templateSource = "缓存模板 client-template.json（24h 内未重新拉取）"
				return true
			}
		}
	}
	if data := a.httpDownloadRetry(defaultTemplateURL); data != nil && validateTemplateData(data) {
		if !writeOut(data) {
			return false
		}
		if err := writeFileAtomicSys(cache, data, 0o600); err != nil {
			a.warnf("客户端模板缓存写入失败（下次重新拉取）：%v", err)
		} else if err := writeFileAtomicSys(cacheSrc, []byte(defaultTemplateURL), 0o600); err != nil {
			a.warnf("客户端模板缓存写入失败（下次重新拉取）：%v", err)
		}
		a.templateSource = "默认模板 Maxrxf/client_template（已缓存到 client-template.json）"
		return true
	}
	if cacheOK {
		if !writeOut(cacheData) {
			return false
		}
		a.templateSource = "缓存模板 client-template.json（默认模板拉取失败）"
		return true
	}
	if !writeOut([]byte(embeddedTemplate)) {
		return false
	}
	a.templateSource = "内嵌 Maxrxf 模板（默认模板拉取失败且无缓存）"
	return true
}

// httpDownloadRetry 拉取 URL（可重试失败最多 3 次，4xx 立即
// 放弃，空 body 视为失败），失败返回 nil
func (a *app) httpDownloadRetry(url string) []byte {
	for i := 0; i < 3; i++ {
		if i > 0 {
			time.Sleep(templateRetrySleep)
		}
		body, retryable := a.httpGetRetryable(context.Background(), url, 15*time.Second)
		if body != "" {
			return []byte(body)
		}
		if !retryable {
			return nil
		}
	}
	return nil
}

// sortedBackups 配置备份新->旧：按文件名时间戳后缀排序
// （.bak.YYYYMMDDHHMMSS 定宽，字典序即时间序），不用 mtime——
// 旧备份 mtime 被 touch 到未来时曾排第一、修剪误删新备份。
func (a *app) sortedBackups() []string {
	baks, _ := filepath.Glob(a.configFile() + ".bak.*")
	slices.Sort(baks)
	slices.Reverse(baks)
	return baks
}

// checkConfig 跑 sing-box check，返回输出与是否通过
func (a *app) checkConfig(file string) ([]byte, bool) {
	out, err := cmdCombined(30*time.Second, a.binPath, "check", "-c", file)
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
// genStaging 单次 generate 的事务暂存，挂在 app.genCtx.stage
// （菜单内可多次 generate，每次 generateConfig 重置、提交后清空）；
// 直接调用 writeGeneratedOutputs（无暂存）时只落生成产物，不碰凭据文件。
type genStaging struct {
	stageDir string // genTmp/stage，镜像 configDir 布局
}

// withStageDir 临时把 configDir 切到暂存目录执行 fn（副作用只进
// 暂存），返回后恢复真实 configDir。fn 内 exitNow 冒泡时
// defer 恢复真实目录（真实目录未被触碰），暂存随 genTmp
// 留在 /tmp（0700）——保留语义不变，recover 处不清理。
func (a *app) withStageDir(stage string, fn func()) {
	real := a.configDir
	a.configDir = stage
	defer func() { a.configDir = real }()
	fn()
}

// seedStaging 把现有 cert/模板缓存/.argo-token 复制进暂存，
// 使暂存侧的复用/删除判定与直写真实目录时一致。文件不存在跳过；
// 存在但读不了报错中止（不能当不存在而静默换新证书/缓存）。
// genStaging 三表（seed/commit/snap）手工同步靠守卫测试把关
// （TestGenStagingTablesConsistent：seed⊆commit⊆snap、无重复）：
// 新增状态文件漏改任一表曾是静默失效（漏 commit 永不落盘、
// 漏 snap 回滚半新半旧），改表先过守卫。
var seedStagingRels = []string{
	"cert/cert.pem", "cert/key.pem", "cert/cert_200.pem",
	"conf/client-template.json", ".client-template-source",
	".argo-token", ".warp.json",
}

func (a *app) seedStaging(stage string) error {
	for _, rel := range seedStagingRels {
		srcInfo, _ := os.Stat(a.join(rel))
		data, err := os.ReadFile(a.join(rel))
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
		stagePath := filepath.Join(stage, rel)
		if err := writeFileAtomicSys(stagePath, data, perm); err != nil {
			return fmt.Errorf("暂存现有 %s 失败：%w", rel, err)
		}
		if srcInfo != nil {
			// 还原 mtime：模板缓存 TTL 按暂存副本判龄，复制时刻
			// 冒充新鲜会让 TTL 永不过期、模板永不刷新。
			os.Chtimes(stagePath, srcInfo.ModTime(), srcInfo.ModTime())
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
type stagedFile struct {
	rel          string
	perm         os.FileMode
	syncPresence bool // 暂存不存在 => 删除真实文件
	replaceStage bool // 内容里暂存路径换回真实 configDir（tunnel.yml）
}

var commitStagedFiles = []stagedFile{
	{"cert/key.pem", 0o600, false, false},
	{"cert/cert.pem", 0o644, false, false},
	{"cert/cert_200.pem", 0o644, false, false},
	{"tunnel.json", 0o600, false, false},
	{"tunnel.yml", 0o644, false, true},
	{".argo-token", 0o600, true, false},
	{".warp.json", 0o600, false, false}, // WARP 账号 check 后才落盘，关 WARP 不删存量
	{"conf/client-template.json", 0o600, true, false},
	{".client-template-source", 0o600, true, false},
}

func (a *app) commitStagedLocked(st *genStaging) error {
	for _, f := range commitStagedFiles {
		stagePath := filepath.Join(st.stageDir, f.rel)
		dst := a.join(f.rel)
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
			// 内容未变不重写（不换 inode），但权限收紧到位；暂存
			// mtime 较新（模板缓存本次刷新过但内容相同）同步时间
			// 戳，否则 TTL 每次都过期、每次 generate 都下载。
			if st, err := os.Stat(stagePath); err == nil {
				if info, err := os.Stat(dst); err == nil && st.ModTime().After(info.ModTime()) {
					os.Chtimes(dst, st.ModTime(), st.ModTime())
				}
			}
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
		if err := writeFileAtomicSys(a.subscribeTokenFile(),
			[]byte(a.subscribeToken), 0o600); err != nil {
			return fmt.Errorf("落盘 .subscribe-token 失败：%w", err)
		}
	}
	if a.stats.or(false) && a.statsSecret != "" {
		if err := writeFileAtomicSys(a.statsSecretFile(),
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
// 返回 (client 是否分发, 是否全成)：client 生成失败不分发且计失败；
// client check 不过仍分发但计失败，不再只警告后报完成。
func (a *app) checkGeneratedOutputs() (bool, bool) {
	if !cmdOK(a.binPath, "version") {
		a.verifySingboxBin()
		a.genFatal("重跑 install 修复二进制后重跑 generate-config（凭证沿用）；或 sb -v 更新 sing-box",
			"新配置无法验证：sing-box 二进制跑不起来，与配置内容无关；现有配置未改动")
	}
	// check 用暂存路径副本：证书等副作用还在 stage 未提交，
	// 真实 configDir 下全新安装尚无 cert，直接 check 会误报缺文件。
	checkFile := filepath.Join(a.genTmp, "config.json")
	if a.stage != nil {
		if data, err := os.ReadFile(checkFile); err == nil {
			alt := filepath.Join(a.genTmp, "config-check.json")
			if writeFileAtomicSys(alt, []byte(strings.ReplaceAll(string(data), a.configDir, a.stage.stageDir)), 0o600) == nil {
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
		exitNow(1)
	}
	clientTmp := filepath.Join(a.genTmp, "sing-box.json")
	if _, err := os.Stat(clientTmp); err != nil {
		if a.clientTemplate != "" {
			os.RemoveAll(a.genTmp)
			a.fatalf("", "客户端配置生成失败（自定义模板 %s）：现有服务端配置与旧 sing-box.json 均未改动；修好模板后重跑 generate-config 即可", a.clientTemplate)
		}
		a.warnf("客户端配置生成失败，旧 sing-box.json（如有）保留未动；服务端配置不受影响")
		return false, false
	}
	if out, ok := a.checkConfig(clientTmp); !ok {
		a.warnf("客户端配置校验未通过，仍分发新 sing-box.json；sing-box check 输出：")
		a.printCheckOut(out, false)
		return true, false
	}
	return true, true
}

// 提交快照：check 后提交段任一失败逆序恢复全部目标文件
// （含被删/新建），不留半新半旧。快照存内存（文件均小）。
type fileSnap struct {
	path  string
	data  []byte
	perm  os.FileMode
	exist bool
}

// snapFiles 拍快照：只有真不存在才记 exist=false；读错/非普通
// 文件/悬空链接一律报错中止——当不存在会在回滚时删掉现有凭据。
func snapFiles(paths []string) ([]fileSnap, error) {
	out := make([]fileSnap, len(paths))
	for i, p := range paths {
		out[i].path = p
		info, err := os.Stat(p)
		if err != nil {
			if os.IsNotExist(err) {
				if _, lerr := os.Lstat(p); lerr == nil {
					return nil, fmt.Errorf("%s 是悬空链接，拒绝当不存在处理", p)
				}
				continue
			}
			return nil, fmt.Errorf("快照 %s 失败：%w", p, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s 不是普通文件，拒绝生成", p)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("快照 %s 失败：%w", p, err)
		}
		out[i].data, out[i].exist, out[i].perm = data, true, info.Mode().Perm()
	}
	return out, nil
}

// restoreSnaps 逆序恢复全部快照（含删新建），任一步失败返回
// false 但其余照常恢复，不留半新半旧后还报成功。
func restoreSnaps(snaps []fileSnap) bool {
	ok := true
	for i := len(snaps) - 1; i >= 0; i-- {
		s := snaps[i]
		if !s.exist {
			if err := os.Remove(s.path); err != nil && !os.IsNotExist(err) {
				ok = false
			}
			continue
		}
		perm := s.perm
		if perm == 0 {
			perm = 0o600
		}
		if writeFileAtomicSys(s.path, s.data, perm) != nil {
			ok = false
		}
	}
	return ok
}

// changedSnaps 只留本次提交真正改动（内容/存在性）的快照供
// 启动回滚，未改动的证书/token 不占内存。
func changedSnaps(snaps []fileSnap) []fileSnap {
	var out []fileSnap
	for _, s := range snaps {
		data, err := os.ReadFile(s.path)
		if err != nil {
			if s.exist || !os.IsNotExist(err) {
				out = append(out, s)
			}
			continue
		}
		if !s.exist || !bytes.Equal(data, s.data) {
			out = append(out, s)
		}
	}
	return out
}

// rollbackGenerated 本次 generate 的新配置启动 FATAL 时全量回滚：
// config 与证书/token/last-args/sub 等改动文件一并恢复生成前
// 状态（只恢复 config 会与已轮换的凭据不匹配）。无旧配置
// （genBackup 空，新装）不回滚；无改动快照时退回 .bak 比对。
func (a *app) rollbackGenerated() bool {
	if a.genBackup == "" {
		return false
	}
	if len(a.genSnaps) == 0 {
		data, err := os.ReadFile(a.genBackup)
		if err != nil || len(data) == 0 {
			return false
		}
		if cur, err := os.ReadFile(a.configFile()); err == nil && bytes.Equal(cur, data) {
			return false
		}
		if writeFileAtomicSys(a.configFile(), data, 0o600) != nil {
			return false
		}
		a.genBackup = ""
		return true
	}
	ok := restoreSnaps(a.genSnaps)
	a.genBackup, a.genSnaps = "", nil
	if !ok {
		a.warnf("全量回滚未完全成功，部分文件可能仍是新值，请检查 %s 后重跑 generate-config", a.configDir)
	}
	return ok
}

// snapRels 提交快照清单（configDir 相对路径，与 paths.go 方法
// 一一对应）：commit 表 + 生成产物 + token/secret + 域名状态。
var snapRels = []string{
	"conf/config.json", "conf/last-args.conf",
	"sub/subscription.txt", "sub/subscription.b64",
	"sub/subscription-info.txt", "sub/sing-box.json",
	"cert/cert.pem", "cert/key.pem", "cert/cert_200.pem",
	"tunnel.json", "tunnel.yml", ".argo-token", ".argo-domain",
	".warp.json", "conf/client-template.json", ".client-template-source",
	".subscribe-token", ".stats-secret",
	".argo-temp-domain", ".argo-subscribe-temp-domain",
}

// writeGeneratedOutputs check 通过后持 state 锁一次性落盘：
// 暂存凭据（cert/tunnel/token/secret/模板缓存）+ config/sub/info/
// client/last-args。锁序恒 CLI 锁（调用方 interact 已持有）->
// state 锁；守护 watcher/cert 同步/统计只拿 state 锁、永不拿
// CLI 锁，无反序死锁。check（sing-box check 较慢）在锁外做，
// 不堵守护采样与 watcher。落盘任一步失败报错退出、不报成功，
// 防火墙等后续副作用也不执行；已落盘部分重跑 generate-config
// 可自愈。防火墙/清 hopping 在锁外（iptables 慢，不占 state 锁）。
func (a *app) writeGeneratedOutputs() bool {
	clientDist, ok := a.checkGeneratedOutputs()
	a.ensureDirs()
	// generate 是用户显式操作，state 锁多等一会（守护持锁段都
	// 很短）；超时仍拿不到则中止且不写任何文件。
	lock, err := tryFlockFile(a.stateLockFile(), 30*time.Second)
	if err != nil {
		a.genFatal(fmt.Sprintf("稍后重跑 generate-config；持续失败检查 %s 可写且无残留 sb 进程", a.configDir),
			"拿不到状态锁 %s（守护 watcher/cert 同步/统计正占用或锁文件不可写）：%v，未落盘任何文件", stateLockName, err)
	}
	a.genBackup, a.genSnaps = "", nil
	snapPaths := make([]string, len(snapRels))
	for i, rel := range snapRels {
		snapPaths[i] = a.join(rel)
	}
	snaps, err := snapFiles(snapPaths)
	if err != nil { // 快照不完整不落盘：回滚删凭据比中止更糟
		unlockFlock(lock)
		a.genFatal(fmt.Sprintf("检查 %s 下文件权限/形态（须普通文件可读）后重跑 generate-config", a.configDir),
			"生成前快照失败，未落盘任何文件：%v", err)
	}
	fail := func(format string, args ...any) {
		if !restoreSnaps(snaps) {
			a.warnf("回滚未完全成功，部分文件可能仍是新值，请检查 %s", a.configDir)
		}
		a.genBackup, a.genSnaps = "", nil
		unlockFlock(lock)
		a.errf(format, args...)
		a.fixf("已回滚到生成前状态，修好原因后重跑 generate-config")
		os.RemoveAll(a.genTmp)
		exitNow(1)
	}
	if !a.clearStaleArgoFiles() {
		fail("清理旧 Argo 凭据失败，未落盘")
	}
	// 校验全过后才备份旧配置并一次性落盘（config/sub/info/client/last-args）
	if data, err := os.ReadFile(a.configFile()); err == nil {
		bak := a.configFile() + ".bak." + time.Now().Format("20060102150405")
		if err := writeFileAtomicSys(bak, data, 0o600); err != nil {
			fail("旧配置备份落盘失败（%s）：%v，未覆盖现有配置", bak, err)
		}
		a.genBackup = bak // 启动 FATAL 时 startService 据此回滚
	}
	// 暂存副作用（cert/tunnel/token/secret/模板缓存）先于 config
	// 提交：新 config 引用的证书路径内容先到位
	if a.stage != nil {
		if err := a.commitStagedLocked(a.stage); err != nil {
			fail("凭据/证书落盘失败：%v", err)
		}
	}
	if !a.installTmpFile600("config.json", a.configFile()) {
		fail("服务端配置落盘失败：%s", a.configFile())
	}
	if !a.subscribe.or(true) {
		for _, f := range []string{a.subTxtFile(), a.subB64File()} {
			if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
				fail("删除旧订阅文件失败 %s：%v", f, err)
			}
		}
	} else {
		if !a.installTmpFile600("links.txt", a.subTxtFile()) {
			fail("订阅链接落盘失败：%s/sub/subscription.txt", a.configDir)
		}
		if !a.installTmpFile600("subscription.b64", a.subB64File()) {
			fail("订阅 base64 落盘失败：%s/sub/subscription.b64", a.configDir)
		}
	}
	if !a.installTmpFile600("info.txt", a.subInfoFile()) {
		fail("节点信息落盘失败：%s/sub/subscription-info.txt", a.configDir)
	}
	if clientDist {
		if !a.installTmpFile600("sing-box.json", a.clientConfigFile()) {
			fail("客户端配置落盘失败：%s/sub/sing-box.json（服务端配置已落盘）", a.configDir)
		}
	}
	if !a.saveLastArgs() {
		fail("保存 last-args 失败")
	}
	// 旧版临时域名状态文件清理也后移到落盘段（check 失败不动状态）
	os.Remove(a.argoTempDomainFile())
	os.Remove(a.argoSubTempDomainFile())
	// 备份只留一份：恒保本次 genBackup（启动回滚源），其余删；
	// 无本次备份时保文件名时间戳最新的一份。
	baks := a.sortedBackups()
	keep := a.genBackup
	if keep == "" && len(baks) > 0 {
		keep = baks[0]
	}
	for _, old := range baks {
		if old != keep {
			os.Remove(old)
		}
	}
	if a.genBackup != "" {
		a.genSnaps = changedSnaps(snaps) // 启动 FATAL 全量回滚用（新装无旧配置不留）
	}
	unlockFlock(lock)
	a.stage = nil
	os.RemoveAll(a.genTmp)
	// 副作用延后到校验+落盘后：日志轮转、清旧 hopping 重定向、开新协议防火墙
	for _, logFile := range logRotateFiles {
		rotateLogFile(logFile(a.paths))
	}
	ok = a.clearHoppingRedirect() && ok
	for i, proto := range a.protosArr {
		if proto == "vless-ws-tls" && !a.wsEnabled {
			continue
		}
		if i < len(a.effPorts) {
			ok = a.openProtocolFirewall(proto, a.effPorts[i]) && ok
		}
	}
	a.logf("已生成 %d 个协议的配置，详情见 %s/sub/subscription-info.txt", len(a.protosArr), a.configDir)
	return ok
}

// resolveServerIP SERVER_IP：显式/保存值优先（parseIP 校验），否则 https 探测
// （删 http 明文回退）；探测结果也过 parseIP，非法/失败用占位符并警告。
// resolveServerIP 返回链接地址是否拿到真实 IP（占位符计失败）。
func (a *app) resolveServerIP() bool {
	explicit := strings.TrimSpace(strOr(a.serverIPOver, a.serverIP))
	if explicit == "SERVER_IP" {
		explicit = ""
	}
	if explicit != "" {
		ip, ok := parseIP(strings.Trim(explicit, "[]"))
		if !ok {
			a.fatalf("sb -d 第 7 项改对或输入 - 恢复自动探测，或 --server-ip 传合法 IP", "服务器 IP 非法：%s（须合法 IPv4/IPv6）", explicit)
		}
		a.genServerIP = ip.Unmap().String()
		a.serverIP = a.genServerIP
		return true
	}
	fetched := strings.TrimSpace(a.httpGet("https://ifconfig.me", 5*time.Second))
	if ip, ok := parseIP(fetched); ok {
		a.genServerIP = ip.Unmap().String()
		a.serverIP = a.genServerIP
		return true
	}
	a.warnf("未能探测公网 IP（https://ifconfig.me 无合法 IP 返回），链接地址暂用占位符 SERVER_IP")
	a.fixf("sb -d 第 7 项手动填服务器 IP，或 --server-ip 指定后重跑 generate-config")
	a.genServerIP = "SERVER_IP"
	a.serverIP = ""
	return false
}

// validateGenerateInputs 生成入口统一字段校验：拒空白/控制/注入字符，
// 在任何落盘副作用前执行（SNI/UUID/域名/CDN 已在 parseCDN/节点名/realm 等）。
func (a *app) validateGenerateInputs() {
	fail := func(format string, args ...any) {
		a.fatalf("改对该参数后重跑 generate-config（sb -d 对应项或命令行参数）", format, args...)
	}
	if _, isIP := parseIP(a.genSNI); !validDomainName(a.genSNI) && !isIP {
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
	// 三态校验从 settingDefs 派生（手写清单曾漏 WARP/AUTO_UPDATE，
	// 非法值静默按关，用户以为开了）。
	for _, d := range settingDefs {
		if d.triField == nil {
			continue
		}
		v := *d.triField(a)
		if v != triUnset && v != triTrue && v != triFalse {
			fail("%s 只支持 true|false，当前：%s", strOr(d.lastArg, d.env), string(v))
		}
	}
	if a.hy2Hopping != "" {
		loS, hiS, hopOK := hoppingParts(a.hy2Hopping)
		if !hopOK {
			fail("HY2_HOPPING 格式非法：%s（须 起:止 端口范围，如 20000:30000）", a.hy2Hopping)
		}
		lo, _ := strconv.Atoi(loS)
		hi, _ := strconv.Atoi(hiS)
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
	if a.hy2Realm.or(false) {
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
// generateConfig 返回生成子项是否全成（IP 占位符/client 配置/
// last-args/防火墙/hopping 任一失败为 false），调用方聚合退出码。
func (a *app) generateConfig() bool {
	// genTmp 含私钥/token 暂存副本：任何 fatal（exitError 冒泡）
	// 路径都必须清理，不滞留 /tmp。成功路径已 RemoveAll，重复无害。
	a.genTmp = ""
	defer func() {
		if a.genTmp != "" {
			os.RemoveAll(a.genTmp)
		}
	}()
	ok := a.normalizeGenInputs()
	cdnPreferred := a.setupGenStage()
	p := a.buildGenParams(cdnPreferred)
	genErr := generate(p, a.genTmp)
	if genErr != nil {
		a.genFatal("检查参数后重跑 generate-config；agent 过旧可 sb update-agent 更新",
			"配置生成失败：%v", genErr)
	}
	return a.writeGeneratedOutputs() && ok
}

// normalizeGenInputs generateConfig 第一段：损坏检查、默认值、
// 协议/SNI/IP/UUID 归一与字段校验、混淆/realm/token/secret 内存准备
// （check 通过前不落盘）。
func (a *app) normalizeGenInputs() bool {
	if a.configCorrupt {
		a.fatalf(fmt.Sprintf("从 %s.bak.* 备份恢复后重跑；确认要全新安装（新凭证）请先卸载或 --fresh", a.configFile()), "现有配置 %s 损坏（%s），已中止生成，未做任何改动", a.configFile(), a.configCorruptErr)
	}
	// 旧版临时域名状态文件清理后移到落盘段（writeGeneratedOutputs），
	// check 失败时不动任何状态
	a.stage, a.genBackup, a.genSnaps = nil, "", nil
	if a.argo == triUnset {
		a.argo = triTrue
	}
	protocolsStr := strOr(a.protocols, defaultProtocols())
	a.genSNI = strOr(a.sni, defaultSNI)
	a.sni = a.genSNI
	a.parseCDN()
	ipOK := a.resolveServerIP()
	a.genUUID = a.uuidOverride
	if a.genUUID == "" {
		a.genUUID = randUUID()
	}
	a.validateProtocols(protocolsStr)
	a.validateGenerateInputs()
	if a.derivedObfsPass != "" && obfsPassRe.MatchString(a.derivedObfsPass) {
		a.genObfsPass = a.derivedObfsPass // 混淆密码从现有 config 读回复用（字符集同生成侧，防链接 query 注入）
	} else {
		raw := make([]byte, 18)
		mustRand(raw)
		a.genObfsPass = strings.NewReplacer("/", "", "+", "", "=", "").Replace(base64.StdEncoding.EncodeToString(raw))
	}
	if !vObfs(a.hy2Obfs) {
		a.fatalf("", "HY2_OBFS 只支持 gecko / salamander / none，当前：%s", a.hy2Obfs)
	}
	if a.hy2Realm.or(false) {
		if a.hy2Hopping != "" {
			a.fatalf("", "Hy2 Realm 与端口跳跃不能同时使用（二选一）：关掉 --hy2-hopping 或 --hy2-realm false")
		}
		if a.hy2RealmID == "" {
			a.hy2RealmID = randHex(16) // 独立随机，不用 UUID
		}
		if !realmIDRe.MatchString(a.hy2RealmID) {
			a.fatalf("", "HY2_REALM_ID 格式不对（1-64 字符，字母数字开头，可含 - _）：%s", a.hy2RealmID)
		}
		a.warnf("Hy2 Realm 已开启：经 %s 会合打洞（realm_id=%s），有公网入口时不建议用", a.hy2RealmURL, a.hy2RealmID)
	}
	// token/secret 只在内存生成/沿用，check 通过后才落盘
	// （commitStagedLocked）；check 失败旧 token 继续有效
	if a.subscribeToken == "" {
		a.subscribeToken = randHex(16)
	}
	if a.stats.or(false) {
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
	return ipOK
}

// setupGenStage generateConfig 第二段：agent 就绪、genTmp/stage
// 暂存、Argo/模板/密钥/证书在暂存侧准备、节点名/端口/ws 开关，
// 返回 CDN 优选地址（空=不用优选）。
func (a *app) setupGenStage() string {
	a.resolveAgentMode()
	a.requireAgent()
	tmp, err := os.MkdirTemp("", "sing-box-gen-*")
	if err != nil {
		a.fatalf("", "创建临时目录失败：%v", err)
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
	a.stage = &genStaging{stageDir: stage}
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
		a.fatalf("", "客户端模板不可用，已中止生成：服务端现有配置未改动，旧 sing-box.json（如有）保留。修好模板来源后重跑，或 --client-template default 恢复默认模板")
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
		Hy2Hopping: a.hy2Hopping, Hy2Realm: a.hy2Realm.or(false),
		Hy2RealmURL: a.hy2RealmURL, Hy2RealmToken: a.hy2RealmToken,
		Hy2RealmID: a.hy2RealmID, Hy2RealmSTUN: a.hy2RealmSTUN,
		ArgoType: a.argoType, ArgoDomainEff: a.argoDomainEff,
		CDNPreferred:  cdnPreferred,
		AnyTLSPadding: a.derivedAnyTLSPad,
		WSPath:        strOr(a.derivedWSPath, "/"+randHex(16)+"-vless"),
		TemplateFile:  filepath.Join(a.genTmp, "client-template.json"),
		StatsEnabled:  a.stats.or(false), StatsSecret: a.statsSecret, StatsPort: statsPort,
	}
	if a.warp.or(false) {
		// WARP 注册/复用在暂存侧做：check 通过前新账号不落真实
		// configDir（旧配置仍在跑时凭据不先轮换），commit 时提交。
		var w *warpAccount
		var err error
		if a.stage != nil {
			a.withStageDir(a.stage.stageDir, func() { w, err = a.ensureWarp() })
		} else {
			w, err = a.ensureWarp()
		}
		if err != nil {
			a.genFatal("检查外网后重跑 generate-config；或 --warp false 关闭 WARP 出站",
				"WARP 注册失败：%v", err)
		}
		p.Warp = w
	}
	p.Hy2Up, _ = strconv.Atoi(a.hy2Up)
	p.Hy2Down, _ = strconv.Atoi(a.hy2Down)
	if !vPort(strOr(a.cdnPort, "443")) {
		a.genFatal("sb -d 改对 CDN 端口或 --cdn-port 传 1-65535 后重跑 generate-config",
			"CDN 端口非法：%s（须 1-65535）", a.cdnPort)
	}
	p.CDNPort, _ = strconv.Atoi(strOr(a.cdnPort, "443"))
	if a.genCert200 != "" {
		// 证书内容读暂存侧新证（真实路径此时可能还是旧证，
		// check 通过后才提交替换）
		cert200Src := a.genCert200
		if a.stage != nil {
			cert200Src = filepath.Join(a.stage.stageDir, "cert/cert_200.pem")
		}
		data, err := os.ReadFile(cert200Src)
		if err != nil || len(data) == 0 {
			a.genFatal("删除损坏的 cert/cert_200.pem 后重跑 generate-config 重新签发", "naive 证书内容不可读（%s），拒绝生成空证书链接", cert200Src)
		}
		p.Cert200Content = string(data)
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
		SubscribeFiles: a.subscribe.or(true), PortMap: a.portMap,
		SubscribeEnabled: a.subscribeEnabled, SubscribeToken: a.subscribeToken,
		DynamicSub: a.dynamicSub.or(false), ArgoFlag: a.argo.or(false),
		SubscribeArgo: a.subscribeArgo.or(false), WarpEnabled: a.warp.or(false),
		AlpineNote: alpineNote,
	}
	return p
}
