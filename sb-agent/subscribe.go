package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// 订阅服务：/<token>/sub 按 UA 分格式、Host 动态渲染、ws/订阅分流与限流。

// ---------- 订阅服务 ----------

// newDaemon 构造守护实例：限流/并发槽/ws 反代在此初始化，
// flag 参数由 main 随后绑定覆盖。ws 反代 Director 现读 d.wsOrigin
// （flag 解析在构造之后，请求时取值与旧全局一致）。
func newDaemon() *daemon {
	d := &daemon{
		limiter:     newRateLimiter(60, 30), // 突发 60，持续 30/s
		dispatchSem: make(chan struct{}, 32),
		wsSem:       make(chan struct{}, 64),
	}
	d.wsReverse = &httputil.ReverseProxy{
		BufferPool: &bufferPool{},
		// 只约束拨号与升级响应头（本机 sing-box 应立即 101）；升级后的
		// 劫持长连接不受这两个超时影响，不会被掐断。
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			ResponseHeaderTimeout: 10 * time.Second,
			// ws 升级连接劫持后不回连接池，空闲连接只留少量即可
			MaxIdleConns:        4,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     60 * time.Second,
		},
		Director: func(r *http.Request) {
			r.URL.Scheme = "http"
			r.URL.Host = d.wsOrigin
			r.Host = d.wsOrigin
		},
		FlushInterval: -1, // 立即 flush，ws 帧不攒批
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			d.logWSProxyError(err, time.Now()) // 不记 path（含 UUID）
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}
	return d
}

// wsLogInterval ws 反代错误日志限频窗：origin 宕机时每连接一条
// 错误日志，客户端重试风暴可刷爆 agent.log（轮转只保尾部，
// 真正的诊断行被冲掉）。窗内只记首条，其余计数，下一条放行
// 时附带抑制数，不丢总量信息。
const wsLogInterval = time.Minute

func (d *daemon) logWSProxyError(err error, now time.Time) {
	d.wsLogMu.Lock()
	if !d.wsLogLast.IsZero() && now.Sub(d.wsLogLast) < wsLogInterval {
		d.wsLogSuppressed++
		d.wsLogMu.Unlock()
		return
	}
	suppressed := d.wsLogSuppressed
	d.wsLogLast, d.wsLogSuppressed = now, 0
	d.wsLogMu.Unlock()
	if suppressed > 0 {
		log.Printf("ws proxy: %v（上一分钟另抑制 %d 条同类错误）", err, suppressed)
	} else {
		log.Printf("ws proxy: %v", err)
	}
}

// isSingBoxUA 等价原正则 (?i)(sing-?box|^(sfa|sfi|sfm)([^a-z]|$))，
// 手工 ASCII 折叠扫描：未知 UA（Throne/浏览器）正则全串回溯实测
// 约 3µs/请求，手工扫描约百 ns 且零分配。UA 恒 ASCII，非 ASCII
// 字节按不匹配处理（正则 (?i) 的 unicode 折叠如 ſ 在真实 UA
// 中不存在，sing-box/Throne/浏览器 UA 均为 ASCII）。
func isSingBoxUA(ua string) bool {
	if len(ua) >= 3 && foldEq(ua[:2], "sf") && (foldEq(ua[2:3], "a") || foldEq(ua[2:3], "i") || foldEq(ua[2:3], "m")) {
		if len(ua) == 3 || !isASCIILetter(ua[3]) {
			return true
		}
	}
	for i := 0; i+7 <= len(ua); i++ {
		if ua[i] != 's' && ua[i] != 'S' {
			continue
		}
		if !foldEq(ua[i:i+4], "sing") {
			continue
		}
		rest := ua[i+4:]
		if len(rest) >= 4 && rest[0] == '-' && foldEq(rest[1:4], "box") {
			return true
		}
		if foldEq(rest[:3], "box") {
			return true
		}
	}
	return false
}

func foldEq(s, lower string) bool {
	if len(s) != len(lower) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// serveSubscribe 处理 /<token>/<route>；命中返回 true（已写响应），未命中返回 false。
func (d *daemon) serveSubscribe(w http.ResponseWriter, r *http.Request) bool {
	if !d.subscribe {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	// 入口固定 /<token>/sub；/<token>、/<token>/ 与其余子路径 404。
	// 手工切分替代 strings.Split（每请求省切片分配）：Trim 后
	// 首个 '/' 前为 token 段、其后须恰为 "sub"。
	trimmed := strings.Trim(r.URL.Path, "/")
	slash := strings.IndexByte(trimmed, '/')
	token := d.readStateFile(d.subscribeTokenFile())
	if token == "" || slash < 0 || trimmed[slash+1:] != "sub" ||
		subtle.ConstantTimeCompare([]byte(trimmed[:slash]), []byte(token)) != 1 {
		return false
	}
	routeName := ""
	// ?format 手动覆盖优先于 UA；无 format 时按 UA 分发：
	// sing-box 官方客户端 UA 形如 "SFA (sing-box 1.14.3; ...)"（SFI/SFM 同理），
	// 含 sing-box/singbox 或以 sfa/sfi/sfm 开头得 JSON；Throne（Throne/<版本>）、
	// 浏览器、未知 UA 得 base64。
	// 无 format 字样时不解析整个 query（URL.Query 分配 map）；
	// 含 format 时走原解析，语义逐字不变。
	format := ""
	if strings.Contains(r.URL.RawQuery, "format") {
		format = strings.ToLower(r.URL.Query().Get("format"))
	}
	if format != "" {
		switch format {
		case "txt", "sing-box":
			routeName = format
		default:
			return false
		}
	} else if isSingBoxUA(r.UserAgent()) {
		routeName = "sing-box"
	}
	srcFile, ctype := d.subB64File(), "text/plain; charset=utf-8"
	switch routeName {
	case "txt":
		srcFile = d.subTxtFile()
	case "sing-box":
		srcFile, ctype = d.clientConfigFile(), "application/json; charset=utf-8"
	}
	host := d.dynamicHost(r)
	// 按 Host 动态渲染：base64 需从明文链接现渲染再编码（文件里的 b64 是原 IP 版）
	if host != "" && routeName == "" {
		srcFile = d.subTxtFile()
	}
	data, err := os.ReadFile(srcFile)
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "not found", http.StatusNotFound)
		return true
	}
	if host != "" {
		switch routeName {
		case "":
			data = base64.StdEncoding.AppendEncode(nil, d.renderLinks(data, host))
		case "txt":
			data = d.renderLinks(data, host)
		case "sing-box":
			data = d.renderSingBoxJSON(data, host)
		}
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
	return true
}

// ---------- 按 Host 动态订阅 ----------

// validHostname 等价原正则 ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$
// （输入已小写）：每段非空、首尾字母数字、中间可含连字符。
// 手工扫描替代正则+IP 解析（动态订阅每请求调用）。
func validHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	labelStart := true
	prevHyphen := false
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c == '.':
			if labelStart || prevHyphen {
				return false
			}
			labelStart, prevHyphen = true, false
		case c == '-':
			if labelStart {
				return false
			}
			prevHyphen = true
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'):
			labelStart, prevHyphen = false, false
		default:
			return false
		}
	}
	return !labelStart && !prevHyphen
}

// requestHost 取请求 Host（去端口、去 IPv6 方括号、小写），非法返回空。
func requestHost(r *http.Request) string {
	h := strings.TrimSpace(r.Host)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	for i := 0; i < len(h); i++ {
		if h[i] >= 'A' && h[i] <= 'Z' {
			h = strings.ToLower(h)
			break
		}
	}
	// IP 形态才走 parseIP：含 ':' 必为 IPv6 候选；纯数字
	// 点分走 validHostname 也能过（与原逻辑一致，原解析成功
	// 返回 h、失败落到主机名校验，点分数字主机名同样合法），
	// 结果不变。
	if strings.Contains(h, ":") {
		if _, ok := parseIP(h); ok {
			return h
		}
		return ""
	}
	if validHostname(h) {
		return h
	}
	return ""
}

// isLoopbackHost 回环/未指定 Host：本机自测访问订阅时把节点
// 地址渲染成 127.0.0.1/localhost/::1 只会让客户端连自己，保持原样。
func isLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip, ok := parseIP(host)
	return ok && (ip.Unmap().IsLoopback() || ip.Unmap().IsUnspecified())
}

// dynamicHost：需要按 Host 渲染时返回目标地址，否则空。
// Host 为空、回环、等于当前服务器 IP、trycloudflare 临时域名、或固定隧道
// 域名时保持原样（隧道域名访问时节点仍走公网 IP，ws 链接本来就是
// 隧道域名；把直连节点地址换成隧道域名会让直连协议连到 Cloudflare）。
func (d *daemon) dynamicHost(r *http.Request) string {
	if !d.dynamicSub {
		return ""
	}
	serverIP := d.normalizedServerIP()
	if serverIP == "" {
		return ""
	}
	host := requestHost(r)
	if host == "" || isLoopbackHost(host) || host == strings.ToLower(serverIP) {
		return ""
	}
	if host == "trycloudflare.com" || strings.HasSuffix(host, ".trycloudflare.com") {
		return ""
	}
	if fixed := d.fixedTunnelDomain(); fixed != "" && host == fixed {
		return ""
	}
	return host
}

// fixedTunnelDomain 现读固定隧道域名（守护参数里没有这一项）：
// conf/last-args.conf 的 ARGO_DOMAIN（Token/Json 模式都存），
// 退回 tunnel.yml 的 hostname（Json 模式）。读不到返回空。
// 只在动态订阅开启且 Host 是候选时调用，文件小、每请求现读跟随改名。
func (d *daemon) fixedTunnelDomain() string {
	// 字节行扫描替代 Split(string(data))：动态订阅每请求现读，
	// 不整文件转 string 再逐行分配。
	if data, err := os.ReadFile(d.lastArgsFile()); err == nil {
		for len(data) > 0 {
			var line []byte
			line, data = nextLine(data)
			if v, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("ARGO_DOMAIN=")); ok {
				if d := strings.ToLower(string(bytes.Trim(bytes.TrimSpace(v), `'"`))); d != "" {
					return d
				}
			}
		}
	}
	if data, err := os.ReadFile(d.tunnelYMLFile()); err == nil {
		for len(data) > 0 {
			var line []byte
			line, data = nextLine(data)
			if v, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("- hostname:")); ok {
				return strings.ToLower(string(bytes.TrimSpace(v)))
			}
		}
	}
	return ""
}

// nextLine 切出首行（不含 '\n'）与剩余；末行无换行也返回。
func nextLine(data []byte) (line, rest []byte) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return data[:i], data[i+1:]
	}
	return data, nil
}

func (d *daemon) normalizedServerIP() string {
	return strings.Trim(strings.TrimSpace(d.serverIP), "[]")
}

// replaceServerAddr 把 @IP: / @[IP]: 换成 @host:（IPv6 host 加方括号）
func replaceServerAddr(s, serverIP, host string) string {
	s = strings.ReplaceAll(s, "@["+serverIP+"]:", "@"+urlHost(host)+":")
	return strings.ReplaceAll(s, "@"+serverIP+":", "@"+urlHost(host)+":")
}

// writeReplacedAddr 是 replaceServerAddr 的字节版：单趟扫描把
// @[IP]: / @IP: 换成 @host: 直接写 buffer。host 经 requestHost
// 校验（主机名/IP，无 @），替换结果不会再构成待替换模式，
// 与原两次 ReplaceAll 顺序执行等价。
func writeReplacedAddr(buf *bytes.Buffer, line, bracket, plain, repl []byte) {
	for {
		ib := bytes.Index(line, bracket)
		ip := bytes.Index(line, plain)
		var idx, patLen int
		switch {
		case ib < 0 && ip < 0:
			buf.Write(line)
			return
		case ip < 0 || (ib >= 0 && ib < ip):
			idx, patLen = ib, len(bracket)
		default:
			idx, patLen = ip, len(plain)
		}
		buf.Write(line[:idx])
		buf.Write(repl)
		line = line[idx+patLen:]
	}
}

// appendPattern 把三段拼到 dst（栈缓冲优先，超长自动扩堆）。
func appendPattern(dst []byte, a, b, c string) []byte {
	dst = append(dst, a...)
	dst = append(dst, b...)
	return append(dst, c...)
}

// urlHost：链接里写地址的形态，IPv6 加方括号。
func urlHost(host string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

// renderLinks 把明文链接里直连节点的服务器 IP 换成 host。
// 直连链接形态 scheme://凭据@IP:端口；ws Argo/CDN 链接是域名，不受影响。
// snell 链接地址藏在 base64 里（method:psk@IP:端口），解码替换后重编码。
func (d *daemon) renderLinks(data []byte, host string) []byte {
	serverIP := d.normalizedServerIP()
	// 模式串栈上构造（IP/host 均短）：原 []byte(拼接) 每请求
	// 3 次分配。超长（异常输入）回退堆分配，语义不变。
	var bracketBuf, plainBuf, replBuf [80]byte
	bracket := appendPattern(bracketBuf[:0], "@[", serverIP, "]:")
	plain := appendPattern(plainBuf[:0], "@", serverIP, ":")
	repl := appendPattern(replBuf[:0], "@", urlHost(host), ":")
	// 字节行扫描 + 单 buffer 输出（原 Split/Join 逐行分配字符串）
	var buf bytes.Buffer
	buf.Grow(len(data) + 64)
	for len(data) > 0 {
		var line []byte
		line, data = nextLine(data)
		if bytes.HasPrefix(line, []byte("snell://")) {
			buf.WriteString(renderSnellLink(string(line), serverIP, host))
		} else {
			writeReplacedAddr(&buf, line, bracket, plain, repl)
		}
		if data != nil {
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes()
}

func renderSnellLink(line, serverIP, host string) string {
	rest := strings.TrimPrefix(line, "snell://")
	payload, suffix := rest, ""
	if idx := strings.IndexAny(rest, "?#"); idx >= 0 {
		payload, suffix = rest[:idx], rest[idx:]
	}
	decoded, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		if decoded, err = base64.RawStdEncoding.DecodeString(payload); err != nil {
			return line
		}
	}
	// 解码后无服务器 IP 形态：原样返回，不重编码——非规范
	// base64（缺 padding 等）重编码会改字节，动态渲染只该动
	// 命中地址的链接（fuzz 抓到 snell://00 被改写）。
	if !bytes.Contains(decoded, []byte("@"+serverIP+":")) &&
		!bytes.Contains(decoded, []byte("@["+serverIP+"]:")) {
		return line
	}
	s := replaceServerAddr(string(decoded), serverIP, host)
	return "snell://" + base64.StdEncoding.EncodeToString([]byte(s)) + suffix
}

// renderSingBoxJSON 把 outbounds 里 server 等于当前服务器 IP 的字段换成 host
// （文本级替换保格式；ws Argo/CDN 出站 server 是域名、realm 无 server，不受影响；
// JSON 里 IPv6 不加方括号）。手工扫描等价原正则
// "server"(\s*:\s*)"\[?IP\]?" → "server"$1"host"（\s=[\t\n\f\r ]）：
// 正则 ReplaceAll 实测约 8µs/17 alloc（874B 配置），手工单趟
// 约 1 alloc；无命中零分配原样返回（调用方只读）。
func (d *daemon) renderSingBoxJSON(data []byte, host string) []byte {
	ip := d.normalizedServerIP()
	needle := serverFieldNeedle
	var out []byte
	last, search := 0, 0
	for {
		i := bytes.Index(data[search:], needle)
		if i < 0 {
			break
		}
		i += search
		j := skipJSONSpace(data, i+len(needle))
		if j >= len(data) || data[j] != ':' {
			search = i + 1
			continue
		}
		j = skipJSONSpace(data, j+1)
		if j >= len(data) || data[j] != '"' {
			search = i + 1
			continue
		}
		valStart := j + 1
		k := valStart
		if k < len(data) && data[k] == '[' {
			k++
		}
		if k+len(ip) > len(data) || string(data[k:k+len(ip)]) != ip {
			search = i + 1
			continue
		}
		k += len(ip)
		if k < len(data) && data[k] == ']' {
			k++
		}
		if k >= len(data) || data[k] != '"' {
			search = i + 1
			continue
		}
		if out == nil {
			out = make([]byte, 0, len(data)+64)
		}
		out = append(out, data[last:valStart]...)
		out = append(out, host...)
		last, search = k, k+1
	}
	if last == 0 {
		return data
	}
	return append(out, data[last:]...)
}

var serverFieldNeedle = []byte(`"server"`)

func skipJSONSpace(data []byte, i int) int {
	for i < len(data) {
		switch data[i] {
		case '\t', '\n', '\f', '\r', ' ':
			i++
		default:
			return i
		}
	}
	return i
}

func notFound(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNotFound)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, "not found\n")
	}
}

// ---------- ws/订阅分流 ----------

// currentWSPath：从 config.json 找听 18081 的 ws 入站 path（5 秒缓存，
// 配置重生成后自动跟随新 UUID path）。锁只包缓存读写：刷新者先
// 占位更新 wsPathAt 再解锁读文件/解析，并发请求在刷新期间直接
// 返回旧缓存，不排队等 mutex+文件 IO（洪泛时每请求先抢锁曾把
// 限流堵在锁后）；读文件超 5 秒出现第二刷新者时以占位时刻
// 判新旧，旧刷新结果不覆盖新缓存。
func (d *daemon) currentWSPath() string {
	d.wsPathMu.Lock()
	cached := d.wsPathCached
	if time.Since(d.wsPathAt) < 5*time.Second {
		d.wsPathMu.Unlock()
		return cached
	}
	refreshAt := time.Now()
	d.wsPathAt = refreshAt
	d.wsPathMu.Unlock()
	// p 默认保留旧缓存（读错/配置写一半瞬时损坏下周期再读）；
	// 配置已删（卸载）或可读但已无 ws 入站（协议被删）清缓存。
	p := cached
	if data, err := os.ReadFile(d.configFile()); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			p = ""
		}
	} else {
		var conf struct {
			Inbounds []struct {
				ListenPort int `json:"listen_port"`
				Transport  *struct {
					Type string `json:"type"`
					Path string `json:"path"`
				} `json:"transport"`
			} `json:"inbounds"`
		}
		if json.Unmarshal(data, &conf) == nil {
			p = ""
			for _, in := range conf.Inbounds {
				if in.Transport != nil && in.Transport.Type == "ws" && in.ListenPort == argoOriginPort && in.Transport.Path != "" {
					p = in.Transport.Path
					break
				}
			}
		}
	}
	d.wsPathMu.Lock()
	if d.wsPathAt.Equal(refreshAt) { // 期间无更新的刷新者才落缓存
		d.wsPathCached = p
	}
	p = d.wsPathCached
	d.wsPathMu.Unlock()
	return p
}

// ws 转发缓冲池：ReverseProxy 默认每方向现分配 32KB，连接多时反复分配；
// 池化复用降堆峰值。ws 长连接占用期间缓冲不回池，断开后复用。
type bufferPool struct{ pool sync.Pool }

func (p *bufferPool) Get() []byte {
	if b, ok := p.pool.Get().(*[]byte); ok {
		return *b
	}
	return make([]byte, 32*1024)
}

func (p *bufferPool) Put(b []byte) { p.pool.Put(&b) }

// ws 并发上限在 daemon.wsSem（64 条）：每条连接占双向缓冲+两个 fd，
// 慢读/半开连接不设上限可被洪泛占满守护；64 条对单户多设备绰绰
// 有余，超限 503 让客户端重试（长连接本身不设写 deadline，靠上限兜底）。

// ---------- 守护限流（订阅/404 路径，ws 长连接不占）----------
//
// 订阅经 cloudflared 隧道进来时 RemoteAddr 恒为 127.0.0.1，按 IP
// 限流无意义，用全局令牌桶 + 并发上限：正常客户端拉订阅远低于此，
// 洪泛/token 猜测时保护文件 IO 与渲染 CPU。代价是洪泛期间正常
// 订阅也可能吃 429（隧道后无法区分来源），客户端重试即可。
type rateLimiter struct {
	mu     sync.Mutex
	tokens float64
	burst  float64
	rate   float64 // 每秒补充
	last   time.Time
}

func newRateLimiter(burst, rate float64) *rateLimiter {
	return &rateLimiter{tokens: burst, burst: burst, rate: rate, last: time.Now()}
}

func (l *rateLimiter) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.tokens += now.Sub(l.last).Seconds() * l.rate
	if l.tokens > l.burst {
		l.tokens = l.burst
	}
	l.last = now
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

// dispatchWriteTimeout 非 ws 响应写 deadline：服务端整体不设
// WriteTimeout（会掐 ws 长连接），订阅/404/429 单独设限，慢读
// 客户端最多占 daemon.dispatchSem 槽位这么久，不会把并发槽占满不放。
// 变量形式便于测试调小。订阅文件几十 KB 经隧道 30 秒绰绰有余。
var dispatchWriteTimeout = 30 * time.Second

// isWSUpgrade 真 WebSocket 升级请求才进 ws 反代：同 path 的普通
// 请求曾绕过限流直接占 wsSem 槽（洪泛可占满 64 槽挤掉真连接），
// 现在落回限流+404 路径。
func isWSUpgrade(r *http.Request) bool {
	if r.Method != http.MethodGet || r.Header.Get("Sec-WebSocket-Key") == "" ||
		!strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return false
	}
	for _, v := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

func (d *daemon) dispatchHandler(w http.ResponseWriter, r *http.Request) {
	// 升级检查（纯 header）在前：非 ws 请求（订阅/404 洪泛主体）
	// 不触碰 wsPath 缓存锁，直接进下面限流被 shed；真 ws 升级
	// 才查 path 且不占限流令牌，语义与原顺序一致。
	if d.wsProxy && isWSUpgrade(r) {
		if p := d.currentWSPath(); p != "" && r.URL.Path == p {
			select {
			case d.wsSem <- struct{}{}:
				defer func() { <-d.wsSem }()
			default:
				_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(dispatchWriteTimeout))
				w.Header().Set("Retry-After", "1")
				http.Error(w, "too many ws connections", http.StatusServiceUnavailable)
				return
			}
			d.wsReverse.ServeHTTP(w, r)
			return
		}
	}
	// 非 ws 路径写 deadline（ResponseController 不支持时忽略，
	// 如测试 Recorder；真实连接必支持）
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(dispatchWriteTimeout))
	if !d.limiter.allow() {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	select {
	case d.dispatchSem <- struct{}{}:
		defer func() { <-d.dispatchSem }()
	default:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	if d.serveSubscribe(w, r) {
		return
	}
	notFound(w, r)
}

// 流量统计采样：读 clash_api 聚合累计（含端口属主 fail-closed 判定）。

// ---------- 流量统计采样（等价 stats-sampler.py，状态格式不变）----------

type connState struct {
	Tag  string `json:"tag"`
	Up   int64  `json:"up"`
	Down int64  `json:"down"`
}

type protoState struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

type statsState struct {
	Since      string                 `json:"since"`
	OffsetUp   int64                  `json:"offset_up"`
	OffsetDown int64                  `json:"offset_down"`
	LastUp     int64                  `json:"last_up"`
	LastDown   int64                  `json:"last_down"`
	Proto      map[string]*protoState `json:"proto"`
	Conns      map[string]*connState  `json:"conns"`
}

func newStatsState() *statsState {
	return &statsState{
		Since: time.Now().Format("2006-01-02 15:04:05"),
		Proto: map[string]*protoState{},
		Conns: map[string]*connState{},
	}
}

// loadStatsStateEx 返回状态与 dirty（文件缺失/损坏/被清洗过，
// 调用方应落盘一次，即使本轮采样数值无变化）。
// 损坏文件不静默清零：先改名备份为 .stats-state.json.corrupt
// （已有备份则加时间戳，不覆盖旧备份）并记日志，再从零累计。
// 读失败（非不存在）返回 error：完好文件读不到时绝不拿零状态
// 覆盖落盘（采样数值变化会绕过 dirty 判定照样写）。
func (d *daemon) loadStatsStateEx() (*statsState, bool, error) {
	data, err := os.ReadFile(d.statsStateFile())
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, false, fmt.Errorf("流量统计状态读取失败（未覆盖原文件）：%w", err)
		}
		return newStatsState(), true, nil
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return newStatsState(), true, nil
	}
	st := newStatsState()
	if err := json.Unmarshal(data, st); err != nil {
		backup := d.statsStateFile() + ".corrupt"
		if _, err := os.Stat(backup); err == nil {
			backup += "-" + time.Now().Format("20060102150405")
		}
		if rerr := os.Rename(d.statsStateFile(), backup); rerr != nil {
			log.Printf("流量统计状态损坏（%v）且备份失败（%v），将从零累计", err, rerr)
		} else {
			log.Printf("流量统计状态损坏（%v），已备份到 %s 并从零累计", err, backup)
		}
		return newStatsState(), true, nil
	}
	dirty := false
	if st.Proto == nil {
		st.Proto = map[string]*protoState{}
		dirty = true
	}
	if st.Conns == nil {
		st.Conns = map[string]*connState{}
		dirty = true
	}
	// null 值防御：{"proto":{"x":null}} 之类不能让采样/展示 panic
	for k, v := range st.Proto {
		if v == nil {
			st.Proto[k] = &protoState{}
			dirty = true
		} else if v.Up < 0 || v.Down < 0 {
			v.Up, v.Down = max(0, v.Up), max(0, v.Down)
			dirty = true
		}
	}
	for k, v := range st.Conns {
		if v == nil {
			st.Conns[k] = &connState{}
			dirty = true
		} else if v.Up < 0 || v.Down < 0 {
			v.Up, v.Down = max(0, v.Up), max(0, v.Down)
			dirty = true
		}
	}
	if st.LastUp < 0 || st.LastDown < 0 {
		st.LastUp, st.LastDown = max(0, st.LastUp), max(0, st.LastDown)
		dirty = true
	}
	// Offset 允许为负（reset 时记 -当前总量），不钳制
	if st.Since == "" {
		st.Since = time.Now().Format("2006-01-02 15:04:05")
		dirty = true
	}
	return st, dirty, nil
}

func (d *daemon) saveStatsState(st *statsState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileAtomic(d.statsStateFile(), data, 0o600)
}

// writeFileAtomic tmp+chmod+rename（chmod 不能省：tmp 预存时 WriteFile 不改权限）
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	return writeFileAtomicSys(path, data, perm)
}

type clashConnections struct {
	UploadTotal   int64 `json:"uploadTotal"`
	DownloadTotal int64 `json:"downloadTotal"`
	Connections   []struct {
		ID       string `json:"id"`
		Upload   int64  `json:"upload"`
		Download int64  `json:"download"`
		Metadata struct {
			Type string `json:"type"`
		} `json:"metadata"`
	} `json:"connections"`
}

// statsResponseLimit clash_api 响应上限：连接再多也远小于此，
// 防 127.0.0.1:19090 被其他进程抢占后用超大响应打爆守护内存。
const statsResponseLimit = 8 << 20

// ---------- 本机端口属主精确判定（metrics/统计，fail-closed）----------
//
// 18083（cloudflared metrics）与 19090（sing-box clash_api）都是
// 回环口，但本机任意进程都能抢先绑定冒充：metrics 冒充可喂假临时
// 域名把订阅/ws 链接指向攻击者，统计冒充可骗走 Bearer secret。
// 发请求前核对监听属主：/proc/net/tcp{,6} 找该端口全部 LISTEN
// socket（inode+uid），再扫 /proc/*/fd 找属主进程，要求每个监听
// socket 的 uid=0 且属主 exe basename 与期望精确相等
// （cloudflared / sing-box，不做子串匹配，sing-box-evil 不算）。
// fail-closed：无监听、/proc 不可读、有监听但属主进程找不到/
// exe 读不到/uid 非 0/名称不符，一律报错——统计不发 secret、
// metrics 不采信域名。正常部署 sing-box/cloudflared 均以 root
// 运行且二进制名固定，不受影响；服务没起时本来也连不上，报错
// 只是把 connection refused 换成属主不明，周期重试照常。
// 残余 TOCTOU：核对与发请求之间属主退出、冒充者抢绑的窗口
// 极小（需 root 服务恰好重启且冒充者已在抢绑），无法用普通
// HTTP 客户端消除，靠响应限长/结构校验与域名形态校验兜底。

type listenSocket struct {
	inode string
	uid   int
}

// procAddrRelevant /proc local 地址（十六进制，每 4 字节字内
// 字节序颠倒）是否为回环或通配：我们只连 127.0.0.1，同端口绑
// 在具体非回环地址上的无关监听不接这个请求，不应误杀属主判定；
// 通配（0.0.0.0/::）能接回环请求，仍须核属主。
func procAddrRelevant(addr []byte) bool {
	if len(addr) != 8 && len(addr) != 32 {
		return false
	}
	var buf [16]byte
	n := len(addr) / 2
	for w := 0; w < n; w += 4 {
		for i := 0; i < 4; i++ {
			hi, lo := addr[(w+3-i)*2], addr[(w+3-i)*2+1]
			v := 0
			for _, c := range [2]byte{hi, lo} {
				v <<= 4
				switch {
				case c >= '0' && c <= '9':
					v += int(c - '0')
				case c >= 'A' && c <= 'F':
					v += int(c-'A') + 10
				case c >= 'a' && c <= 'f':
					v += int(c-'a') + 10
				default:
					return false
				}
			}
			buf[w+i] = byte(v)
		}
	}
	var ip netip.Addr
	if n == 4 {
		ip = netip.AddrFrom4([4]byte(buf[:4]))
	} else {
		ip = netip.AddrFrom16(buf)
	}
	return ip.Unmap().IsLoopback() || ip.Unmap().IsUnspecified()
}

// parseListenSockets 解析 /proc/net/tcp{,6} 内容，取指定端口的
// LISTEN（state 0A）socket。字段：sl local rem st tx:rx tr:tm
// retrnsmt uid timeout inode ...
// 逐行只比对 local 字段尾部 ":XXXX" 预筛（原逐行 Contains
// 全行搜索，2000 行合成数据约 196µs；预筛后仅候选行解析
// 字段），字段切片零复制，端口/uid 手工解析不分配。
func parseListenSockets(data []byte, port int) []listenSocket {
	// 跳过表头行
	i := bytes.IndexByte(data, '\n')
	if i < 0 {
		return nil
	}
	data = data[i+1:]
	const hexDigits = "0123456789ABCDEF"
	suffix := [5]byte{':',
		hexDigits[(port>>12)&0xf], hexDigits[(port>>8)&0xf],
		hexDigits[(port>>4)&0xf], hexDigits[port&0xf]}
	var out []listenSocket
	for len(data) > 0 {
		var line []byte
		line, data = nextLine(data)
		// local 字段：跳过 sl 字段与空白后，字段尾须为 :XXXX
		// （手工字节循环：TrimLeft/IndexAny 的 cutset 扫描
		// 每行调用实测反而更慢）
		pos := 0
		for pos < len(line) && (line[pos] == ' ' || line[pos] == '\t') {
			pos++
		}
		for pos < len(line) && line[pos] != ' ' && line[pos] != '\t' {
			pos++
		}
		for pos < len(line) && (line[pos] == ' ' || line[pos] == '\t') {
			pos++
		}
		end := pos
		for end < len(line) && line[end] != ' ' && line[end] != '\t' {
			end++
		}
		if end-pos < 5 || !bytes.Equal(line[end-5:end], suffix[:]) {
			continue
		}
		var f [10][]byte
		n := 0
		for len(line) > 0 && n < 10 {
			line = bytes.TrimLeft(line, " \t")
			if len(line) == 0 {
				break
			}
			e := bytes.IndexAny(line, " \t")
			if e < 0 {
				f[n], line = line, nil
			} else {
				f[n], line = line[:e], line[e:]
			}
			n++
		}
		if n < 10 || string(f[3]) != "0A" { // 0A = LISTEN
			continue
		}
		colon := bytes.LastIndexByte(f[1], ':')
		if colon < 0 || parseHexPort(f[1][colon+1:]) != port ||
			!procAddrRelevant(f[1][:colon]) {
			continue
		}
		out = append(out, listenSocket{inode: string(f[9]), uid: parseUID(f[7])})
	}
	return out
}

// parseHexPort 解析十六进制端口字段，非法返回 -1。
func parseHexPort(s []byte) int {
	if len(s) == 0 || len(s) > 8 {
		return -1
	}
	v := 0
	for _, c := range s {
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v += int(c - '0')
		case c >= 'A' && c <= 'F':
			v += int(c-'A') + 10
		case c >= 'a' && c <= 'f':
			v += int(c-'a') + 10
		default:
			return -1
		}
	}
	if v > 0xffff {
		return -1
	}
	return v
}

// parseUID 解析十进制 uid 字段，非法返回 -1（按非 0 处理，fail-closed）。
func parseUID(s []byte) int {
	if len(s) == 0 {
		return -1
	}
	v := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return -1
		}
		v = v*10 + int(c-'0')
		if v > 1<<31 {
			return -1
		}
	}
	return v
}

// exactExeName exe 路径 basename 与期望精确相等。运行中二进制被
// 原子替换后 exe 带 " (deleted)" 后缀，剥掉再比（名称仍须精确）。
func exactExeName(exe, want string) bool {
	exe = strings.TrimSuffix(exe, " (deleted)")
	return filepath.Base(exe) == want
}

// procEffectiveUID 读 /proc/<pid>/status 的 Uid 有效 uid（第二列）。
func procEffectiveUID(pid string) (int, error) {
	data, err := os.ReadFile(filepath.Join("/proc", pid, "status"))
	if err != nil {
		return -1, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "Uid:"); ok {
			fields := strings.Fields(v)
			if len(fields) >= 2 {
				return strconv.Atoi(fields[1])
			}
		}
	}
	return -1, fmt.Errorf("/proc/%s/status 无 Uid 行", pid)
}

// readDirNames 列目录名不排序（os.ReadDir 会排序并分配 DirEntry，
// 属主扫描不需要）。
func readDirNames(dir string) ([]string, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Readdirnames(-1)
}

// checkPortOwner 核对 port 全部监听属主是否为 uid=0 的 wantBase。
// 返回 (是否有监听, 错误)：无监听时 listener=false 且 err 非空
// （fail-closed 的一部分）；调用方做纯警告预检时可据 listener
// 区分"服务还没起"与"被冒充"。
func checkPortOwner(port int, wantBase string) (bool, error) {
	var socks []listenSocket
	readAny := false
	for _, procNet := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(procNet)
		if err != nil {
			continue
		}
		readAny = true
		socks = append(socks, parseListenSockets(data, port)...)
	}
	if !readAny {
		return false, fmt.Errorf("127.0.0.1:%d 属主不明（/proc/net/tcp 不可读），拒绝信任该端口", port)
	}
	if len(socks) == 0 {
		return false, fmt.Errorf("127.0.0.1:%d 无监听（%s 未运行或端口被占后已退出），拒绝信任该端口", port, wantBase)
	}
	// socket 数极少（tcp+tcp6 至多几个），切片线性查找替代
	// map（每 5/10 秒属主核对省两次 map 分配）。
	var want []string
	for _, sock := range socks {
		if sock.uid != 0 {
			return true, fmt.Errorf("127.0.0.1:%d 监听 socket uid=%d 而非 0，拒绝信任该端口（可能被其他进程抢占）", port, sock.uid)
		}
		if !slices.Contains(want, sock.inode) {
			want = append(want, sock.inode)
		}
	}
	procs, err := readDirNames("/proc")
	if err != nil {
		return true, fmt.Errorf("127.0.0.1:%d 属主不明（/proc 不可读：%v），拒绝信任该端口", port, err)
	}
	var matched []string
	for _, pid := range procs {
		if len(matched) == len(want) {
			break
		}
		if !isAllDigits(pid) {
			continue
		}
		// exe 先过滤：每进程一次 readlink，只有名字精确匹配的
		// 才扫 fd 目录（原每进程 ReadDir fd + 逐 fd readlink，
		// 统计每 5 秒/metrics 每 10 秒全扫一遍）。名字不符或
		// exe 不可读的进程若是属主，最终 unmatched fail-closed，
		// 拒绝结论不变。
		exe, err := os.Readlink("/proc/" + pid + "/exe")
		if err != nil || !exactExeName(exe, wantBase) {
			continue
		}
		fds, err := readDirNames("/proc/" + pid + "/fd")
		if err != nil {
			continue
		}
		euidChecked := false
		for _, fd := range fds {
			target, err := os.Readlink("/proc/" + pid + "/fd/" + fd)
			if err != nil || !strings.HasPrefix(target, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
			if !slices.Contains(want, inode) || slices.Contains(matched, inode) {
				continue
			}
			if !euidChecked {
				euidChecked = true
				if euid, err := procEffectiveUID(pid); err != nil || euid != 0 {
					return true, fmt.Errorf("127.0.0.1:%d 属主进程 %s 有效 uid 非 0（%d, %v），拒绝信任该端口", port, pid, euid, err)
				}
			}
			matched = append(matched, inode)
		}
	}
	if len(matched) != len(want) {
		return true, fmt.Errorf("127.0.0.1:%d 有监听但未找到 uid=0 的 %s 属主（%d/%d 个 socket 找到属主），拒绝信任该端口", port, wantBase, len(matched), len(want))
	}
	return true, nil
}

// verifyStatsPortOwner / verifyMetricsPortOwner 变量形式便于测试替身。
var verifyStatsPortOwner = func(port int) error {
	_, err := checkPortOwner(port, "sing-box")
	return err
}

var verifyMetricsPortOwner = func(port int) error {
	_, err := checkPortOwner(port, "cloudflared")
	return err
}

// logPortOwnerReject metrics 属主拒绝日志限频：watcher 每 10 秒
// 查一次（唯一调用方、端口固定），冒充/服务未起时不刷屏，
// 5 分钟最多一行。
var (
	ownerRejectMu   sync.Mutex
	ownerRejectLast time.Time
)

func logPortOwnerReject(err error) {
	ownerRejectMu.Lock()
	defer ownerRejectMu.Unlock()
	if time.Since(ownerRejectLast) < 5*time.Minute {
		return
	}
	ownerRejectLast = time.Now()
	log.Printf("临时域名未采信：%v", err)
}

func fetchConnections(port int, secret string) (*clashConnections, error) {
	if err := verifyStatsPortOwner(port); err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodGet,
		fmt.Sprintf("http://127.0.0.1:%d/connections", port), nil)
	if err != nil {
		return nil, err
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := localHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("clash_api status %d", resp.StatusCode)
	}
	var data clashConnections
	dec := json.NewDecoder(io.LimitReader(resp.Body, statsResponseLimit))
	if err := dec.Decode(&data); err != nil {
		return nil, fmt.Errorf("clash_api 响应解析失败（限长 %d 字节）：%w", statsResponseLimit, err)
	}
	if err := validateConnections(&data); err != nil {
		return nil, err
	}
	return &data, nil
}

// validateConnections 响应结构校验：冒充/损坏响应不进统计聚合。
func validateConnections(data *clashConnections) error {
	if data.UploadTotal < 0 || data.DownloadTotal < 0 {
		return fmt.Errorf("clash_api 总量为负（up=%d down=%d），拒绝采样", data.UploadTotal, data.DownloadTotal)
	}
	if len(data.Connections) > 100000 {
		return fmt.Errorf("clash_api 连接数异常（%d），拒绝采样", len(data.Connections))
	}
	for _, conn := range data.Connections {
		if conn.Upload < 0 || conn.Download < 0 {
			return fmt.Errorf("clash_api 连接流量为负（id=%q），拒绝采样", conn.ID)
		}
		if len(conn.ID) > 128 || len(conn.Metadata.Type) > 256 {
			return fmt.Errorf("clash_api 连接字段超长，拒绝采样")
		}
	}
	return nil
}

// isASCIISpace unicode.IsSpace 的 ASCII 子集（'\t'..'\r' 与 ' '）。
func isASCIISpace(c byte) bool {
	return c == ' ' || (c >= '\t' && c <= '\r')
}

// connTag 取 metadata.type 的入站 tag（最后一段）；剥掉空白后缀，
// 防旧状态里 "tag\tup\tdown" 形态的键污染按协议统计。
func connTag(typ string) string {
	if i := strings.LastIndex(typ, "/"); i >= 0 {
		typ = typ[i+1:]
	}
	// 等价 strings.Fields(typ)[0]，但不分配（每连接每采样调用）。
	// ASCII 快路径手工扫描：std=-l 构建下 TrimLeftFunc/IndexFunc
	// 传 unicode.IsSpace 函数值无法去虚化，实测 sampleStats
	// 慢近一倍（15µs vs 8µs/50 连接）；clash_api type 恒 ASCII。
	// 扫描中遇非 ASCII 字节（可能是 NBSP 等 unicode 空白）回退
	// 原 unicode 空白逻辑，语义逐字等价。
	i := 0
	for i < len(typ) && isASCIISpace(typ[i]) {
		i++
	}
	j := i
	for j < len(typ) && !isASCIISpace(typ[j]) && typ[j] < 0x80 {
		j++
	}
	if j < len(typ) && typ[j] >= 0x80 {
		typ = strings.TrimLeftFunc(typ, unicode.IsSpace)
		if k := strings.IndexFunc(typ, unicode.IsSpace); k >= 0 {
			typ = typ[:k]
		}
	} else {
		typ = typ[i:j]
	}
	if typ == "" {
		return "unknown"
	}
	return typ
}

// normalizeProtoKey 修复旧状态键 "tag\tup\tdown"（值为空时取键内数字）
func normalizeProtoKey(key string, up, down int64) (string, int64, int64) {
	fields := strings.Fields(key)
	if len(fields) == 0 {
		return "unknown", up, down
	}
	if len(fields) >= 3 && up == 0 && down == 0 {
		var ku, kd int64
		if _, err := fmt.Sscan(fields[1], &ku); err == nil {
			if _, err := fmt.Sscan(fields[2], &kd); err == nil {
				up, down = ku, kd
			}
		}
	}
	return fields[0], up, down
}

// sampleStats 聚合一轮采样，返回状态是否变化（调用方据此决定
// 落盘，替代原每 5 秒 Marshal 前后对比）。变化判定与字节对比
// 等价：总量/offset 变、新连接、连接消失、连接 tag/流量变、
// 重复连接 id（病态输入，保守判变多写一次同内容）任一成立。
// 已有连接的 connState 原地复用，空闲采样不再逐连接分配。
func sampleStats(st *statsState, data *clashConnections) bool {
	curUp, curDown := data.UploadTotal, data.DownloadTotal
	changed := curUp != st.LastUp || curDown != st.LastDown
	// 任一总量回落 = sing-box 重启过，把上次总量并入 offset 跨重启累计
	if curUp < st.LastUp || curDown < st.LastDown {
		st.OffsetUp += st.LastUp
		st.OffsetDown += st.LastDown
	}
	st.LastUp, st.LastDown = curUp, curDown
	newConns := make(map[string]*connState, len(data.Connections))
	for _, conn := range data.Connections {
		tag := connTag(conn.Metadata.Type)
		if _, dup := newConns[conn.ID]; dup {
			changed = true
		}
		var dUp, dDown int64
		prev, ok := st.Conns[conn.ID]
		if ok && prev != nil {
			dUp = max(0, conn.Upload-prev.Up)
			dDown = max(0, conn.Download-prev.Down)
			if prev.Tag != tag || prev.Up != conn.Upload || prev.Down != conn.Download {
				changed = true
			}
			prev.Tag = tag // Up/Down 循环后统一更新：重复 id 时增量仍按原值算，与旧实现一致
			newConns[conn.ID] = prev
		} else {
			dUp, dDown = conn.Upload, conn.Download
			changed = true
			newConns[conn.ID] = &connState{Tag: tag, Up: conn.Upload, Down: conn.Download}
		}
		proto := st.Proto[tag]
		if proto == nil {
			proto = &protoState{}
			st.Proto[tag] = proto
			changed = true
		}
		proto.Up += dUp
		proto.Down += dDown
	}
	if len(newConns) != len(st.Conns) {
		changed = true // 连接消失（新增已在上面判变）
	}
	for _, conn := range data.Connections {
		cs := newConns[conn.ID]
		cs.Up, cs.Down = conn.Upload, conn.Download
	}
	st.Conns = newConns
	return changed
}

// statsStateSnapshot 统计状态文件原始字节快照（缺失=nil,false）：
// fetch 锁外进行，落盘前在锁内比对快照，期间被 reset/另一采样
// 改过就丢弃本轮旧数据重试——旧实现 fetch 在锁内防 reset 静默
// 失效，但 clash_api 挂死持锁 3s 超过拿锁上限 2s，cert 检查
// 被推迟 10 分钟。快照比对保同一不变式，锁只包文件读写。
func (d *daemon) statsStateSnapshot() ([]byte, bool) {
	data, err := os.ReadFile(d.statsStateFile())
	if err != nil {
		return nil, false
	}
	return data, true
}

func (d *daemon) statsSnapshotCurrent(snap []byte, existed bool) bool {
	cur, curExisted := d.statsStateSnapshot()
	return existed == curExisted && bytes.Equal(snap, cur)
}

func (d *daemon) statsSampleOnce() error {
	for attempt := 0; attempt < 3; attempt++ {
		snap, existed := d.statsStateSnapshot()
		data, err := fetchConnections(d.statsPort, d.readStateFile(d.statsSecretFile()))
		if err != nil {
			return err
		}
		lock, err := acquireStateLock(d.paths)
		if err != nil {
			return fmt.Errorf("统计状态锁：%w", err)
		}
		if !d.statsSnapshotCurrent(snap, existed) {
			unlockFlock(lock) // 期间 reset/采样落盘：旧总量作废，重取
			continue
		}
		st, dirty, err := d.loadStatsStateEx()
		if err != nil {
			unlockFlock(lock)
			return err // 状态读失败不落盘覆盖，下周期重试
		}
		if !sampleStats(st, data) && !dirty {
			unlockFlock(lock)
			return nil // 无变化跳过落盘（空闲时每 5 秒不再写盘）
		}
		err = d.saveStatsState(st)
		unlockFlock(lock)
		return err
	}
	return fmt.Errorf("统计状态并发变更频繁，本轮采样放弃，下周期重试")
}

func (d *daemon) statsReset() error {
	// 读不到当前总量就不能清零：拿零基线落盘，下轮采样会把
	// sing-box 本次启动总量整段计回，清零假成功。报错且不覆盖
	// 原状态，调用方（sb -t reset）据此报失败。fetch 锁外 +
	// 快照比对同 statsSampleOnce，防并发采样/清零串话。
	for attempt := 0; attempt < 3; attempt++ {
		snap, existed := d.statsStateSnapshot()
		data, err := fetchConnections(d.statsPort, d.readStateFile(d.statsSecretFile()))
		if err != nil {
			return fmt.Errorf("统计清零需读当前总量（sing-box 未运行或统计 API 不可达，未清零）：%w", err)
		}
		lock, err := acquireStateLock(d.paths)
		if err != nil {
			return fmt.Errorf("统计状态锁：%w", err)
		}
		if !d.statsSnapshotCurrent(snap, existed) {
			unlockFlock(lock)
			continue
		}
		st := newStatsState()
		st.OffsetUp = -data.UploadTotal
		st.OffsetDown = -data.DownloadTotal
		st.LastUp = data.UploadTotal
		st.LastDown = data.DownloadTotal
		for _, conn := range data.Connections {
			st.Conns[conn.ID] = &connState{
				Tag: connTag(conn.Metadata.Type), Up: conn.Upload, Down: conn.Download,
			}
		}
		err = d.saveStatsState(st)
		unlockFlock(lock)
		return err
	}
	return fmt.Errorf("统计状态并发变更频繁，清零未执行，请重试")
}
