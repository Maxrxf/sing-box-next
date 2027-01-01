package main

// 订阅服务：/<token>/sub 按 UA 分格式、Host 动态渲染、ws/订阅分流与限流。

import (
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
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ---------- 订阅服务 ----------

var subscribeRoutes = map[string]struct {
	file  string
	ctype string
}{
	"":         {"sub/subscription.b64", "text/plain; charset=utf-8"},
	"txt":      {"sub/subscription.txt", "text/plain; charset=utf-8"},
	"sing-box": {"sub/sing-box.json", "application/json; charset=utf-8"},
}

var singBoxUARe = regexp.MustCompile(`(?i)(sing-?box|^(sfa|sfi|sfm)([^a-z]|$))`)

// serveSubscribe 处理 /<token>/<route>；命中返回 true（已写响应），未命中返回 false。
func serveSubscribe(w http.ResponseWriter, r *http.Request) bool {
	if !cfg.subscribe {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	token := readStateFile(".subscribe-token")
	// 入口固定 /<token>/sub；/<token>、/<token>/ 与其余子路径 404。
	if token == "" || len(parts) != 2 || subtle.ConstantTimeCompare([]byte(parts[0]), []byte(token)) != 1 || parts[1] != "sub" {
		return false
	}
	routeName := ""
	// ?format 手动覆盖优先于 UA；无 format 时按 UA 分发：
	// sing-box 官方客户端 UA 形如 "SFA (sing-box 1.14.3; ...)"（SFI/SFM 同理），
	// 含 sing-box/singbox 或以 sfa/sfi/sfm 开头得 JSON；Throne（Throne/<版本>）、
	// 浏览器、未知 UA 得 base64。
	if format := strings.ToLower(r.URL.Query().Get("format")); format != "" {
		switch format {
		case "txt", "sing-box":
			routeName = format
		default:
			return false
		}
	} else if singBoxUARe.MatchString(r.UserAgent()) {
		routeName = "sing-box"
	}
	route := subscribeRoutes[routeName]
	host := dynamicHost(r)
	// 按 Host 动态渲染：base64 需从明文链接现渲染再编码（文件里的 b64 是原 IP 版）
	srcFile := route.file
	if host != "" && routeName == "" {
		srcFile = subscribeRoutes["txt"].file
	}
	data, err := os.ReadFile(filepath.Join(cfg.configDir, srcFile))
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "not found", http.StatusNotFound)
		return true
	}
	if host != "" {
		switch routeName {
		case "":
			data = []byte(base64.StdEncoding.EncodeToString(renderLinks(data, host)))
		case "txt":
			data = renderLinks(data, host)
		case "sing-box":
			data = renderSingBoxJSON(data, host)
		}
	}
	w.Header().Set("Content-Type", route.ctype)
	w.Header().Set("Content-Length", fmt.Sprint(len(data)))
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
	return true
}

// ---------- 按 Host 动态订阅 ----------

var hostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

// requestHost 取请求 Host（去端口、去 IPv6 方括号、小写），非法返回空。
func requestHost(r *http.Request) string {
	h := strings.TrimSpace(r.Host)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	if net.ParseIP(h) != nil {
		return h
	}
	if len(h) <= 253 && hostnameRe.MatchString(h) {
		return h
	}
	return ""
}

// dynamicHost：需要按 Host 渲染时返回目标地址，否则空。
// Host 为空、等于当前服务器 IP、trycloudflare 临时域名、或固定隧道
// 域名时保持原样（隧道域名访问时节点仍走公网 IP，ws 链接本来就是
// 隧道域名；把直连节点地址换成隧道域名会让直连协议连到 Cloudflare）。
func dynamicHost(r *http.Request) string {
	if !cfg.dynamicSub {
		return ""
	}
	serverIP := normalizedServerIP()
	if serverIP == "" {
		return ""
	}
	host := requestHost(r)
	if host == "" || host == strings.ToLower(serverIP) {
		return ""
	}
	if host == "trycloudflare.com" || strings.HasSuffix(host, ".trycloudflare.com") {
		return ""
	}
	if fixed := fixedTunnelDomain(); fixed != "" && host == fixed {
		return ""
	}
	return host
}

// fixedTunnelDomain 现读固定隧道域名（守护参数里没有这一项）：
// conf/last-args.conf 的 ARGO_DOMAIN（Token/Json 模式都存），
// 退回 tunnel.yml 的 hostname（Json 模式）。读不到返回空。
// 只在动态订阅开启且 Host 是候选时调用，文件小、每请求现读跟随改名。
func fixedTunnelDomain() string {
	if data, err := os.ReadFile(filepath.Join(cfg.configDir, "conf/last-args.conf")); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ARGO_DOMAIN="); ok {
				if d := strings.ToLower(strings.Trim(strings.TrimSpace(v), `'"`)); d != "" {
					return d
				}
			}
		}
	}
	if data, err := os.ReadFile(filepath.Join(cfg.configDir, "tunnel.yml")); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "- hostname:"); ok {
				return strings.ToLower(strings.TrimSpace(v))
			}
		}
	}
	return ""
}

func normalizedServerIP() string {
	return strings.Trim(strings.TrimSpace(cfg.serverIP), "[]")
}

// replaceServerAddr 把 @IP: / @[IP]: 换成 @host:（IPv6 host 加方括号）
func replaceServerAddr(s, serverIP, host string) string {
	s = strings.ReplaceAll(s, "@["+serverIP+"]:", "@"+urlHost(host)+":")
	return strings.ReplaceAll(s, "@"+serverIP+":", "@"+urlHost(host)+":")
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
func renderLinks(data []byte, host string) []byte {
	serverIP := normalizedServerIP()
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "snell://") {
			lines[i] = renderSnellLink(line, serverIP, host)
			continue
		}
		lines[i] = replaceServerAddr(line, serverIP, host)
	}
	return []byte(strings.Join(lines, "\n"))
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
	s := replaceServerAddr(string(decoded), serverIP, host)
	return "snell://" + base64.StdEncoding.EncodeToString([]byte(s)) + suffix
}

// serverFieldRe 缓存 renderSingBoxJSON 的正则：模式含 serverIP
// 不能纯包级静态，按 IP 缓存一份，IP 变了才重编译（原每请求
// MustCompile）。Regexp 并发安全，锁只护缓存槽位。
var (
	serverFieldReMu sync.Mutex
	serverFieldReIP string
	serverFieldRe   *regexp.Regexp
)

func cachedServerFieldRe(serverIP string) *regexp.Regexp {
	serverFieldReMu.Lock()
	defer serverFieldReMu.Unlock()
	if serverFieldRe == nil || serverFieldReIP != serverIP {
		serverFieldRe = regexp.MustCompile(`"server"(\s*:\s*)"\[?` + regexp.QuoteMeta(serverIP) + `\]?"`)
		serverFieldReIP = serverIP
	}
	return serverFieldRe
}

// renderSingBoxJSON 把 outbounds 里 server 等于当前服务器 IP 的字段换成 host
// （文本级替换保格式；ws Argo/CDN 出站 server 是域名、realm 无 server，不受影响；
// JSON 里 IPv6 不加方括号）。
func renderSingBoxJSON(data []byte, host string) []byte {
	re := cachedServerFieldRe(normalizedServerIP())
	return re.ReplaceAll(data, []byte(`"server"$1"`+host+`"`))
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

var (
	wsPathMu     sync.Mutex
	wsPathCached string
	wsPathAt     time.Time
)

// currentWSPath：从 config.json 找听 18081 的 ws 入站 path（5 秒缓存，
// 配置重生成后自动跟随新 UUID path）。
func currentWSPath() string {
	wsPathMu.Lock()
	defer wsPathMu.Unlock()
	if time.Since(wsPathAt) < 5*time.Second {
		return wsPathCached
	}
	wsPathAt = time.Now()
	data, err := os.ReadFile(filepath.Join(cfg.configDir, "conf/config.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			wsPathCached = "" // 配置已删（卸载）：旧 path 立即失效
		}
		return wsPathCached
	}
	var conf struct {
		Inbounds []struct {
			ListenPort int `json:"listen_port"`
			Transport  *struct {
				Type string `json:"type"`
				Path string `json:"path"`
			} `json:"transport"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(data, &conf) != nil {
		return wsPathCached // 配置写一半等瞬时损坏：保留旧值，下周期再读
	}
	for _, in := range conf.Inbounds {
		if in.Transport != nil && in.Transport.Type == "ws" && in.ListenPort == argoOriginPort && in.Transport.Path != "" {
			wsPathCached = in.Transport.Path
			return wsPathCached
		}
	}
	// 配置可读但已无 ws 入站（协议被删）：清缓存，旧 path 不再反代
	wsPathCached = ""
	return wsPathCached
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

var wsProxy = &httputil.ReverseProxy{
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
		r.URL.Host = cfg.wsOrigin
		r.Host = cfg.wsOrigin
	},
	FlushInterval: -1, // 立即 flush，ws 帧不攒批
	ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
		log.Printf("ws proxy: %v", err) // 不记 path（含 UUID）
		http.Error(w, "bad gateway", http.StatusBadGateway)
	},
}

// wsSem ws 并发上限：每条连接占双向缓冲+两个 fd，慢读/半开连接
// 不设上限可被洪泛占满守护；64 条对单户多设备绰绰有余，超限 503
// 让客户端重试（长连接本身不设写 deadline，靠上限兜底）。
var wsSem = make(chan struct{}, 64)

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

var (
	dispatchLimiter = newRateLimiter(60, 30)  // 突发 60，持续 30/s
	dispatchSem     = make(chan struct{}, 32) // 非 ws 并发上限
)

// dispatchWriteTimeout 非 ws 响应写 deadline：服务端整体不设
// WriteTimeout（会掐 ws 长连接），订阅/404/429 单独设限，慢读
// 客户端最多占 dispatchSem 槽位这么久，不会把并发槽占满不放。
// 变量形式便于测试调小。订阅文件几十 KB 经隧道 30 秒绰绰有余。
var dispatchWriteTimeout = 30 * time.Second

func dispatchHandler(w http.ResponseWriter, r *http.Request) {
	if cfg.wsProxy {
		if p := currentWSPath(); p != "" && r.URL.Path == p {
			select {
			case wsSem <- struct{}{}:
				defer func() { <-wsSem }()
			default:
				_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(dispatchWriteTimeout))
				w.Header().Set("Retry-After", "1")
				http.Error(w, "too many ws connections", http.StatusServiceUnavailable)
				return
			}
			wsProxy.ServeHTTP(w, r)
			return
		}
	}
	// 非 ws 路径写 deadline（ResponseController 不支持时忽略，
	// 如测试 Recorder；真实连接必支持）
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(dispatchWriteTimeout))
	if !dispatchLimiter.allow() {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	select {
	case dispatchSem <- struct{}{}:
		defer func() { <-dispatchSem }()
	default:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	if serveSubscribe(w, r) {
		return
	}
	notFound(w, r)
}
