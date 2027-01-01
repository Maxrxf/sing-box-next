package main

// WARP 出站：agent 内置注册 Cloudflare WARP（无 warp-cli、无新进程），
// 账号存 .warp.json（600）复用不重复注册；生成时注入 wireguard
// endpoint + 远程 geosite 规则集分流（流媒体+AI 走 warp，其余直连）。

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// warpRegURL 注册接口（SB_WARP_REG_URL 可覆盖，测试 mock 用）
func warpRegURL() string {
	return envOr("SB_WARP_REG_URL", "https://api.cloudflareclient.com/v0a2158/reg")
}

// warpRuleSets 分流预设：流媒体 + AI（SagerNet sing-geosite 官方规则集，
// 2027-01-01 逐个核对 .srs 存在）
var warpRuleSets = []string{
	"netflix", "disney", "hbo", "spotify", "youtube",
	"openai", "anthropic", "google-gemini",
}

type warpAccount struct {
	PrivateKey    string `json:"private_key"`
	AddressV4     string `json:"address_v4"`
	AddressV6     string `json:"address_v6,omitempty"`
	PeerPublicKey string `json:"peer_public_key"`
	PeerEndpoint  string `json:"peer_endpoint"` // host:port
	Reserved      []int  `json:"reserved,omitempty"`
	DeviceID      string `json:"device_id,omitempty"`
	Token         string `json:"token,omitempty"`
}

func (w *warpAccount) valid() bool {
	if w == nil || w.PrivateKey == "" || w.PeerPublicKey == "" || w.PeerEndpoint == "" {
		return false
	}
	if net.ParseIP(w.AddressV4) == nil {
		return false
	}
	if w.AddressV6 != "" && net.ParseIP(w.AddressV6) == nil {
		return false
	}
	host, port, err := net.SplitHostPort(w.PeerEndpoint)
	if err != nil || host == "" {
		return false
	}
	p, err := strconv.Atoi(port)
	return err == nil && p > 0 && p <= 65535
}

func (a *app) warpFile() string { return filepath.Join(a.configDir, ".warp.json") }

func (a *app) loadWarpAccount() *warpAccount {
	data, err := os.ReadFile(a.warpFile())
	if err != nil {
		return nil
	}
	var w warpAccount
	if json.Unmarshal(data, &w) != nil || !w.valid() {
		return nil
	}
	return &w
}

// ensureWarp WARP 开时返回可用账号：存量复用，缺失/损坏/强制时重新注册。
// 关闭时返回 nil 且不注册不读文件。
func (a *app) ensureWarp() (*warpAccount, error) {
	if a.warp != "true" {
		return nil, nil
	}
	if !a.warpForce {
		if w := a.loadWarpAccount(); w != nil {
			return w, nil
		}
	}
	w, err := registerWarp()
	if err != nil {
		return nil, err
	}
	data, _ := json.MarshalIndent(w, "", " ")
	if err := os.MkdirAll(a.configDir, 0o700); err != nil {
		return nil, err
	}
	if err := writeFileAtomicSys(a.warpFile(), append(data, '\n'), 0o600); err != nil {
		return nil, fmt.Errorf("保存 WARP 账号失败: %w", err)
	}
	a.warpForce = false
	a.infof("WARP 已注册（账号存 %s，复用不重复注册）", a.warpFile())
	return w, nil
}

// registerWarp 调 Cloudflare WARP 注册接口拿 wireguard 密钥/地址/peer
func registerWarp() (*warpAccount, error) {
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		return nil, err
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64 // wireguard 私钥 clamp
	key, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pub := key.PublicKey().Bytes()
	body, _ := json.Marshal(map[string]string{
		"key":           base64.StdEncoding.EncodeToString(pub),
		"install_id":    "",
		"fcm_token":     "",
		"tos":           time.Now().UTC().Format(time.RFC3339),
		"model":         "PC",
		"serial_number": "",
		"locale":        "en_US",
	})
	req, err := http.NewRequest(http.MethodPost, warpRegURL(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("CF-Client-Version", "a-6.33-3596")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("WARP 注册请求失败: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("WARP 注册失败 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return parseWarpRegResponse(data, base64.StdEncoding.EncodeToString(priv))
}

// parseWarpRegResponse 解析注册响应（独立函数便于 mock 测试）
func parseWarpRegResponse(data []byte, privB64 string) (*warpAccount, error) {
	// 响应无 result 包装（顶层即账号对象）；兼容带包装的旧格式
	var wrap struct {
		Result json.RawMessage `json:"result"`
	}
	if json.Unmarshal(data, &wrap) == nil && len(wrap.Result) > 0 {
		data = wrap.Result
	}
	var r struct {
		ID     string `json:"id"`
		Token  string `json:"token"`
		Config struct {
			ClientID  string `json:"client_id"`
			Interface struct {
				Addresses struct {
					V4 string `json:"v4"`
					V6 string `json:"v6"`
				} `json:"addresses"`
			} `json:"interface"`
			Peers []struct {
				PublicKey string `json:"public_key"`
				Endpoint  struct {
					Host string `json:"host"`
					V4   string `json:"v4"`
					V6   string `json:"v6"`
				} `json:"endpoint"`
			} `json:"peers"`
		} `json:"config"`
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("WARP 注册响应解析失败: %w", err)
	}
	cfg := r.Config
	if len(cfg.Peers) == 0 {
		return nil, fmt.Errorf("WARP 注册响应缺 peers")
	}
	peer := cfg.Peers[0]
	endpoint := peer.Endpoint.Host
	if endpoint == "" {
		endpoint = peer.Endpoint.V4
	}
	if endpoint != "" {
		if _, _, err := net.SplitHostPort(endpoint); err != nil {
			endpoint = net.JoinHostPort(strings.Trim(endpoint, "[]"), "2408")
		}
	}
	w := &warpAccount{
		PrivateKey:    privB64,
		AddressV4:     cfg.Interface.Addresses.V4,
		AddressV6:     cfg.Interface.Addresses.V6,
		PeerPublicKey: peer.PublicKey,
		PeerEndpoint:  endpoint,
		DeviceID:      r.ID,
		Token:         r.Token,
	}
	if cfg.ClientID != "" {
		if raw, err := base64.StdEncoding.DecodeString(cfg.ClientID); err == nil {
			for _, b := range raw {
				w.Reserved = append(w.Reserved, int(b))
			}
		}
	}
	if !w.valid() {
		return nil, fmt.Errorf("WARP 注册响应字段不完整（地址/peer/endpoint 缺失）")
	}
	return w, nil
}

// warpEndpointObj 组 wireguard endpoint 片段（sing-box 1.11+ endpoints 段）
func warpEndpointObj(w *warpAccount) jObj {
	addrs := []any{w.AddressV4 + "/32"}
	if w.AddressV6 != "" {
		addrs = append(addrs, w.AddressV6+"/128")
	}
	host, portStr, _ := net.SplitHostPort(w.PeerEndpoint)
	port, _ := strconv.Atoi(portStr)
	peer := jObj{
		{"address", host},
		{"port", port},
		{"public_key", w.PeerPublicKey},
		// allowed_ips 双栈全路由：1.15 起省略默认双栈，但 1.14
		// check 报 missing allowed ips，必须显式写。
		{"allowed_ips", []any{"0.0.0.0/0", "::/0"}},
	}
	if len(w.Reserved) > 0 {
		res := make([]any, len(w.Reserved))
		for i, v := range w.Reserved {
			res[i] = v
		}
		peer = append(peer, jPair{"reserved", res})
	}
	return jObj{
		{"type", "wireguard"},
		{"tag", "warp"},
		{"mtu", 1280},
		{"address", addrs},
		{"private_key", w.PrivateKey},
		{"peers", []any{peer}},
	}
}

// warpHTTPClientsObj 组顶层 http_clients：规则集下载走 direct，
// 避免经 warp 自身下载的环路（sing-box 1.14 起 download_detour 弃用，
// 1.16 移除，改 http_clients + route.default_http_client）。
func warpHTTPClientsObj() []any {
	return []any{jObj{
		{"tag", "rule-set-direct"},
		{"detour", "direct"},
	}}
}

// warpRouteObj 组 route 段：远程 geosite 规则集命中走 warp，final 直连。
// sing-box 1.14 起 tag 接受数组，一次定义多个共享选项的规则集，
// url 中 {tag} 占位符逐个替换；update_interval 省略即默认 1d。
func warpRouteObj() jObj {
	tags := make([]any, 0, len(warpRuleSets))
	for _, name := range warpRuleSets {
		tags = append(tags, "geosite-"+name)
	}
	return jObj{
		{"rules", []any{
			jObj{{"action", "sniff"}},
			jObj{{"rule_set", tags}, {"outbound", "warp"}},
		}},
		{"rule_set", []any{jObj{
			{"type", "remote"},
			{"tag", tags},
			{"url", "https://testingcf.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/{tag}.srs"},
		}}},
		{"default_http_client", "rule-set-direct"},
		{"final", "direct"},
	}
}
