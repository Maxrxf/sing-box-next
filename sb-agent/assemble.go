package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// 产物组装：服务端 config.json、节点信息文本、订阅 extras 写出。

func (g *genOut) assembleServerConfig() error {
	inbounds := g.inbounds
	root := jObj{
		{"log", jObj{{"level", "warn"}, {"timestamp", true}}},
		// ntp：Reality 防重放靠时间，无系统 NTP 的小鸡也准；只校 sing-box
		// 内部时钟不写系统。不写 detour 即直连拨号不经 warp；写
		// detour:"direct" 指向空 direct 出站同 http_clients 一样有
		// 1.14.13 启动 FATAL 风险，一并去掉。
		{"ntp", jObj{
			{"enabled", true},
			{"server", "time.apple.com"},
			{"server_port", 123},
			{"interval", "30m0s"},
		}},
		{"inbounds", inbounds},
	}
	if g.p.Warp != nil {
		root = append(root, jPair{"http_clients", warpHTTPClientsObj()})
		root = append(root, jPair{"endpoints", []any{warpEndpointObj(g.p.Warp)}})
	}
	root = append(root, jPair{"outbounds", []any{jObj{{"type", "direct"}, {"tag", "direct"}}}})
	if g.p.Warp != nil {
		root = append(root, jPair{"route", warpRouteObj()})
	}
	// experimental：clash_api（统计开）与 cache_file（WARP 开，持久化
	// 远程规则集+ETag，重启不重下、jsdelivr 不通也能起）合并注入，
	// 两者都关则整段不写。buffer_size 是 sing-box 1.15 字段，服务端
	// 稳定版 1.14 写了会 check 失败；默认 1MB 写缓冲对 256MB 机器
	// 无压力，不写。
	var exp jObj
	if g.p.Warp != nil {
		cachePath := "conf/cache.db"
		if g.p.Info != nil && g.p.Info.ConfigDir != "" {
			cachePath = filepath.Join(g.p.Info.ConfigDir, "conf/cache.db")
		}
		exp = append(exp, jPair{"cache_file", jObj{
			{"enabled", true},
			{"path", cachePath},
		}})
	}
	if g.p.StatsEnabled {
		exp = append(exp, jPair{"clash_api", jObj{
			{"external_controller", fmt.Sprintf("127.0.0.1:%d", g.p.StatsPort)},
			{"secret", g.p.StatsSecret},
		}})
	}
	if len(exp) > 0 {
		root = append(root, jPair{"experimental", exp})
	}
	if reason := lintConfigSemantics(root, false); reason != "" {
		return fmt.Errorf("服务端配置语义 lint 失败：%s", reason)
	}
	return writeFileAtomicSys(filepath.Join(g.dir, "config.json"), marshalOrdered(root), 0o600)
}

// assembleInfo：subscription-info 全文（协议段 + 伪装一览 + 订阅链接 + 链接列表），
// 与旧 bash write_generated_outputs 拼接逐字等价
func (g *genOut) assembleInfo(linksText string) string {
	p, in := g.p, g.p.Info
	var b strings.Builder
	b.WriteString(g.info.String())
	fmt.Fprintf(&b, "节点名：%s\n", p.NodeName)
	b.WriteString(`  xtls-reality / anytls-reality：无本地伪装页，靠 Reality 握手转发到 SNI 站伪装
  hysteria2：无伪装页，靠混淆沉默抗探测
  vless-ws-tls：无伪装页，只走 Argo 隧道（连接地址默认 CDN 优选）藏源站 IP
  naive：本身就是 HTTPS 形态，未认证请求不会暴露代理身份
  tuic / snell：无，没有 HTTP 层，无法在自己端口上提供网页
`)
	fmt.Fprintf(&b, "端口：%s\n", in.PortsLabel)
	tplSrc := in.TemplateSource
	if tplSrc == "" {
		tplSrc = "默认"
	}
	fmt.Fprintf(&b, "完整客户端配置：%s/sub/sing-box.json（外部模板 + 出站注入，模板来源：%s；含凭据，权限 600，勿外传）\n", in.ConfigDir, tplSrc)
	if in.ArgoTunnelEnabled && p.ArgoType == "token" {
		wsDomain := p.ArgoDomainEff
		if wsDomain == "" {
			wsDomain = "TRY_CLOUDFLARE_WS"
		}
		fmt.Fprintf(&b, "Argo 隧道：开（类型：token，订阅固定域名：%s，ws 临时域名：%s）\n", in.ArgoDomain, wsDomain)
	} else if in.ArgoTunnelEnabled {
		domain := p.ArgoDomainEff
		if domain == "" {
			domain = "临时隧道"
		}
		fmt.Fprintf(&b, "Argo 隧道：开（类型：%s，域名：%s）\n", p.ArgoType, domain)
	} else {
		b.WriteString("Argo 隧道：关\n")
	}
	if in.WarpEnabled {
		b.WriteString("WARP 出站：开（流媒体+AI 远程规则集分流走 WARP，其余直连；sb -d 第 15 项可关/重新注册）\n")
	} else {
		b.WriteString("WARP 出站：关（--warp true 或 sb -d 第 15 项开启）\n")
	}
	if p.StatsEnabled {
		fmt.Fprintf(&b, "流量统计：开（sb -t 查看，sb -t reset 重置；本地 API 127.0.0.1:%d，纯本地不上报）\n", p.StatsPort)
	} else {
		b.WriteString("流量统计：关（--stats true 或 sb -d 可开启）\n")
	}
	b.WriteString("\n")
	if in.SubscribeFiles {
		fmt.Fprintf(&b, "订阅文件：%s/sub/subscription.txt（明文，每行一个链接）\n", in.ConfigDir)
		fmt.Fprintf(&b, "订阅 base64：%s/sub/subscription.b64（可直接贴给 V2rayN / Clash / Shadowrocket 导入）\n", in.ConfigDir)
	}
	if in.PortMap != "" {
		fmt.Fprintf(&b, "端口映射（内网监听 -> 外网链接）：映射列表 %s（与协议顺序对齐，空位=同号；共用内网端口的协议共用外网端口，ws 走 Argo 不占位）\n\n", in.PortMap)
	}
	if in.SubscribeEnabled {
		subDomain := "TRY_CLOUDFLARE_SUB"
		if p.ArgoType == "json" || p.ArgoType == "token" {
			subDomain = in.ArgoDomain
		}
		b.WriteString("订阅链接（经 Argo 隧道，含全部凭据，勿外传）：\n")
		fmt.Fprintf(&b, "  订阅（单链接自动分格式：sing-box 客户端得 JSON，Throne 等得 base64）：https://%s/%s/sub\n", subDomain, in.SubscribeToken)
		b.WriteString("  手动指定格式（兜底）：在上面链接后加 ?format=txt|sing-box（txt=明文，sing-box=完整 JSON 配置）\n")
		if in.DynamicSub {
			b.WriteString("  动态订阅：开（用域名/IPv4/IPv6 访问订阅，直连节点地址换成该 Host，ws 不变）\n")
		} else {
			b.WriteString("  动态订阅：关（--dynamic-sub true 或 sb -d 第 13 项开启）\n")
		}
		if p.ArgoType == "token" {
			fmt.Fprintf(&b, "  注：Token 模式订阅走固定域名，Cloudflare 面板 ingress 需把固定域名 %s 路由指向 http://127.0.0.1:%d（sb-agent 分流口）；ws 走独立临时隧道，域名重启会变，守护自动刷新 ws 链接，客户端靠固定订阅链接更新即可\n", in.ArgoDomain, agentPort)
		} else if p.ArgoType == "temp" {
			b.WriteString("  注：订阅与 ws 共用同一临时隧道域名（sb-agent 分流），域名重启会变，守护自动刷新上面的链接\n")
		}
	} else if in.ArgoFlag && !in.SubscribeArgo {
		fmt.Fprintf(&b, "订阅链接：已关闭（--subscribe-argo false / sb -d 可开启）；本地订阅文件仍在 %s 下\n", in.ConfigDir)
	} else {
		fmt.Fprintf(&b, "订阅链接：无（Argo 未开启，订阅无外部访问；本地订阅文件在 %s 下，开启 Argo 后自动带上）\n", in.ConfigDir)
	}
	b.WriteString("\n")
	if in.AlpineNote != "" {
		b.WriteString("\n" + in.AlpineNote)
		if !strings.HasSuffix(in.AlpineNote, "\n") {
			b.WriteString("\n")
		}
	}
	b.WriteString("链接：\n")
	b.WriteString(linksText)
	return b.String()
}

// writeGenExtras：links/info/config/b64/client 产物（原子写，统一走 writeFileAtomicSys）
func (g *genOut) writeGenExtras() error {
	linksText := strings.Join(g.links, "\n") + "\n"
	if err := writeFileAtomicSys(filepath.Join(g.dir, "links.txt"), []byte(linksText), 0o600); err != nil {
		return err
	}
	if err := writeFileAtomicSys(filepath.Join(g.dir, "subscription.b64"),
		[]byte(base64.StdEncoding.EncodeToString([]byte(linksText))), 0o600); err != nil {
		return err
	}
	if err := g.assembleServerConfig(); err != nil {
		return err
	}
	info := g.info.String()
	if g.p.Info != nil {
		info = g.assembleInfo(linksText)
	}
	if err := writeFileAtomicSys(filepath.Join(g.dir, "info.txt"), []byte(info), 0o600); err != nil {
		return err
	}
	if g.p.TemplateFile != "" {
		// 模板注入失败不拖垮服务端生成：不产 sing-box.json，调用方按缺失处理
		_ = g.mergeClientConfig()
	}
	return nil
}

// 客户端配置：外部模板拉取校验、内嵌兜底模板、outbound 注入合并。

type genInfo struct {
	ConfigDir         string
	PortsLabel        string
	TemplateSource    string
	ArgoTunnelEnabled bool
	ArgoDomain        string
	SubscribeFiles    bool
	PortMap           string
	SubscribeEnabled  bool
	SubscribeToken    string
	DynamicSub        bool
	ArgoFlag          bool
	WarpEnabled       bool
	SubscribeArgo     bool
	AlpineNote        string
}

// validateTemplateData：合法 JSON 对象且含两个占位符才算可用模板（等价旧 jq 校验）
func validateTemplateData(data []byte) bool {
	return parseValidTemplate(data) != nil
}

// parseValidTemplate 校验并返回解析结果（非法返回 nil），供
// mergeClientConfig 只 parse 一次；validateTemplateData 是其 bool 形。
func parseValidTemplate(data []byte) jObj {
	v, err := parseOrdered(data)
	if err != nil {
		return nil
	}
	obj, ok := v.(jObj)
	if !ok {
		return nil
	}
	outs, ok := obj.get("outbounds")
	if !ok {
		return nil
	}
	arr, ok := outs.([]any)
	if !ok {
		return nil
	}
	hasOutbound, hasNode := false, false
	for _, e := range arr {
		if s, ok := e.(string); ok && s == "<OUTBOUND_REPLACE>" {
			hasOutbound = true
		}
		if o, ok := e.(jObj); ok {
			if sub, ok := o.get("outbounds"); ok {
				if subArr, ok := sub.([]any); ok {
					for _, se := range subArr {
						if s, ok := se.(string); ok && s == "<NODE_REPLACE>" {
							hasNode = true
						}
					}
				}
			}
		}
	}
	if !hasOutbound || !hasNode {
		return nil
	}
	if lintConfigSemantics(obj, true) != "" {
		return nil
	}
	return obj
}

// lintConfigSemantics sing-box check 查不出的启动 FATAL 语义 lint：
// 各集合内 tag 重复、detour/selector/route/dns/rule_set 等引用
// 不存在的 tag、自引用 detour、detour 指向空 direct 出站
// （1.14.13 启动 FATAL，check 不报）。template=true 时 detour 可
// 指向待注入节点（tag=节点名-协议后缀，合并后精确复检）；
// http_clients/dns 等集合 tag 与 outbound 同名合法（不同命名空间，
// 内嵌模板 http_clients "Manual" 即与 selector 同名），只查集合内。
type lintFail struct{ reason string }

// lintConfigSemantics 返回失败原因（空串=通过）：排查模板不用
// 二分。内部闭包以 lintFail panic 短路，入口 recover 转原因；
// 非 lintFail panic 原样上抛。
func lintConfigSemantics(obj jObj, template bool) (reason string) {
	defer func() {
		if r := recover(); r != nil {
			if f, ok := r.(lintFail); ok {
				reason = f.reason
				return
			}
			panic(r)
		}
	}()
	fail := func(format string, args ...any) {
		panic(lintFail{fmt.Sprintf(format, args...)})
	}
	_ = fail
	arrOf := func(o jObj, key string) ([]any, bool) {
		v, ok := o.get(key)
		if !ok {
			return nil, true
		}
		arr, ok := v.([]any)
		return arr, ok
	}
	targets := map[string]jObj{} // outbound+endpoint 共用命名空间
	collect := func(arr []any, seen map[string]bool, isTarget bool) bool {
		for _, e := range arr {
			if s, ok := e.(string); ok {
				if template && s == "<OUTBOUND_REPLACE>" {
					continue
				}
				fail("配置语义非法（引用/结构）")
			}
			o, ok := e.(jObj)
			if !ok {
				fail("配置语义非法（引用/结构）")
			}
			tag, _ := o.get("tag")
			name, _ := tag.(string)
			if name == "" {
				continue // 无 tag 条目不参与引用/去重
			}
			if seen[name] {
				fail("tag 重复：%s", name)
			}
			seen[name] = true
			if isTarget {
				if d, ok := o.get("detour"); ok && d == name {
					fail("tag 重复：%s", name) // 自引用 detour
				}
				targets[name] = o
			}
		}
		return true
	}
	targetSeen := map[string]bool{} // outbounds/endpoints 跨集合同名也冲突
	for _, key := range []string{"outbounds", "endpoints"} {
		arr, ok := arrOf(obj, key)
		if !ok || !collect(arr, targetSeen, true) {
			fail("集合条目非法或 tag 重复")
		}
	}
	inboundTags, httpTags, dnsTags := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, kv := range []struct {
		key  string
		seen map[string]bool
	}{{"inbounds", inboundTags}, {"http_clients", httpTags}} {
		arr, ok := arrOf(obj, kv.key)
		if !ok || !collect(arr, kv.seen, false) {
			fail("集合条目非法或 tag 重复")
		}
	}
	var dnsObj jObj
	if dns, ok := obj.get("dns"); ok {
		if dnsObj, ok = dns.(jObj); ok {
			arr, ok := arrOf(dnsObj, "servers")
			if !ok || !collect(arr, dnsTags, false) {
				fail("集合条目非法或 tag 重复")
			}
		}
	}
	ruleSetTags := map[string]bool{}
	var routeObj jObj
	if route, ok := obj.get("route"); ok {
		if routeObj, ok = route.(jObj); ok {
			arr, ok := arrOf(routeObj, "rule_set")
			if !ok {
				fail("集合字段不是数组")
			}
			seen := ruleSetTags
			for _, e := range arr {
				o, ok := e.(jObj)
				if !ok {
					fail("配置语义非法（引用/结构）")
				}
				tag, _ := o.get("tag")
				var names []string
				switch t := tag.(type) {
				case string:
					names = []string{t}
				case []any: // tag 数组一次定义多个规则集
					for _, v := range t {
						s, ok := v.(string)
						if !ok {
							fail("配置语义非法（引用/结构）")
						}
						names = append(names, s)
					}
				}
				for _, name := range names {
					if name == "" || seen[name] {
						fail("tag 重复：%s", name)
					}
					seen[name] = true
				}
			}
		}
	}
	// targetRef outbound/endpoint 引用：模板阶段可指向待注入节点，
	// selector 分组里还可放 <NODE_REPLACE> 占位（合并后复检精确）。
	targetRef := func(v any, placeholder bool) bool {
		s, ok := v.(string)
		if !ok || s == "" {
			return false
		}
		if _, ok := targets[s]; ok {
			return true
		}
		return template && (isNodeTagCandidate(s) || placeholder && s == "<NODE_REPLACE>")
	}
	tagRef := func(v any, set map[string]bool) bool {
		s, ok := v.(string)
		return ok && set[s]
	}
	// route.final/dns.final/dns 规则 server：命名空间不同，单独查
	if routeObj != nil {
		if fin, ok := routeObj.get("final"); ok && !targetRef(fin, false) {
			fail("route.final 引用不存在的 tag：%v", fin)
		}
	}
	if dnsObj != nil {
		if fin, ok := dnsObj.get("final"); ok && !tagRef(fin, dnsTags) {
			fail("dns.final 引用不存在的 DNS server：%v", fin)
		}
		var dnsRules func(v any) bool
		dnsRules = func(v any) bool {
			switch t := v.(type) {
			case []any:
				for _, e := range t {
					if !dnsRules(e) {
						fail("配置语义非法（引用/结构）")
					}
				}
			case jObj:
				if srv, ok := t.get("server"); ok && !tagRef(srv, dnsTags) {
					fail("DNS 规则 server 引用不存在：%v", srv)
				}
				if sub, ok := t.get("rules"); ok && !dnsRules(sub) {
					fail("DNS 规则结构非法")
				}
			}
			return true
		}
		if rules, ok := dnsObj.get("rules"); ok && !dnsRules(rules) {
			fail("配置语义非法（引用/结构）")
		}
	}
	var walk func(v any) bool
	walk = func(v any) bool {
		switch t := v.(type) {
		case jObj:
			for i := range t { // 构造侧重复键（parse 侧已拒）：lint 与客户端看到的须是同一份
				for j := i + 1; j < len(t); j++ {
					if t[i].k == t[j].k {
						fail("对象重复键 %q", t[i].k)
					}
				}
			}
			typ, _ := t.get("type")
			for _, p := range t {
				switch p.k {
				case "detour", "download_detour":
					s, ok := p.v.(string)
					if !ok || s == "" {
						fail("detour 值非法（须非空字符串）")
					}
					tgt, ok := targets[s]
					if !ok {
						if template && isNodeTagCandidate(s) {
							continue
						}
						fail("detour 引用不存在的 tag：%s", s)
					}
					if typ, _ := tgt.get("type"); typ == "direct" && len(tgt) <= 2 {
						fail("detour 指向空 direct 出站：%s", s) // detour 到空 direct：启动 FATAL
					}
					continue
				case "outbound":
					if !targetRef(p.v, false) {
						fail("%s 引用不存在的 tag：%v", p.k, p.v)
					}
				case "outbounds":
					if typ == "selector" || typ == "urltest" {
						arr, ok := p.v.([]any)
						if !ok {
							fail("配置语义非法（引用/结构）")
						}
						for _, e := range arr {
							if !targetRef(e, true) {
								fail("selector/urltest 成员引用不存在：%v", e)
							}
						}
					}
				case "default":
					if typ == "selector" && !targetRef(p.v, false) {
						fail("%s 引用不存在的 tag：%v", p.k, p.v)
					}
				case "domain_resolver", "default_domain_resolver":
					if o, ok := p.v.(jObj); ok { // 对象形 {server: tag}
						srv, _ := o.get("server")
						if !tagRef(srv, dnsTags) {
							fail("DNS 规则 server 引用不存在：%v", srv)
						}
					} else if !tagRef(p.v, dnsTags) {
						fail("%s 引用不存在的 DNS server：%v", p.k, p.v)
					}
				case "default_http_client":
					if !tagRef(p.v, httpTags) {
						fail("default_http_client 引用不存在：%v", p.v)
					}
				case "rule_set":
					// 规则里的引用是字符串/字符串数组；route 顶层
					// 同名键是定义数组（对象条目），跳过不误查。
					switch rv := p.v.(type) {
					case string:
						if !ruleSetTags[rv] {
							fail("rule_set 引用不存在：%s", rv)
						}
					case []any:
						for _, e := range rv {
							if _, isDef := e.(jObj); isDef {
								continue
							}
							if !tagRef(e, ruleSetTags) {
								fail("rule_set 引用不存在：%v", e)
							}
						}
					default:
						fail("配置语义非法（引用/结构）")
					}
				case "inbound":
					switch rv := p.v.(type) {
					case string:
						if !inboundTags[rv] {
							fail("inbound 引用不存在：%s", rv)
						}
					case []any:
						for _, e := range rv {
							if !tagRef(e, inboundTags) {
								fail("inbound 引用不存在：%v", e)
							}
						}
					}
				}
				if !walk(p.v) {
					fail("配置语义非法（引用/结构）")
				}
			}
		case []any:
			for _, e := range t {
				if !walk(e) {
					fail("配置语义非法（引用/结构）")
				}
			}
		}
		return true
	}
	if !walk(obj) {
		fail("配置语义非法（引用/结构）")
	}
	return ""
}

// isNodeTagCandidate 模板 detour 指向待注入节点 tag 的形态
// （节点名-协议名，naive 为 -naive-http2/-naive-quic）。
func isNodeTagCandidate(s string) bool {
	if strings.HasSuffix(s, "-naive-http2") || strings.HasSuffix(s, "-naive-quic") {
		return true
	}
	for _, d := range protoDefs {
		if strings.HasSuffix(s, "-"+d.name) {
			return true
		}
	}
	return false
}

// 内嵌兜底模板：Maxrxf/client_template 原文（拉取失败时用；含 http_clients、无 block 出站，1.14 check 通过）。
const embeddedTemplate = `{
  "log": {"level": "error", "output": "box.log", "timestamp": true},
  "dns": {
    "servers": [
      {"type": "h3", "tag": "Remote", "detour": "Manual", "domain_resolver": "Hosts", "server": "cloudflare-dns.com"},
      {"type": "h3", "tag": "Local", "domain_resolver": "Hosts", "server": "dns.alidns.com"},
      {"type": "hosts", "tag": "Hosts", "predefined": {"dns.alidns.com": ["223.5.5.5", "223.6.6.6", "2400:3200::1", "2400:3200:baba::1"], "cloudflare-dns.com": ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"]}},
      {"type": "fakeip", "tag": "FakeIP", "inet4_range": "198.18.0.0/15", "inet6_range": "fc00::/18"}
    ],
    "rules": [
      {"clash_mode": "Global", "server": "Remote"},
      {"clash_mode": "Direct", "server": "Local"},
      {"query_type": ["HTTPS", "SVCB"], "action": "reject"},
      {"rule_set": ["category-ads-all", "openai@ads"], "action": "reject"},
      {"rule_set": "bilibili@!cn", "server": "FakeIP", "rewrite_ttl": 1},
      {"rule_set": "geolocation-cn", "server": "Local"},
      {"rule_set": "geolocation-!cn", "server": "Remote"},
      {"type": "logical", "mode": "and", "rules": [{"query_type": ["A", "AAAA"]}, {"rule_set": "geolocation-!cn", "invert": true}], "action": "evaluate", "server": "Remote", "timeout": "2s"},
      {"match_response": true, "rule_set": "geoip-cn", "server": "Local"},
      {"query_type": ["A", "AAAA"], "server": "FakeIP", "rewrite_ttl": 1}
    ],
    "strategy": "prefer_ipv6", "cache_capacity": 8192,
    "optimistic": {"enabled": true, "timeout": "3d"},
    "reverse_mapping": true, "client_subnet": "202.96.0.0/11"
  },
  "ntp": {"enabled": true, "server": "time.cloudflare.com", "server_port": 123},
  "http_clients": [{"tag": "Manual", "detour": "Manual"}],
  "inbounds": [
    {"type": "tun", "tag": "tun-in", "address": ["172.18.0.1/30", "fdfe:dcba:9876::1/126"], "auto_route": true, "strict_route": true, "platform": {"http_proxy": {"enabled": true, "server": "127.0.0.1", "server_port": 2080}}},
    {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}
  ],
  "outbounds": [
    {"type": "direct", "tag": "Direct"},
    "<OUTBOUND_REPLACE>",
    {"type": "selector", "tag": "Manual", "outbounds": ["Direct", "Automatic", "<NODE_REPLACE>"], "default": "Automatic"},
    {"type": "urltest", "tag": "Automatic", "outbounds": ["<NODE_REPLACE>"], "url": "http://www.gstatic.com/generate_204", "interval": "5m0s", "tolerance": 50},
    {"type": "selector", "tag": "Bilibili@!cn", "outbounds": ["Manual", "<NODE_REPLACE>"]},
    {"type": "selector", "tag": "Microsoft", "outbounds": ["Manual", "Direct", "<NODE_REPLACE>"]},
    {"type": "selector", "tag": "Google", "outbounds": ["Manual", "<NODE_REPLACE>"]},
    {"type": "selector", "tag": "Telegram", "outbounds": ["Manual", "<NODE_REPLACE>"]},
    {"type": "selector", "tag": "ChatGPT", "outbounds": ["Manual", "<NODE_REPLACE>"]}
  ],
  "route": {
    "rules": [
      {"clash_mode": "Global", "outbound": "Manual"},
      {"clash_mode": "Direct", "outbound": "Direct"},
      {"ip_is_private": true, "outbound": "Direct"},
      {"type": "logical", "mode": "or", "rules": [{"domain_suffix": "mtalk.google.com"}, {"rule_set": ["geoip-telegram", "geoip-cn"]}], "invert": true, "action": "sniff"},
      {"type": "logical", "mode": "or", "rules": [{"port": 53}, {"protocol": "dns"}], "action": "hijack-dns"},
      {"protocol": "bittorrent", "outbound": "Direct"},
      {"type": "logical", "mode": "or", "rules": [{"port": 853}, {"network": "udp", "port": 443}, {"protocol": "stun"}], "action": "reject", "no_drop": true},
      {"rule_set": "bilibili@!cn", "outbound": "Bilibili@!cn"},
      {"rule_set": ["geolocation-cn", "microsoft@cn", "google@cn", "private", "cn"], "outbound": "Direct"},
      {"rule_set": "microsoft", "outbound": "Microsoft"},
      {"rule_set": "google", "outbound": "Google"},
      {"rule_set": "telegram", "outbound": "Telegram"},
      {"rule_set": "openai", "outbound": "ChatGPT"},
      {"inbound": "mixed-in", "action": "resolve"},
      {"type": "logical", "mode": "and", "rules": [{"rule_set": "geoip-cn"}, {"rule_set": "geolocation-!cn", "invert": true}], "outbound": "Direct"},
      {"rule_set": "geoip-telegram", "outbound": "Telegram"}
    ],
    "rule_set": [
      {"type": "remote", "tag": ["category-ads-all", "geolocation-!cn", "geolocation-cn", "bilibili@!cn", "microsoft@cn", "openai@ads", "google@cn", "microsoft", "telegram", "private", "google", "openai", "cn"], "format": "binary", "url": "https://raw.githubusercontent.com/nekolsd/sing-geosite/rule-set/{tag}.srs"},
      {"type": "remote", "tag": "geoip-telegram", "format": "binary", "url": "https://raw.githubusercontent.com/nekolsd/geoip/release/srs/telegram.srs"},
      {"type": "remote", "tag": "geoip-cn", "format": "binary", "url": "https://raw.githubusercontent.com/nekolsd/geoip/release/srs/cn.srs"}
    ],
    "final": "Manual", "auto_detect_interface": true,
    "default_http_client": "Manual", "default_domain_resolver": "Local"
  },
  "experimental": {"cache_file": {"enabled": true, "store_fakeip": true, "store_dns": true}}
}
`

// mergeClientConfig：把各协议出站片段按选中顺序注入模板占位符（等价旧 jq 注入）。
// 片段为数组（naive 双出站）时展开；分组 outbounds 里的 <NODE_REPLACE> 换节点 tag 列表。
func (g *genOut) mergeClientConfig() error {
	var nodes []any
	var tags []any
	for _, pr := range g.p.Protocols {
		if !pr.Enabled {
			continue
		}
		for _, f := range g.outbounds[pr.Name] { // ws 未开 Argo 时无出站，跳过
			nodes = append(nodes, f)
			if o, ok := f.(jObj); ok {
				if tag, ok := o.get("tag"); ok {
					tags = append(tags, tag)
				}
			}
		}
	}
	if len(nodes) == 0 {
		return fmt.Errorf("没有可注入的客户端出站")
	}
	tplData, err := os.ReadFile(g.p.TemplateFile)
	if err != nil {
		return err
	}
	obj := parseValidTemplate(tplData)
	if obj == nil {
		return fmt.Errorf("客户端模板非法（占位符丢失或结构非法）")
	}
	for i, pair := range obj {
		if pair.k != "outbounds" {
			continue
		}
		arr, ok := pair.v.([]any)
		if !ok {
			return fmt.Errorf("客户端模板 outbounds 不是数组")
		}
		var merged []any
		for _, e := range arr {
			if s, ok := e.(string); ok && s == "<OUTBOUND_REPLACE>" {
				merged = append(merged, nodes...)
				continue
			}
			if o, ok := e.(jObj); ok {
				for j, p2 := range o {
					if p2.k != "outbounds" {
						continue
					}
					sub, ok := p2.v.([]any)
					if !ok {
						continue
					}
					var newSub []any
					for _, se := range sub {
						if s, ok := se.(string); ok && s == "<NODE_REPLACE>" {
							newSub = append(newSub, tags...)
						} else {
							newSub = append(newSub, se)
						}
					}
					o[j].v = newSub
				}
				merged = append(merged, o)
				continue
			}
			merged = append(merged, e)
		}
		obj[i].v = merged
	}
	outs, _ := obj.get("outbounds")
	if arr, ok := outs.([]any); !ok || len(arr) == 0 {
		return fmt.Errorf("合并后 outbounds 为空")
	}
	// 合并后精确复检：模板 tag 与注入节点同名、detour 指向
	// 不存在的节点 tag 都在此拦下，不分发启动即 FATAL 的配置。
	if reason := lintConfigSemantics(obj, false); reason != "" {
		return fmt.Errorf("客户端配置语义 lint 失败：%s", reason)
	}
	return writeFileAtomicSys(filepath.Join(g.dir, "sing-box.json"), marshalOrdered(obj), 0o600)
}

// assembleServerConfig：inbound 片段合并为服务端 config.json（等价旧 jq -s 组装）

// 有序 JSON：解析保留键序，输出 jq 风格（2 空格缩进、UTF-8 原样），
// 供模板注入与服务端 config 组装，产物与旧 bash+jq 版逐字节等价。

type jPair struct {
	k string
	v any
}
type jObj []jPair

// maxJSONDepth 递归深度上限：配置/模板正常深度远小于此，
// 防恶意/损坏的深嵌套 JSON 把递归解析/输出打爆栈。
const maxJSONDepth = 128

func parseOrdered(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := parseValueDepth(dec, 0)
	if err != nil {
		return nil, err
	}
	// 尾部须为 EOF：dec.More() 在顶层遇 ']'/'}' 返回 false，
	// 会吞掉尾随闭合符（"0]" 被接受为 0），故用 Token 查 EOF。
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("JSON 尾部多余内容")
	}
	return v, nil
}

func parseValueDepth(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, fmt.Errorf("JSON 嵌套超过 %d 层，拒绝解析", maxJSONDepth)
	}
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch tok := t.(type) {
	case json.Delim:
		switch tok {
		case '{':
			obj := jObj{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := kt.(string)
				if !ok {
					return nil, fmt.Errorf("JSON 对象键不是字符串：%v", kt)
				}
				// 重复键拒绝：sing-box 解析取后值、jObj.get 取先值，
				// 模板写重复键会让 lint 看的与客户端跑的不是一份。
				for _, p := range obj {
					if p.k == key {
						return nil, fmt.Errorf("JSON 对象重复键 %q", key)
					}
				}
				val, err := parseValueDepth(dec, depth+1)
				if err != nil {
					return nil, err
				}
				obj = append(obj, jPair{key, val})
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return obj, nil
		case '[':
			arr := []any{}
			for dec.More() {
				val, err := parseValueDepth(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return arr, nil
		}
		return nil, fmt.Errorf("意外分隔符 %v", tok)
	default:
		return t, nil // string / json.Number / bool / nil
	}
}

func (o jObj) get(key string) (any, bool) {
	for _, p := range o {
		if p.k == key {
			return p.v, true
		}
	}
	return nil, false
}

// jq 风格字符串转义：只转 " \ 与控制字符，非 ASCII 原样输出
func writeJSONString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

func writeOrdered(b *strings.Builder, v any, depth int) {
	if depth > maxJSONDepth {
		// 正常输入经 parseOrdered 已限深、toOrdered 构造深度有限；
		// 这里只是防栈溢出的最后防线，超深子树写 null 不再递归。
		b.WriteString("null")
		return
	}
	ind := strings.Repeat("  ", depth)
	ind1 := strings.Repeat("  ", depth+1)
	switch t := v.(type) {
	case jObj:
		for i := range t { // 构造侧重复键 fail-loud，不产出 lint/客户端不一致的 JSON
			for j := i + 1; j < len(t); j++ {
				if t[i].k == t[j].k {
					panic(fmt.Sprintf("marshalOrdered: 对象重复键 %q", t[i].k))
				}
			}
		}
		if len(t) == 0 {
			b.WriteString("{}")
			return
		}
		b.WriteString("{\n")
		for i, p := range t {
			b.WriteString(ind1)
			writeJSONString(b, p.k)
			b.WriteString(": ")
			writeOrdered(b, p.v, depth+1)
			if i < len(t)-1 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
		}
		b.WriteString(ind + "}")
	case []any:
		if len(t) == 0 {
			b.WriteString("[]")
			return
		}
		b.WriteString("[\n")
		for i, e := range t {
			b.WriteString(ind1)
			writeOrdered(b, e, depth+1)
			if i < len(t)-1 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
		}
		b.WriteString(ind + "]")
	case string:
		writeJSONString(b, t)
	case json.Number:
		// jq 会规范化数字（1e2 -> 100）；整数原样、其余按 float 最短表示
		if _, err := strconv.ParseInt(string(t), 10, 64); err == nil {
			b.WriteString(string(t))
		} else if f, err := t.Float64(); err == nil {
			b.WriteString(strconv.FormatFloat(f, 'g', -1, 64))
		} else {
			b.WriteString(string(t))
		}
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case nil:
		b.WriteString("null")
	case int:
		b.WriteString(strconv.Itoa(t))
	case int64:
		b.WriteString(strconv.FormatInt(t, 10))
	case float64:
		b.WriteString(strconv.FormatFloat(t, 'g', -1, 64))
	default:
		// 未知形态 fail-loud：旧 json.Marshal 静默降级会绕过
		// 语义 lint（lint 看的与客户端跑的不是一份）。
		panic(fmt.Sprintf("marshalOrdered: 未知类型 %T", v))
	}
}

func marshalOrdered(v any) []byte {
	var b strings.Builder
	writeOrdered(&b, v, 0)
	b.WriteByte('\n')
	return []byte(b.String())
}

// toOrdered 把内存构造的 map/切片转有序 JSON（map 键排序，与旧
// json.Marshal 落盘再 parseOrdered 的键序一致，产物逐字节不变）。
func toOrdered(v any) any { return toOrderedDepth(v, 0) }

func toOrderedDepth(v any, depth int) any {
	if depth > maxJSONDepth {
		return nil
	}
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		obj := make(jObj, 0, len(t))
		for _, k := range keys {
			obj = append(obj, jPair{k, toOrderedDepth(t[k], depth+1)})
		}
		return obj
	case []any:
		arr := make([]any, len(t))
		for i, e := range t {
			arr[i] = toOrderedDepth(e, depth+1)
		}
		return arr
	case []string:
		arr := make([]any, len(t))
		for i, e := range t {
			arr[i] = e
		}
		return arr
	case string, bool, nil, int, int64, float64, json.Number, jObj:
		return v
	default:
		panic(fmt.Sprintf("toOrdered: 未知类型 %T", v))
	}
}
