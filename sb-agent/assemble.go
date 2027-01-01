package main

// 产物组装：服务端 config.json、节点信息文本、订阅 extras 写出。

import (
	"encoding/base64"
	"fmt"
	"path/filepath"
	"strings"
)

func (g *genOut) assembleServerConfig() error {
	inbounds := g.inbounds
	root := jObj{
		{"log", jObj{{"level", "warn"}, {"timestamp", true}}},
		// ntp：Reality 防重放靠时间，无系统 NTP 的小鸡也准；只校 sing-box
		// 内部时钟不写系统，走 direct 不经 warp
		{"ntp", jObj{
			{"enabled", true},
			{"server", "time.apple.com"},
			{"server_port", 123},
			{"interval", "30m0s"},
			{"detour", "direct"},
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
