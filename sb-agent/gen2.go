package main

// gen 阶段 4 扩展：模板注入（client-template 占位符替换）、subscription-info
// 全文组装、服务端 config.json 组装、subscription.b64。bash 只落盘。
// 模板拉取/缓存/来源判定仍在 bash（下载暂留），备好的模板路径经 params 传入。

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// genInfo：subscription-info 全文组装所需的 bash 侧状态
type genInfo struct {
	ConfigDir         string `json:"config_dir"`
	PortsLabel        string `json:"ports_label"`
	TemplateSource    string `json:"template_source"`
	ArgoTunnelEnabled bool   `json:"argo_tunnel_enabled"`
	ArgoDomain        string `json:"argo_domain"`
	StatsEnabled      bool   `json:"stats_enabled"`
	StatsPort         int    `json:"stats_port"`
	SubscribeFiles    bool   `json:"subscribe_files"`
	PortMap           string `json:"port_map"`
	SubscribeEnabled  bool   `json:"subscribe_enabled"`
	SubscribeToken    string `json:"subscribe_token"`
	DynamicSub        bool   `json:"dynamic_sub"`
	ArgoFlag          bool   `json:"argo_flag"`
	SubscribeArgo     bool   `json:"subscribe_argo"`
	AgentPort         int    `json:"agent_port"`
	AlpineNote        string `json:"alpine_note"`
}

// validateTemplateData：合法 JSON 对象且含两个占位符才算可用模板（等价旧 jq 校验）
func validateTemplateData(data []byte) bool {
	v, err := parseOrdered(data)
	if err != nil {
		return false
	}
	obj, ok := v.(jObj)
	if !ok {
		return false
	}
	outs, ok := obj.get("outbounds")
	if !ok {
		return false
	}
	arr, ok := outs.([]any)
	if !ok {
		return false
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
	return hasOutbound && hasNode
}

func runValidateTemplate(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("validate-template 需要一个文件参数")
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	if !validateTemplateData(data) {
		return fmt.Errorf("模板非法：需为 JSON 对象，outbounds 含 <OUTBOUND_REPLACE> 且分组含 <NODE_REPLACE>")
	}
	return nil
}

// 内嵌等价模板兜底（dns/tun+mixed/分组/分流骨架，自有编写）
const embeddedTemplate = `{
  "log": {"level": "warn", "timestamp": true},
  "experimental": {
    "cache_file": {"enabled": true, "store_fakeip": true, "store_dns": true},
    "clash_api": {"external_controller": "127.0.0.1:9090", "external_ui": "ui", "default_mode": "rule"}
  },
  "dns": {
    "servers": [
      {"type": "tls", "tag": "google", "detour": "auto", "server": "8.8.8.8"},
      {"type": "https", "tag": "local", "server": "223.5.5.5"},
      {"type": "fakeip", "tag": "fakeip", "inet4_range": "198.18.0.0/15"}
    ],
    "rules": [
      {"clash_mode": "Direct", "action": "route", "server": "local"},
      {"clash_mode": "Global", "action": "route", "server": "google"},
      {"query_type": ["AAAA"], "action": "reject"},
      {"rule_set": "geosite-cn", "action": "route", "server": "local"},
      {"query_type": ["A"], "action": "route", "server": "fakeip"}
    ],
    "strategy": "prefer_ipv4"
  },
  "inbounds": [
    {"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"], "auto_route": true, "strict_route": true,
     "platform": {"http_proxy": {"enabled": true, "server": "127.0.0.1", "server_port": 7890}}},
    {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890}
  ],
  "outbounds": [
    "<OUTBOUND_REPLACE>",
    {"type": "urltest", "tag": "auto", "outbounds": ["<NODE_REPLACE>"],
     "url": "http://www.gstatic.com/generate_204", "interval": "5m0s", "tolerance": 50},
    {"type": "selector", "tag": "proxy", "outbounds": ["auto", "direct", "<NODE_REPLACE>"]},
    {"type": "direct", "tag": "direct"},
    {"type": "block", "tag": "block"}
  ],
  "route": {
    "rules": [
      {"action": "sniff"},
      {"clash_mode": "Direct", "outbound": "direct"},
      {"clash_mode": "Global", "outbound": "proxy"},
      {"protocol": "dns", "action": "hijack-dns"},
      {"rule_set": ["geosite-cn", "geoip-cn"], "outbound": "direct"},
      {"ip_is_private": true, "outbound": "direct"}
    ],
    "rule_set": [
      {"type": "remote", "tag": "geosite-cn", "url": "https://testingcf.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs", "update_interval": "24h0m0s"},
      {"type": "remote", "tag": "geoip-cn", "url": "https://testingcf.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs", "update_interval": "24h0m0s"}
    ],
    "final": "auto",
    "auto_detect_interface": true,
    "default_domain_resolver": "local"
  }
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
		data, err := os.ReadFile(filepath.Join(g.dir, "outbound-"+pr.Name+".json"))
		if err != nil {
			continue // ws 无 CDN/Argo 时无出站片段，与旧版一致跳过
		}
		v, err := parseOrdered(data)
		if err != nil {
			return fmt.Errorf("出站片段 %s 解析失败: %w", pr.Name, err)
		}
		var frags []any
		if arr, ok := v.([]any); ok {
			frags = arr
		} else {
			frags = []any{v}
		}
		for _, f := range frags {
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
	tpl, err := parseOrdered(tplData)
	if err != nil {
		return fmt.Errorf("客户端模板解析失败: %w", err)
	}
	obj, ok := tpl.(jObj)
	if !ok {
		return fmt.Errorf("客户端模板不是 JSON 对象")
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
	return os.WriteFile(filepath.Join(g.dir, "sing-box.json"), marshalOrdered(obj), 0o600)
}

// assembleServerConfig：inbound 片段合并为服务端 config.json（等价旧 jq -s 组装）
func (g *genOut) assembleServerConfig() error {
	var inbounds []any
	for i, pr := range g.p.Protocols {
		if !pr.Enabled {
			continue
		}
		data, err := os.ReadFile(filepath.Join(g.dir, fmt.Sprintf("inbound-%d.json", i)))
		if err != nil {
			return err
		}
		v, err := parseOrdered(data)
		if err != nil {
			return err
		}
		inbounds = append(inbounds, v)
	}
	root := jObj{
		{"log", jObj{{"level", "info"}, {"timestamp", true}}},
		{"inbounds", inbounds},
		{"outbounds", []any{jObj{{"type", "direct"}, {"tag", "direct"}}}},
	}
	if g.p.StatsEnabled {
		root = append(root, jPair{"experimental", jObj{
			{"clash_api", jObj{
				{"external_controller", fmt.Sprintf("127.0.0.1:%d", g.p.StatsPort)},
				{"secret", g.p.StatsSecret},
			}},
		}})
	}
	return os.WriteFile(filepath.Join(g.dir, "config.json"), marshalOrdered(root), 0o600)
}

// assembleInfo：subscription-info 全文（协议段 + 伪装一览 + 订阅链接 + 链接列表），
// 与旧 bash write_generated_outputs 拼接逐字等价
func (g *genOut) assembleInfo() string {
	p, in := g.p, g.p.Info
	var b strings.Builder
	b.WriteString(g.info.String())
	fmt.Fprintf(&b, "节点名：%s\n", p.NodeName)
	b.WriteString("  xtls-reality / anytls-reality：无本地伪装页，靠 Reality 握手转发到 SNI 站伪装\n")
	b.WriteString("  hysteria2：无伪装页，靠混淆沉默抗探测\n")
	b.WriteString("  vless-ws-tls：无伪装页，只走 CDN/Argo 藏源站 IP\n")
	b.WriteString("  naive：本身就是 HTTPS 形态，未认证请求不会暴露代理身份\n")
	b.WriteString("  tuic / snell：无，没有 HTTP 层，无法在自己端口上提供网页\n")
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
	if in.StatsEnabled {
		fmt.Fprintf(&b, "流量统计：开（sb -t 查看，sb -t reset 重置；本地 API 127.0.0.1:%d，纯本地不上报）\n", in.StatsPort)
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
			fmt.Fprintf(&b, "  注：Token 模式订阅走固定域名，Cloudflare 面板 ingress 需把固定域名 %s 路由指向 http://127.0.0.1:%d（sb-agent 分流口）；ws 走独立临时隧道，域名重启会变，守护自动刷新 ws 链接，客户端靠固定订阅链接更新即可\n", in.ArgoDomain, in.AgentPort)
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
	b.WriteString(strings.Join(g.links, "\n") + "\n")
	return b.String()
}

// writeGenExtras：links/info/config/b64/client 产物（runGen 尾部调用）
func (g *genOut) writeGenExtras() error {
	linksText := strings.Join(g.links, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(g.dir, "links.txt"), []byte(linksText), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(g.dir, "subscription.b64"),
		[]byte(base64.StdEncoding.EncodeToString([]byte(linksText))), 0o600); err != nil {
		return err
	}
	if err := g.assembleServerConfig(); err != nil {
		return err
	}
	info := g.info.String()
	if g.p.Info != nil {
		info = g.assembleInfo()
	}
	if err := os.WriteFile(filepath.Join(g.dir, "info.txt"), []byte(info), 0o600); err != nil {
		return err
	}
	if g.p.TemplateFile != "" {
		// 模板注入失败不拖垮服务端生成：写 client-error.txt 标记，bash 按旧语义处理
		// （自定义模板报错退出、默认模板 warn 保留旧 sing-box.json）
		if err := g.mergeClientConfig(); err != nil {
			return os.WriteFile(filepath.Join(g.dir, "client-error.txt"), []byte(err.Error()+"\n"), 0o600)
		}
	}
	return nil
}
