package main

// 客户端配置：外部模板拉取校验、内嵌兜底模板、outbound 注入合并。

import (
	"fmt"
	"os"
	"path/filepath"
)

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
	return obj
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
	return writeFileAtomicSys(filepath.Join(g.dir, "sing-box.json"), marshalOrdered(obj), 0o600)
}

// assembleServerConfig：inbound 片段合并为服务端 config.json（等价旧 jq -s 组装）
