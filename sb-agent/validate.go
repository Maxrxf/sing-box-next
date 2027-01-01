package main

// 入口字段校验：域名/IP/UUID/short_id/协议列表等，防注入与坏值落盘。

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"net"
	"regexp"
	"strings"
	"unicode"
)

// ---------- 入口字段校验 helpers ----------
func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) })
}

// validDomainName 严格域名：标签字母数字/连字符、不以连字符起止、含点、TLD 字母
func validDomainName(s string) bool {
	if s == "" || len(s) > 253 || hasControl(s) || strings.ContainsAny(s, " \t@#/?%_*:;\\") {
		return false
	}
	labels := strings.Split(strings.TrimSuffix(s, "."), ".")
	if len(labels) < 2 {
		return false
	}
	for i, lb := range labels {
		if lb == "" || len(lb) > 63 || lb[0] == '-' || lb[len(lb)-1] == '-' {
			return false
		}
		for _, ch := range lb {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
		if i == len(labels)-1 { // TLD 纯字母至少 2
			if len(lb) < 2 {
				return false
			}
			for _, ch := range lb {
				if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z') {
					return false
				}
			}
		}
	}
	return true
}

func validHostOrIP(s string) bool {
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if ip := net.ParseIP(s); ip != nil {
		return true
	}
	if strings.Contains(s, ":") {
		return false // 含冒号又不是合法 IP（端口应已拆出）
	}
	return validDomainName(s)
}

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func validUUID(s string) bool { return uuidRe.MatchString(s) }

// isReservedPort 本机保留口：agent 分流/ws 回源/ws metrics/统计 clash_api
func isReservedPort(n int) bool {
	return n == agentPort || n == argoOriginPort || n == metricsPortWS || n == statsPort
}

func validShortID(s string) bool {
	if s == "" || len(s) > 16 || len(s)%2 != 0 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// realityPubFromPriv 公钥恒由私钥 X25519 推导，不信任任何外部保存的公钥
func realityPubFromPriv(priv string) string {
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		raw, err := enc.DecodeString(priv)
		if err != nil || len(raw) != 32 {
			continue
		}
		k, err := ecdh.X25519().NewPrivateKey(raw)
		if err != nil {
			return ""
		}
		return base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes())
	}
	return ""
}

func validProtocolList(list string) bool {
	if list == "" {
		return false
	}
	seen := map[string]bool{}
	for _, p := range strings.Split(list, ",") {
		if !isSupported(p) || seen[p] {
			return false
		}
		seen[p] = true
	}
	return true
}

func sameProtoSet(a, b string) bool {
	as, bs := strings.Split(a, ","), strings.Split(b, ",")
	if len(as) != len(bs) {
		return false
	}
	set := map[string]bool{}
	for _, p := range as {
		set[p] = true
	}
	for _, p := range bs {
		if !set[p] {
			return false
		}
	}
	return true
}

func removeProto(list, name string) string {
	var out []string
	for _, p := range strings.Split(list, ",") {
		if p != name {
			out = append(out, p)
		}
	}
	return strings.Join(out, ",")
}
