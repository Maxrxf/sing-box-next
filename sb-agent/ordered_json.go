package main

// 有序 JSON：解析保留键序，输出 jq 风格（2 空格缩进、UTF-8 原样），
// 供模板注入与服务端 config 组装，产物与旧 bash+jq 版逐字节等价。

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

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
	if dec.More() {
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
	default:
		raw, _ := json.Marshal(t)
		b.Write(raw)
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
		sort.Strings(keys)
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
	default:
		return v
	}
}
