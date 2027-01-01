package main

// 交互输入：读行、带校验与错误计数上限的提问、常用校验器。

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

func (a *app) readLine(prompt string) (string, bool) {
	if prompt != "" {
		fmt.Fprint(a.errOut, prompt)
	}
	line, err := a.in.ReadString('\n')
	line = strings.TrimRight(line, "\r\n")
	if err != nil && line == "" {
		return "", false
	}
	return line, true
}

var inputVal string

// noteInputError 记录一次交互输入错误；连续达 5 次退出。msg 为空用默认提示。
func (a *app) noteInputError(msg string) {
	a.inputErrs++
	if a.inputErrs >= 5 {
		a.errf("输入错误达 5 次，脚本退出")
		os.Exit(1)
	}
	if msg == "" {
		msg = "输入有误，请重新输入"
	}
	a.printf("%s（剩余 %d 次）\n", msg, 5-a.inputErrs)
}

func (a *app) askInput(prompt, def string, validator func(string) bool) bool {
	for {
		v, ok := a.readLine(prompt)
		if !ok {
			return false
		}
		if v == "" {
			v = def
		}
		inputVal = v
		if validator == nil || validator(v) {
			a.inputErrs = 0
			return true
		}
		a.noteInputError("")
	}
}

func vPort(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}
func vNonempty(s string) bool { return s != "" }

var (
	argoTokenRe = regexp.MustCompile(`^[A-Za-z0-9+/=._-]{120,250}$`)
)

func vYN(s string) bool     { return len(s) == 1 && strings.ContainsRune("YyNn", rune(s[0])) }
func vDomain(s string) bool { return validDomainName(s) }
func vObfs(s string) bool   { return s == "gecko" || s == "salamander" || s == "none" }
func vChoice(max byte) func(string) bool {
	return func(s string) bool { return len(s) == 1 && s[0] >= '0' && s[0] <= max }
}
func v12(s string) bool  { return vChoice('2')(s) && s != "0" }
func v123(s string) bool { return vChoice('3')(s) && s != "0" }
func vArgoJSON(s string) bool {
	return strings.Contains(s, `"TunnelSecret"`) && strings.Contains(s, `"TunnelID"`)
}

// isArgoJSONAuth 当前 argoAuth 是否 Json 固定隧道凭据（统一判定，与
// vArgoJSON 同标准：含带引号的 "TunnelSecret" 与 "TunnelID"；Token 里
// 恰含 TunnelSecret 子串不再误判为 Json）。
func (a *app) isArgoJSONAuth() bool { return vArgoJSON(a.argoAuth) }

func vArgoToken(s string) bool { return argoTokenRe.MatchString(s) }
