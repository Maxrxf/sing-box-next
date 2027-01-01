package main

// 安装/更新流程编排：doInstall 全流程与 sing-box 版本更新。

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func (a *app) doInstall() {
	a.checkRoot()
	if a.argo == "" {
		a.argo = "true"
	}
	a.trimTokenFields()
	a.detectOS()
	a.detectArch()
	a.installDeps()
	version := a.getLatestStable()
	a.infof("安装 sing-box 最新稳定版 v%s", version)
	if !a.installSingbox(version) {
		a.errf("sing-box v%s 安装失败，已中止（现有配置未改动）", version)
		a.fixf("检查网络/磁盘空间后重跑 install")
		os.Exit(1)
	}
	a.setupSystemd()
	a.optimizeSystem()
	needGen := false
	if _, err := os.Stat(a.configFile()); err != nil {
		needGen = true
	}
	if a.forceConfig || a.argo == "true" || a.nodeManual || a.nodeForceAuto {
		needGen = true
	}
	if a.stats == "true" {
		if data, err := os.ReadFile(a.configFile()); err != nil || !strings.Contains(string(data), `"clash_api"`) {
			needGen = true
		}
	}
	// 下载/安装都成功、马上要生成或沿用配置时才清旧 Argo 残留，
	// 中途失败不误删正在跑的固定隧道凭据文件
	a.clearStaleArgoFiles()
	if needGen {
		a.generateConfig()
	} else {
		a.infof("已保留现有配置 %s（想重建可用 generate-config）", a.configFile())
		if err := runCmd(a.binPath, "check", "-c", a.configFile()); err != nil {
			os.Exit(1)
		}
		a.ensureSubscribeToken()
		a.resolveAgentMode()
		a.detectArgoType(strOr(a.protocols, defaultProtocols()))
	}
	a.startService()
	a.setupArgo()
	a.setupStatsService()
	a.installSbShortcut()
	a.logf("完成！客户端信息：%s/sub/subscription-info.txt（之后用 sb 进菜单，sb -n 看节点与订阅链接）", a.configDir)
	if a.argo == "true" && a.argoAuth == "" {
		a.println("Argo 临时隧道已默认开启（ws 与订阅靠它对外，域名重启会变、自动刷新）；不想开：重跑 install --argo false，或 sb -a 停、sb -d 关。")
	} else if a.argo != "true" {
		a.println("Argo 已关闭（沿用你的设置）；想开：sb -d 选 Argo，或重跑 install --argo true。")
	}
	if a.isAlpine() {
		fmt.Fprint(a.out, a.alpineNote())
	}
	a.showNodes()
}

func (a *app) doUpdate() int {
	a.checkRoot()
	a.detectOS()
	a.detectArch()
	stable := a.getLatestStable()
	latest := a.getLatestAny()
	if latest == "" {
		latest = stable
	}
	installed := a.installedVersion()
	updated := false
	if installed != "" && installed == latest {
		a.logf("sing-box 已是最新版 v%s，无需更新", installed)
	} else if installed != "" && versionCompare(installed, latest) >= 0 {
		a.logf("当前 sing-box v%s 不低于最新版 v%s，无需更新", installed, latest)
	} else {
		var bak string
		if data, err := os.ReadFile(a.binPath); err == nil {
			if f, err := os.CreateTemp("", "sing-box-bak-*"); err == nil {
				f.Write(data)
				f.Close()
				bak = f.Name()
			}
		}
		restoreBak := func(msg string) {
			if bak != "" {
				if data, err := os.ReadFile(bak); err == nil && len(data) > 0 {
					writeFileAtomicSys(a.binPath, data, 0o755)
					a.warnf(msg, strOr(installed, "未知"))
				}
				os.Remove(bak)
			}
		}
		kind := "稳定版"
		if strings.Contains(latest, "-") {
			kind = "预发布版"
		}
		a.infof("尝试更新 sing-box 到最新%s v%s（当前 %s，最新稳定版 v%s）", kind, latest, strOr(installed, "未安装"), stable)
		if a.installSingbox(latest) {
			updated = true
			a.logf("sing-box 已更新到 v%s", a.installedVersion())
		} else if latest != stable {
			a.warnf("更新到 v%s 失败（下载/安装/验证任一步），自动回退最新稳定版 v%s", latest, stable)
			if a.installSingbox(stable) {
				updated = true
				a.logf("已回退到 sing-box 稳定版 v%s", a.installedVersion())
			} else {
				restoreBak("回退稳定版也失败，已恢复更新前的二进制 v%s")
				a.errf("sing-box 更新失败且回退失败")
				a.fixf("检查网络后重跑 sb -v；仍失败可重跑 install 修复二进制")
				return 1
			}
		} else {
			restoreBak("已恢复更新前的二进制 v%s")
			a.errf("sing-box 更新到 v%s 失败", latest)
			a.fixf("检查网络后重跑 sb -v")
			return 1
		}
		if bak != "" {
			os.Remove(bak)
		}
	}
	if !updated {
		a.installSbShortcut()
		return 0 // 无新版不重启服务，临时隧道域名不白变
	}
	cmdOK("systemctl", "daemon-reload")
	a.startService()
	if _, err := os.Stat(filepath.Join(a.configDir, "conf/last-args.conf")); err == nil {
		a.loadLastArgs()
		a.ensureSubscribeToken()
		a.resolveAgentMode()
		a.detectArgoType(strOr(a.protocols, defaultProtocols()))
		a.setupArgo()
		a.setupStatsService()
		if a.stats == "true" {
			if data, err := os.ReadFile(a.configFile()); err != nil || !strings.Contains(string(data), `"clash_api"`) {
				a.warnf("当前配置还没有流量统计段，重跑一次 generate-config 即可开启（凭证不变）")
			}
		}
	}
	a.installSbShortcut()
	return 0
}

// uninstallSvcs 卸载要停的服务：openrc key 与 systemd unit 同表
// （含旧版遗留名），两条路径共用同一验死逻辑。
