# sing-box-next

sing-box 七协议安装脚本 v7.3（GPL-3.0）。

只保留七个协议（共用一个 UUID）：xtls-reality（Vision）、hysteria2（gecko 混淆）、tuic、vless-ws-tls（CDN/Argo）、anytls-reality、naive、snell。

架构：90 行 bash 引导层 + Go 二进制 sb-agent（amd64/arm64，零第三方依赖，静态编译）。引导层只负责找/下载 agent 并 exec，菜单、向导、生成、下载、防火墙、卸载与常驻守护全在 agent 内。`sb` 为指向 agent 的软链。

## 特性

- 交互：主菜单（状态行一览）、`-l` 极速安装、自定义向导（固定隧道引导）、`sb -n/-d/-r/-s/-a/-t/-v/-u` 快捷指令；sb -d 分组显示，sb -n 订阅置顶；输入连续错误 5 次退出
- CF443 系默认端口布局，NAT port-map（共用内网端口共用外网端口）
- 节点名默认 IP 国旗 emoji + 主机名（手动只改主机名部分）
- 配置即状态：协议/端口/凭证从 config.json 反推，last-args 只存最小状态
- 完整客户端配置：外部订阅模板（默认 Maxrxf/client_template）+ 出站注入
- 订阅经 Argo 隧道单入口 `/<token>/sub`，UA 自动分格式（sing-box 得 JSON，Throne 等得 base64，`?format=txt|sing-box` 覆盖）；按 Host 动态订阅可选（默认关）
- Argo 三模式：临时隧道（ws+订阅共用，默认开）、固定 Json（共用固定域名，推荐）、固定 Token（订阅固定、ws 临时）
- 本地流量统计（跨重启累计、按协议拆分）、Hy2 Realm 可选、日志轮转、隧道健康自愈（临时域名 NXDOMAIN 自动换域名）
- Alpine 强制 OpenRC，systemd 亦支持
- 配置校验前置：生成后 sing-box check，失败自动回滚；配置备份只留最近 1 个
- 卸载完全清除，sysctl/防火墙按安装记录零误伤恢复，重装全新凭证
- 二进制统一下载：GitHub 直连失败自动走镜像 fallback，原子落位

## 安装

一行安装（agent 自动从本仓库下载对应架构）：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Maxrxf/sing-box-next/main/sing-box-install-optimized.sh) -l
```

或克隆仓库后运行：

```bash
bash sing-box-install-optimized.sh        # 主菜单
bash sing-box-install-optimized.sh -l     # 极速安装全协议
bash sing-box-install-optimized.sh setup  # 自定义向导
```

## 目录结构

```
/etc/sing-box/
├── cloudflared / sb-agent + 隐藏状态文件
├── conf/  config.json client-template.json last-args.conf config.json.bak.*
├── sub/   subscription.b64 subscription.txt sing-box.json subscription-info.txt
├── cert/  cert.pem cert_200.pem key.pem
└── log/   sing-box.log argo.log agent.log
```

## sb-agent

源码在 `sb-agent/`，零第三方依赖，静态编译：

```bash
cd sb-agent && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o sb-agent .
```

常驻守护职责：订阅 HTTP 与 UA 分发、ws/订阅分流、临时域名 watcher、隧道健康自愈、流量采样、日志轮转。实测内存约 5MB。

## License

GPL-3.0，见 [LICENSE](LICENSE)。
