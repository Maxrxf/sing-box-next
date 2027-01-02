# sing-box-next

sing-box 七协议安装脚本 v7.48（GPL-3.0）。

只保留七个协议（共用一个 UUID）：xtls-reality（Vision）、hysteria2（gecko 混淆）、anytls-reality（padding_scheme 新装随机温和方案、存量复用）、tuic、naive、snell、vless-ws-tls（只 Argo + CDN 优选地址，默认优选 openai.com，SNI/Host 为隧道域名；优选失效把连接地址改回隧道域名，sb -d 第 4 项可换优选或关闭）。

协议选择只接受字母（全名/别名不解析）：a=全选 b=xtls-reality c=hysteria2 d=anytls-reality e=tuic f=naive g=snell h=vless-ws-tls，如 `--protocols bcdf`。

架构：90 行 bash 引导层 + Go 二进制 sb-agent（amd64/arm64，零第三方依赖，静态编译）。引导层只负责找/下载 agent 并 exec，菜单、向导、生成、下载、防火墙、卸载与常驻守护全在 agent 内。`sb` 为指向 agent 的软链。

## 特性

- 交互：主菜单（状态行一览）、`-l` 极速安装、自定义向导（固定隧道引导，按所选协议跳过无关步）、`sb -n/-d/-r/-s/-a/-t/-v/-u` 快捷指令；sb -d 分组显示、可连改多项选 0 统一重生成一次，sb -n 订阅置顶精简显示（`sb -n --full` 明细）；输入连续错误 5 次退出；主要报错附修复指引，危险操作明示影响；install/generate-config 未知参数直接报错退出
- 默认 SNI gateway.icloud.com（`--sni` 或 sb -d 第 2 项可改）；agent 自动更新：`sb update-agent` 手动更新，守护周期检查默认关（sb -d 第 14 项或 `--auto-update true` 开启，每 24h 检查）；WARP 出站默认关（`--warp true` 或 sb -d 第 15 项开启，agent 内置注册存 .warp.json，流媒体+AI 远程 geosite 规则集分流走 WARP、其余直连，规则集每日自动更新）
- CF443 系默认端口布局：xtls 443/TCP、hy2 443/UDP、anytls 8443/TCP、tuic 8443/UDP、naive 2053、snell 2083，ws 走 Argo 回环（端口列表末尾占位）；NAT port-map（共用内网端口共用外网端口）
- 节点名默认 IP 国旗 emoji + 主机名（手动只改主机名部分）
- 配置即状态：协议/端口/凭证从 config.json 反推，last-args 只存最小状态
- 完整客户端配置：外部订阅模板（默认 Maxrxf/client_template，缓存 24h 内零网络复用）+ 出站注入；自签证书 Go 原生生成（CN+SAN），不依赖 openssl
- 订阅经 Argo 隧道单入口 `/<token>/sub`，UA 自动分格式（sing-box 得 JSON，Throne 等得 base64，`?format=txt|sing-box` 覆盖）；按 Host 动态订阅可选（默认关）
- Argo 三模式：临时隧道（ws+订阅共用，默认开）、固定 Json（共用固定域名，推荐）、固定 Token（订阅固定、ws 临时）
- 本地流量统计（跨重启累计、按协议拆分）、Hy2 Realm 可选、日志轮转、隧道健康自愈（临时域名 NXDOMAIN 自动换域名）
- Alpine 强制 OpenRC，systemd 亦支持
- 配置校验前置：生成后 sing-box check，失败自动回滚；配置备份只留最近 1 个
- 卸载完全清除，sysctl/防火墙按安装记录零误伤恢复，重装全新凭证
- 二进制统一下载：GitHub 直连失败自动走镜像 fallback，原子落位；下载先验 SHA256（agent 验同 Release 的 SHA256SUMS asset，sing-box/cloudflared 验上游 release digest，取不到校验和即失败（fail-closed，不执行未验证二进制）），镜像只作传输不作信任源；单文件下载上限 64MB
- Argo Token 经 600 环境文件 TUNNEL_TOKEN 注入，不进服务定义与进程命令行；OpenRC 服务 supervise-daemon 崩溃自动拉起；naive 200 天证书临期守护自动重签并同步订阅；日志文件 600

## 安装

一行安装（agent 自动从 GitHub Release 下载对应架构，二进制不存仓库）：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Maxrxf/sing-box-next/main/sing-box-install-optimized.sh) -l
```

或克隆仓库后运行：

```bash
bash sing-box-install-optimized.sh        # 主菜单
bash sing-box-install-optimized.sh -l     # 极速安装全协议
bash sing-box-install-optimized.sh setup  # 自定义向导
bash sing-box-install-optimized.sh install --protocols bcdf  # 非交互选协议（只接受字母）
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
cd sb-agent && CGO_ENABLED=0 go build -trimpath -tags nethttpomithttp2 -gcflags='std=-l' -gcflags='sb-agent=-l' -gcflags='internal/runtime/maps=' -gcflags='net/http=' -gcflags='crypto/tls=' -gcflags='bytes=' -gcflags='strings=' -gcflags='sync=' -gcflags='encoding/json=' -ldflags="-s -w -buildid=" -o sb-agent .
```

发布：二进制由 GitHub Actions 工作流（`.github/workflows/release.yml`）构建，
不存仓库。
然后 `git tag vX.Y && git push origin vX.Y`，工作流核对 tag 与源码
scriptVersion 一致后双架构静态构建，生成 VERSION/SHA256SUMS 并上传
Release assets。

常驻守护职责：订阅 HTTP 与 UA 分发、ws/订阅分流、临时域名 watcher、隧道健康自愈、流量采样、日志轮转。实测内存约 5MB。

## License

GPL-3.0，见 [LICENSE](LICENSE)。
