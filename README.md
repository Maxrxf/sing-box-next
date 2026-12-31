# sing-box-next

sing-box 七协议安装脚本，基于 [fscarmen/sing-box](https://github.com/fscarmen/sing-box) 的 sing-box.sh 修改（GPL-3.0）。

只保留七个协议（共用一个 UUID）：xtls-reality（Vision）、hysteria2（gecko 混淆）、tuic、vless-ws-tls（CDN/Argo）、anytls-reality、naive、snell。

## 特性

- fscarmen 式交互：主菜单、`-l` 极速安装、自定义向导、`sb` 快捷指令
- CF443 系默认端口布局，NAT port-map（共用内网端口共用外网端口）
- 节点名默认 IP 国旗 emoji + 主机名
- 完整客户端配置：外部订阅模板（默认 Maxrxf/client_template）+ 出站注入
- 订阅经 Argo 隧道单入口 `/<token>/sub`，UA 自动分格式（sing-box 得 JSON，Throne 等得 base64，`?format=txt|sing-box` 覆盖）
- Argo 三模式：临时隧道（ws+订阅共用）、固定 Json（共用固定域名）、固定 Token（订阅固定、ws 临时）
- 本地流量统计、Hy2 Realm 可选、日志轮转、隧道健康自愈（临时域名 NXDOMAIN 自动换域名）
- Alpine 强制 OpenRC，systemd 亦支持
- 配置校验前置：生成后 sing-box check，失败自动回滚
- 卸载完全清除，sysctl/防火墙按安装记录零误伤恢复
- Go 守护进程 sb-agent：订阅/分流/watcher/统计/日志轮转/自愈单进程

## 安装

脚本与 sb-agent 二进制需同目录（或 `--agent-bin` / `--agent-url` 指定）：

```bash
chmod +x sing-box-install-optimized.sh sb-agent-linux-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
bash sing-box-install-optimized.sh        # 主菜单
bash sing-box-install-optimized.sh -l     # 极速安装全协议
```

## 目录结构

```
/etc/sing-box/
├── cloudflared / sb-agent / sb.sh + 隐藏状态文件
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

## License

GPL-3.0，衍生自 fscarmen/sing-box。
