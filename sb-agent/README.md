# sb-agent

sing-box 安装脚本的 Go 本体（v7.41，sb-agent v2.0.37）：菜单/向导/参数解析/下载/
防火墙/sysctl/服务注册/卸载/配置生成/常驻守护全部在此。bash 脚本只剩引导层
（探测架构、找或下载 agent、exec 传参）；sb 快捷指令直接指向本二进制
（无参数进菜单，-n/-d/-r/-s/-a/-t/-v/-u/-l 与旧 sb 一致；守护模式由服务定义
以 --config-dir 等标志启动）。

- 订阅 HTTP：分流端口 18080 服务 /<token>/sub 单入口
  （UA 自动分格式，?format=txt|sing-box 覆盖；token 读 .subscribe-token；
  按 Host 动态渲染默认关，--dynamic-sub 开启后 Host 非 trycloudflare
  临时域名时直连节点地址换成 Host，ws 链接不变，--server-ip 告知服务器 IP）。
- 分流：18080 为隧道源站，ws path 反代 127.0.0.1:18081（含 WS 升级），
  订阅路径内部处理，其余 404。临时模式 ws 与订阅共用临时域名；Token 模式
  订阅走固定域名（面板 ingress 指 18080）、ws 另起临时隧道指 18080。
- watcher：轮询 cloudflared metrics /quicktunnel，ws 临时域名变化刷新
  sub/subscription.txt / subscription-info.txt / sing-box.json 并重算 b64。
- stats：读 clash_api /connections 聚合，状态 .stats-state.json（格式与旧版一致）；
  --once / --reset 供 sb -t 调用。

构建（静态二进制，发布由 GitHub Actions 工作流 .github/workflows/release.yml
在 tag v* 时自动完成）：
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -tags nethttpomithttp2 -gcflags='std=-l' -gcflags='sb-agent=-l' -gcflags='internal/runtime/maps=' -gcflags='net/http=' -gcflags='crypto/tls=' -gcflags='bytes=' -gcflags='strings=' -gcflags='sync=' -gcflags='encoding/json=' -ldflags='-s -w -buildid=' -o sb-agent-linux-amd64 .
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -tags nethttpomithttp2 -gcflags='std=-l' -gcflags='sb-agent=-l' -gcflags='internal/runtime/maps=' -gcflags='net/http=' -gcflags='crypto/tls=' -gcflags='bytes=' -gcflags='strings=' -gcflags='sync=' -gcflags='encoding/json=' -ldflags='-s -w -buildid=' -o sb-agent-linux-arm64 .

引导层获取二进制顺序：--agent-bin/SB_AGENT_BIN > 脚本同目录 sb-agent-linux-<arch>、
sb-agent > /etc/sing-box/sb-agent > PATH > --agent-url 下载（支持 {arch} 占位符，
GitHub 直连失败试镜像 SB_GH_MIRROR；armv7/armv6 无官方二进制，本地没有直接提示
--agent-bin，不下载不存在的资产）。默认下载源为 GitHub Release
（releases/latest/download/sb-agent-linux-{arch}，二进制不存仓库）；
VERSION/SHA256SUMS 为同 release assets，按同目录约定推导。下载先验
SHA256SUMS 哈希再执行，取不到校验和 fail-closed 拒绝。sing-box/cloudflared
下载验上游 release digest，agent 自动更新（sb update-agent / 守护
--auto-update）同验 SHA256SUMS。无二进制且下载失败时报错并给获取方式。
- WARP 出站默认关（--warp true / sb -d 第 15 项）：agent 内置注册
  Cloudflare WARP 存 .warp.json（600，复用、可重新注册），注入 wireguard
  endpoint + SagerNet geosite 远程规则集（流媒体+AI，每日更新）分流，
  其余直连；无 warp-cli、无新进程，卸载随 /etc/sing-box 全清。
- sb -d 可连改多项、选 0 统一重生成一次；默认客户端模板缓存 24h
  内零网络复用；自签证书 Go 原生生成，不依赖 openssl。
- ws 只 Argo + CDN 优选（默认优选 openai.com，--cdn 可换、--cdn off 回隧道
  域名）；默认 SNI gateway.icloud.com。向导按协议跳无关步，sb -n 精简、
  --full 明细，报错附修复指引。
- Argo Token 经 .argo-token（600）TUNNEL_TOKEN 环境注入（systemd
  EnvironmentFile / OpenRC source），不进服务定义与命令行；OpenRC
  supervise-daemon respawn。naive cert_200 临期（<7 天）守护自动重签、
  同步订阅产物并重启 sing-box。
- 隧道自愈：每 60 秒查 .argo-domain 临时域名解析（系统解析器 + DoH 1.1.1.1
  复核），连续 2 次失败重启 cloudflared 换域名（脚本以
  --argo-restart-cmd 逗号分隔 argv 传入重启命令，Token 模式重启 ws 临时隧道 argo-ws）；
  冷却 5 分钟、连续 3 次停手，固定隧道与 metrics 无响应（手动停）不自愈。

- 协议选择输入只接受字母：a=全选 b=xtls-reality c=hysteria2
  d=anytls-reality e=tuic f=naive g=snell h=vless-ws-tls（如 --protocols bcdf）；
  默认端口 xtls/hy2 443、anytls/tuic 8443、naive 2053、snell 2083，
  ws Argo 回环占端口列表末位。存量 config 按协议名反推并归一化新序，
  端口与 PORT_MAP 按名迁移不变；
  全名/别名报错并提示字母对照。向导/菜单/文案仍展示全名+字母。
