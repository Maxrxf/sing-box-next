#!/usr/bin/env bash
# sing-box 安装脚本 v6.39 —— 基于 fscarmen/sing-box 的 sing-box.sh 修改，只保留七个协议
# v6.39 第一性原理优化阶段2：配置即状态——协议/端口/UUID/SNI/Reality 私钥/
#   Hy2 obfs/带宽/Realm/统计开关从 conf/config.json 反推，不再双写 last-args；
#   last-args 只剩不可反推项（port-map/节点名/CDN/Argo/订阅开关/模板/agent-url/
#   hopping/server-ip），旧文件兼容读取一次、生成后自动瘦身。
# v6.38 第一性原理优化阶段1：二进制统一 download_binary（sing-box tar/deb/rpm、
#   cloudflared、sb-agent 共用：curl --retry 3 --max-time、临时文件校验后原子落位、
#   失败清理不落坏文件；GitHub 直连失败自动试镜像前缀，默认 https://gh-proxy.com/，
#   SB_GH_MIRROR 可覆盖、设空/none/off 禁用）；ensure_layout 只留平铺→分类一代迁移
#   （删 v6.20 中间态 conf/client.json、sub/64、sub/sub 等）；已删功能残留清理合并为
#   cleanup_legacy 一张清单（旧订阅/统计/watcher/argo-subscribe 服务与脚本）。
# v6.37 wizard/sb -d 固定隧道引导：Argo 三选一 Json（推荐）/Token/临时
#   （兜底）+ 关闭，选固定引导输域名与凭据并校验格式；-l 仍临时隧道。
# v6.36 动态订阅改默认关闭（照 fscarmen 可选开关）：--dynamic-sub true /
#   sb -d 第 13 项开启，last-args 持久化，agent --dynamic-sub 标志控制渲染。
# v6.35 按 Host 动态订阅：sb-agent 渲染 /<token>/sub 时，请求 Host 非
#   trycloudflare 临时域名则直连节点地址替换为 Host（域名/IPv4/IPv6 入口得
#   对应节点地址，ws Argo 链接不变，snell base64 内地址同步替换，
#   sing-box.json 只换 server 等于当前服务器 IP 的出站）；脚本注册 agent
#   时传 --server-ip（当前服务器 IP，参数记忆同步持久化探测值）。
# v6.33 Token 固定隧道改订阅固定、ws 临时：订阅走固定域名（Cloudflare 面板
#   ingress 需把固定域名路由指向 127.0.0.1:18080 agent 分流口），ws 另起
#   trycloudflare 临时隧道（argo-ws 服务），watcher 回填 ws 链接、健康自愈
#   针对 ws 临时域名重启 argo-ws。Json/临时隧道模式不变。旧 argo-subscribe
#   订阅临时隧道服务迁移清理。
# v6.32 隧道健康自愈：sb-agent 每 60 秒查临时域名 DNS 解析（系统解析器+
#   DoH 1.1.1.1 复核），连续 2 次失败判定坏域名（quick tunnel 偶发
#   NXDOMAIN），重启 cloudflared 换新域名（watcher 自动回填订阅链接）；
#   两次自愈间隔至少 5 分钟、连续 3 次失败停手记日志，新域名解析正常
#   计数清零。固定隧道不自愈；metrics 无响应（sb -a 手动停）不自愈。
#   重启命令注册 agent 服务时传入（OpenRC rc-service sing-box-argo[-subscribe]
#   restart / systemd systemctl restart argo[-subscribe]，逗号分隔 argv）。
# v6.31 配置校验前置：conf/config.json 写出后、重启 sing-box 前 sing-box check，
#   失败自动回滚最新备份（无备份保留旧服务运行）、不重启并报校验输出；
#   sub/sing-box.json 同样校验，失败只 warn 不阻断服务端。
# v6.30 结构层优化：删除 python 回退多服务（subscribe-server/stats-sampler/
#   bash watcher/双隧道），sb-agent 为订阅/统计/Argo 分流必需组件，缺失报错并
#   给获取方式（同目录放置/--agent-bin/--agent-url）；域名刷新合并为
#   query/apply/fetch/refresh 一套；OpenRC/systemd 服务定义模板化
#   （register_service/write_systemd_unit）。旧多服务残留迁移清理保留。
# v6.29 日志轮转：sb-agent 周期检查 log/ 三日志，超 5MB copytruncate
#   保留尾部 1MB，不重启服务。
# v6.27 订阅入口改 /<token>/sub：UA 分发与 ?format=txt|sing-box 覆盖挂此路径，
#   /<token>、/<token>/ 与其余子路径 404。
# v6.25 删订阅显式路径：只保留 /<token>/ 与 /<token> 单入口 UA 分发 +
#   ?format=txt|sing-box 覆盖兜底，/<token>/sub、/<token>/sing-box 404。
# v6.24 订阅 UA 自动分格式：/<token>/ 按 UA 分发（sing-box 客户端得 JSON，
#   Throne/浏览器/未知得 base64），?format=txt|sing-box 手动覆盖优先。
# v6.23 订阅路由改短：/<token>/（base64）、/<token>/sub（明文）、/<token>/sing-box。
# v6.21 目录定稿：conf/（config/模板/last-args/备份）sub/（subscription.b64/.txt/
#   sing-box.json/subscription-info.txt）cert/ log/，隐藏状态与二进制留根；迁移兼容平铺与 v6.20。
# v6.20 目录分类：/etc/sing-box 下 conf/（config/client/last-args/备份）
#   sub/（64=base64 订阅、sub=明文订阅）cert/（证书私钥）log/（日志），
#   隐藏状态文件与 cloudflared/sb-agent/sb.sh 留根；旧平铺结构自动迁移。
# v6.19 临时域名状态文件统一为 .argo-domain：删旧 .argo-temp-domain/.argo-subscribe-temp-domain，
#   Token 模式订阅临时域名与临时隧道模式共用（不可能同时存在；ws 固定域名走
#   ARGO_DOMAIN 不读此文件），生成时迁移清理旧文件。
# v6.18 安装状态记录 $CONFIG_DIR/.install-state（600）：首次优化/放行前记录
#   sysctl 6 项与防火墙放行的原始状态，卸载只恢复脚本新增项，零误伤；
#   无记录的旧安装卸载保守处理（不删 sysctl/防火墙，warn 提示手动核对）。
# v6.17 卸载全恢复：sysctl 优化项删除重载、协议端口防火墙放行删除、
#   systemd limits drop-in 删除。
# v6.16 卸载完全清除：rm -rf 配置目录（配置/凭证/参数/证书/cloudflared/
#   sb-agent 全删），重装为全新凭证，不再保留配置。
# v6.15 Go 守护进程 sb-agent：单进程替代 python 订阅服务/流量统计采样/临时域名
#   watcher/独立订阅隧道。临时隧道只起一个 cloudflared 指 agent 分流端口 18080，
#   ws path 反代 18081、订阅路径内部处理，ws 与订阅共用同一临时域名；Json 固定
#   隧道 ingress 收敛到 18080；Token 模式面板 ingress 不可控，订阅仍独立临时隧道。
#   服务压到 3 个（sing-box/cloudflared/sb-agent，Token 模式多一条订阅隧道）。
#   二进制获取：--agent-bin/SB_AGENT_BIN > 脚本同目录 sb-agent-linux-<arch>/sb-agent
#   > /etc/sing-box/sb-agent > PATH > --agent-url 下载（{arch} 占位符）；
#   无二进制时订阅/统计/Argo 分流不可用（v6.30 起报错，无回退）。源码在 sb-agent/（Go）。
# v6.14 Alpine 强制 OpenRC（仿 fscarmen）：缺 openrc 包 apk 安装，未启动强行拉起，
#   仍失败报错退出；删除手动 nohup 回退层（旧 run-*.sh/*.pid 迁移清理保留）。
# v6.13 Alpine OpenRC 服务层：服务注册 /etc/init.d/sing-box* 并开机自启，
#   sb -s/-a 走 rc-service，迁移时停旧手动进程、删 run-*.sh/*.pid 防双跑。卸载清 OpenRC 服务。
# v6.12 配置备份只保留最近 1 个，生成时自动清理旧备份。
# v6.11 节点名国旗固定：NODE_NAME 只存主机名部分，手动改名只覆盖主机名，
#   国旗每次按 IP 国家拼；旧存的整名自动剥国旗。临时域名抓取支持 z1 等子域。
# v6.10 hy2/tuic 分享链接带 pinSHA256 证书公钥锁定、去掉 insecure
#   （sing-box.json 出站此前已用 certificate_public_key_sha256）。
# v6.9 默认客户端模板换 Maxrxf/client_template（缓存记录来源 URL，来源变了
#   拉取失败也不用旧缓存）；port-map 按内网端口去重（共用内网端口的协议共用
#   外网端口，旧逐协议填法自动纠正+warn，ws 走 Argo 不占映射位）；snell
#   确认 UDP over TCP（入站只听 TCP，链接 udp=1 为客户端中继开关，保留）。
# v6.8 Alpine 手动启动修复 + Argo 默认开启：
#   Alpine（无 systemd）生成完整 run-*.sh（sing-box/Argo/订阅隧道/订阅服务/临时域名
#   守护/流量统计，nohup+pid+日志、重复执行不重复拉起），安装/改参数后自动拉起，
#   sb -s / sb -a 按 pid 真正启停，主菜单按 pid 显示状态，卸载停进程清 pid/日志/run
#   脚本；可选开机自启说明（/etc/local.d + rc-update add local）在安装输出/client-info。
#   Argo 默认开启临时隧道（所有安装路径：菜单/setup 向导/install，ws 与订阅随之可用）；
#   --argo false / --no-argo / 向导选关 / sb -d 关可关，sb -a 可停。参数记忆里明确关过
#   的不擅自重开，已配固定隧道（Json/Token）的沿用不被临时隧道覆盖。
# v6.7 Hy2 Realm 打洞可选（默认关）：无公网入口/NAT 机器经 realm 会合服务打洞直连。
#   --hy2-realm true 开（默认公共 realm https://realm.hy2.io + token public，仿 fscarmen；
#   --hy2-realm-url/--hy2-realm-token/--hy2-realm-id/--hy2-realm-stun 可换自建），setup 向导与
#   sb -d 第 12 项可开关；realm_id 默认用 UUID 并持久化。与端口跳跃互斥（同开报错）。
#   客户端走 sing-box.json 出站 realm 字段；普通分享链接不带 realm，client-info 写明手动配置。
# v6.6 本地流量统计：服务端 config 加 experimental.clash_api（只听 127.0.0.1:19090，
#   独立随机 secret），本地采样守护每 5 秒聚合总量与按协议流量，跨 sing-box 重启累计；
#   sb -t 查看、sb -t reset 重置，--stats false / sb -d 可关。纯本地，不向任何第三方上报。
# v6.5 订阅经 Argo 隧道对外访问：本地订阅服务只听 127.0.0.1:18082（独立随机
#   token 路径），临时/Token 模式走独立临时隧道、Json 模式同域名路径路由；
#   公网不开端口、不用 nginx。--subscribe-argo true|false 开关，sb -d 可重置 token。
# v6.4 仿 fscarmen 生成完整客户端配置：外部订阅模板（默认 Maxrxf/client_template
#   的 sing-box 模板，拉取后缓存，失败用缓存/内嵌等价模板兜底）+ 脚本生成的
#   七协议出站注入占位符，产物 /etc/sing-box/sub/sing-box.json（600 权限，含凭据）；
#   --client-template <URL|本地路径> 可换模板，sb -d 可改模板来源。
#   sing-box 版本：安装默认装最新稳定版（只认 x.y.z 正式版）；更新（sb -v）
#   尝试最新版（含 alpha/beta 等预发布），失败自动回退最新稳定版。
# v6.3 节点名默认仿 fscarmen：公网 IP 国旗 emoji + 主机名（如 🇺🇸 myhost），
#   --node-name / 向导 / sb -d 可手动指定，sb -d 输入 - 或 auto 恢复自动；
#   探测不到国家时只用主机名。旧默认名 sing-box 升级后自动换新名。
# v6.2 端口默认且只用 CF443系（snell 2053），可 --ports 手动逐个指定；
#   旧版已装机器的端口自动沿用不悄悄变更，sb -d 可恢复默认或手动改。
# v6.0 在 fscarmen/sing-box sing-box.sh v1.3.34 (2026.12.26) 基础上修改：
#   保留其主菜单、极速安装 -l、自定义向导、sb 快捷指令、改参数、增删协议、Argo/CDN 框架；
#   协议只保留下面七个，其余协议与伪装站、动态订阅、运行上报、远程拉取脚本等
#   功能全部删除；七协议配置、端口布局、参数记忆沿用 v5.1 已验证的配置。
#   本脚本为 GPL-3.0 衍生作品，出处：https://github.com/fscarmen/sing-box
# v5.1 修复 sing-box 二进制装错/装坏时报「配置验证失败」：musl 系统改下 -musl 包，
#   deb/rpm 装完同步到 /usr/local/bin 并验证可执行，残留的坏二进制会被覆盖修复。
# v5.0 交互改版：无参数进主菜单、极速安装（-l）、自定义安装分步向导、sb 快捷指令
#   （sb -n 节点 / -d 改参数 / -r 增删协议 / -s 启停服务 / -a 启停 Argo / -v 更新 / -u 卸载）；
#   7 个协议与协议配置、原有子命令和命令行参数全部保留。
#
# 协议（字母 a=全选，顺序即端口列表对齐顺序）：
#   b xtls-reality    TCP      VLESS + Reality，flow 只留 xtls-rprx-vision
#   c hysteria2       UDP      Hy2，obfs 默认 gecko（--hy2-obfs salamander|none 可换；混淆开时无伪装页）
#                              gecko 需客户端 sing-box >=1.14 或 Mihomo >=1.19.34
#   d tuic            UDP      TUIC v5，BBR，zero_rtt_handshake=false
#   e vless-ws-tls    TCP      VLESS + WS + TLS，只走 CDN 优选或 Argo 隧道，无直连
#   f anytls-reality  TCP      AnyTLS + Reality（与 xtls 共用一对 Reality 密钥）
#   g naive           TCP+UDP  NaiveProxy，200 天自签证书 cert_200.pem，到期重跑 generate-config 刷新
#   h snell           TCP+UDP  Snell v6，psk=UUID
# 7 个协议共用一个 UUID 凭证；short_id 各自随机。
#
# 用法：
#   bash sing-box-install-optimized.sh            主菜单（极速/自定义安装、节点、改参数、增删协议…）
#   bash sing-box-install-optimized.sh -l         极速安装：全选 7 协议 + CF443系端口 + Argo 临时隧道，零提问
#   bash sing-box-install-optimized.sh setup      自定义安装（分步向导，回车走默认值）
#   bash sing-box-install-optimized.sh install    非交互安装（可加 --protocols b,c,d --ports 443,443,... 等参数）
#   安装后可用 sb 快捷指令：sb（菜单）sb -n（节点）sb -d（改参数）sb -r（增删协议）
#                           sb -s（启停 sing-box）sb -a（启停 Argo）sb -t（流量统计）sb -v（更新）sb -u（卸载）
#   bash sing-box-install-optimized.sh generate-config  只重生成配置并重启服务
#   bash sing-box-install-optimized.sh port-map         NAT/LXC 端口映射交互工具
#   bash sing-box-install-optimized.sh update | uninstall | status
#   bash sing-box-install-optimized.sh --cdn-list       CDN 优选候选列表
#
# 端口默认 CF443系，按协议特性分配：xtls 443/TCP、hy2 443/UDP、tuic 8443/UDP、
#   anytls 8443/TCP（与 tuic UDP 同号不冲突）、ws 2096/TCP（CDN 同端口回源）、
#   naive 2083/TCP+UDP、snell 2053/TCP（UDP over TCP，2087 空置）。
#   手动指定用 --ports 逐个给（与选中协议顺序对齐，空位=该协议用默认端口）；
#   --port-map 给 NAT 外网映射端口（与选中协议顺序对齐；服务商按内网端口
#   映射，共用内网端口的协议共用外网端口，旧填法自动纠正，ws 不占位）。
# CDN 优选（--cdn 序号|域名|IP[:端口] --vless-domain 域名）：域名需在 Cloudflare 开橙色云朵、
#   SSL 模式 Full，并设 Origin Rule 回源到 VLESS-WS 对外端口；只影响 WS 链接，服务端入站不变。
# Argo：默认开启临时隧道（所有安装路径；域名重启会变，守护自动刷新链接），
#   --argo false / --no-argo 关闭；固定隧道 --argo --argo-domain 域名 --argo-auth <Json|Token>。
#   已配固定隧道或明确关过的机器重跑沿用原设置。ARGO_AUTH 是密钥，别外传。
# 订阅对外访问走 Argo 隧道（默认随 Argo 开，--subscribe-argo false 可关）：本地订阅
#   服务只听 127.0.0.1:18082，路径 /<独立随机token>/sub 按 UA 自动分格式
#   （sing-box 得 JSON、Throne/浏览器/未知得 base64，?format=txt|sing-box
#   手动覆盖兜底，/<token>、/<token>/ 与其余子路径 404）；临时模式订阅与 ws
#   共用临时域名，Json/Token 固定隧道订阅走固定域名（Token 的 ws 另走临时
#   隧道，面板 ingress 需指 18080）。链接含全部凭据，勿外传；
#   sb -d 可开关订阅服务、重置 token（旧链接立即失效）。Argo 关时无外部订阅链接。
# 节点名：默认「IP 国旗 emoji + 主机名」（仿 fscarmen），生成后存入参数记忆保持稳定；
#   手动指定用 --node-name <名字>（或向导/sb -d 输入），sb -d 输入 - 或 auto 恢复自动。
# 客户端完整配置：每次生成同时产出 /etc/sing-box/sub/sing-box.json（外部模板 + 出站注入，
#   模板占位符 <OUTBOUND_REPLACE>/<NODE_REPLACE> 与 fscarmen 一致）；默认模板
#   https://raw.githubusercontent.com/Maxrxf/client_template/main/sing-box
#   （出处 Maxrxf/client_template，该仓库未声明许可证，故运行时拉取并缓存到
#   client-template.json，不内嵌其原文；拉取失败用缓存，再失败用内嵌等价模板）。
#   自定义模板：--client-template <URL|本地路径>，或 sb -d 改；显式模板失败会报错
#   并保留旧 sing-box.json，服务端配置不受影响（在写服务端配置前先校验模板）。
# 流量统计（默认开，--stats false 可关）：clash_api 只听 127.0.0.1:19090 + 独立随机
#   secret（存参数记忆，不进订阅/链接）；sb-agent 每 5 秒读
#   /connections 聚合总量与按协议（入站 tag）流量，累计跨 sing-box 重启保留，
#   sb -t 查看、sb -t reset 重置基线。纯本地统计，绝不向第三方上报。
# 参数记忆：生成成功后参数存 /etc/sing-box/conf/last-args.conf（600 权限），下次自动沿用，--fresh 忽略；
#   改设置用 sb -d，或重跑 generate-config 带改动项，凭证沿用上次的。
# 适用：Debian / Ubuntu / CentOS / RHEL / Fedora / Alpine / Arch（Alpine 强制 OpenRC，
#   用 /etc/init.d/sing-box* 服务并开机自启，sb -s / sb -a 启停）。
# 出处：基于 fscarmen/sing-box https://github.com/fscarmen/sing-box 修改（GPL-3.0），只保留七协议
set -euo pipefail

# ================= 1. 常量与默认值 =================
REPO="SagerNet/sing-box"
CONFIG_DIR="${CONFIG_DIR:-/etc/sing-box}"
SYSCTL_CONF="${SYSCTL_CONF:-/etc/sysctl.conf}"
CONFIG_FILE="$CONFIG_DIR/conf/config.json"
BIN_PATH="/usr/local/bin/sing-box"
SERVICE_NAME="sing-box"
LOG_FILE="/var/log/sing-box-install.log"
FALLBACK_VERSION="1.14.11"                        # 版本探测全失败时的兜底版本
SCRIPT_VERSION="v6.39"
FSCARMEN_BASE="v1.3.34 (2026.12.26)"  # 底本 fscarmen/sing-box sing-box.sh 版本
SB_PATH="${SB_PATH:-/usr/bin/sb}"                  # sb 快捷指令位置（指向 $CONFIG_DIR/sb.sh）

# 以下为可调参数的默认值，来源优先级：命令行 > last-args 记忆 > 环境变量 > 这里
SUBSCRIBE="${SUBSCRIBE:-true}"                    # 是否生成订阅文件 true | false
SUBSCRIBE_ARGO="${SUBSCRIBE_ARGO:-true}"          # 订阅经 Argo 对外访问，默认随 Argo 开启而开
DYNAMIC_SUB="${DYNAMIC_SUB:-false}"               # 按 Host 动态订阅 true|false，默认关（--dynamic-sub true / sb -d 开）
SUBSCRIBE_TOKEN="${SUBSCRIBE_TOKEN:-}"            # 订阅路径独立随机令牌，空=生成时随机生成并落盘
SUBSCRIBE_PORT=18082                              # 本地订阅服务端口（只听 127.0.0.1，经 Argo 暴露）
ARGO_METRICS_PORT_WS=18083                        # ws 临时隧道 cloudflared metrics 端口（取域名用，只听本机）
STATS="${STATS:-true}"                            # 本地流量统计 true | false（clash_api + 采样守护）
STATS_SECRET="${STATS_SECRET:-}"                  # clash_api secret，空=生成时随机生成并落盘（勿外传）
STATS_PORT=19090                                  # clash_api 监听端口（只听 127.0.0.1）
HY2_OBFS="${HY2_OBFS:-gecko}"                     # gecko | salamander | none
HY2_HOPPING="${HY2_HOPPING:-}"                    # Hy2 端口跳跃范围，如 50000:51000，空=不启用
HY2_UP="${HY2_UP:-}"                              # Hy2 服务端发送上限 Mbps，空=不限（Brutal 由客户端申报）
HY2_DOWN="${HY2_DOWN:-}"
HY2_REALM="${HY2_REALM:-false}"                   # Hy2 Realm 打洞 true|false，默认关
HY2_REALM_URL="${HY2_REALM_URL:-https://realm.hy2.io}"  # realm 会合服务 URL（默认公共服务，可换自建）
HY2_REALM_TOKEN="${HY2_REALM_TOKEN:-public}"      # realm token（公共服务为 public，自建按服务端配置）
HY2_REALM_ID="${HY2_REALM_ID:-}"                  # realm slot ID，空=用 UUID，持久化不随重跑变化
HY2_REALM_STUN="${HY2_REALM_STUN:-turn.cloudflare.com:3478,stun.nextcloud.com:3478,stun.sip.us:3478,global.stun.twilio.com:3478}"                          # Hy2 服务端接收上限 Mbps，空=不限
PORTS="${PORTS:-}"                                # 手动端口列表（与选中协议顺序对齐，空位=默认 CF 端口）；空=全默认
PORT_MAP="${PORT_MAP:-}"                          # NAT 外网映射端口列表，与选中协议顺序对齐
VLESS_HOST_DOMAIN="${VLESS_HOST_DOMAIN:-}"        # vless-ws-tls 的域名，留空用 SNI
CDN="${CDN:-}"                                    # CDN 优选地址，留空=不开；--cdn 1-11 / 域名 / IP[:端口]
CDN_PORT="${CDN_PORT:-443}"                       # CDN 优选端口，默认 443
ARGO="${ARGO:-true}"                              # Argo 隧道开关 true | false，默认开启（临时隧道）；--argo false / --no-argo 关。参数记忆里明确关过或配了固定隧道的沿用记忆，不擅自改；记忆里没写 ARGO 视为未表态，安装/生成时默认开
ARGO_DOMAIN="${ARGO_DOMAIN:-}"                    # 固定隧道域名（Json/Token 模式必填，临时隧道留空）
ARGO_AUTH="${ARGO_AUTH:-}"                        # Json 或 Token 认证（密钥，别写进日志/订阅）
CLOUDFLARED_BIN="$CONFIG_DIR/cloudflared"
ARGO_ORIGIN_PORT=18081                            # Argo 回源端口：VLESS-WS 本机纯 WS 监听端口
AGENT_PORT=18080                                  # sb-agent 分流端口（临时隧道唯一源站，ws/订阅按路径分流）
AGENT_BIN="${SB_AGENT_BIN:-}"                     # sb-agent 二进制路径（--agent-bin/SB_AGENT_BIN），空=自动探测
AGENT_URL="${SB_AGENT_URL:-https://raw.githubusercontent.com/Maxrxf/sing-box-next/main/sb-agent-linux-{arch}}"  # sb-agent 下载 URL（--agent-url 覆盖，支持 {arch} 占位符，- 禁用下载）
AGENT_MODE="false"                                # 本次是否启用 sb-agent（resolve_agent_mode 填）
AGENT_RESOLVED=0                                  # 是否已探测过 agent 二进制
# CDN 优选候选（与 fscarmen/sing-box 现行列表一致，11 个，顺序不变）
CDN_DOMAIN=("openai.com" "staticdelivery.nexusmods.com" "www.shopify.com" "cdn.204910.best" "xin.usfox.qzz.io" "saas.sin.fan" "nrt.xxxxxxxx.nyc.mn" "cf.877771.xyz" "nrtcfdns.zone.id" "cloudflare-ip.mofashi.ltd" "cfyx.aliyun.20237737.xyz")
SERVER_IP_OVERRIDE="${SERVER_IP:-}"
NODE_NAME="${NODE_NAME:-}"                          # 节点名，空=自动生成（国旗 emoji + 主机名）
NODE_NAME_MANUAL=0                                 # 1=本次显式手动指定（--node-name/向导/sb -d）
NODE_NAME_FORCE_AUTO=0                             # 1=强制重新自动生成（sb -d 输入 -/auto、极速安装）
NODE_NAME_LEGACY_DEFAULT=0                         # 1=旧参数记忆里是旧默认名 sing-box 或缺失，待迁移
CLIENT_TEMPLATE="${CLIENT_TEMPLATE:-}"             # 客户端模板来源，空=默认 Maxrxf 模板；可填 URL 或本地路径
DEFAULT_CLIENT_TEMPLATE_URL="https://raw.githubusercontent.com/Maxrxf/client_template/main/sing-box"
CLIENT_TEMPLATE_SOURCE=""                          # 本次实际用的模板来源说明（写进 client-info）

# 运行时状态（由 detect_os / detect_arch / parse_cdn 等填入，跨函数共享）
OS_ID=""                                          # 发行版 ID，如 debian
OS_LIKE=""                                        # ID_LIKE，如 debian / rhel fedora
ARCH=""                                           # amd64 | arm64 | armv7 | armv6
# PKG（deb|rpm|apk|arch|tar）由 detect_os 设置，此处不预初始化
CDN_HOST=""                                       # parse_cdn 解析出的 CDN 主机，空=未开 CDN

# 颜色
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'

# ================= 2. 日志与工具函数 =================
# 注意 stdout 纪律：返回值靠 stdout 捕获的函数（get_latest_stable_version、ensure_cert 等）
# 内部日志必须走 stderr，否则会污染捕获值。
log()  { echo -e "${GREEN}[$(date '+%H:%M:%S')] $*${NC}" | tee -a "$LOG_FILE"; }
info() { echo -e "${BLUE}[INFO] $*${NC}" | tee -a "$LOG_FILE"; }
warn() { echo -e "${YELLOW}[WARN] $*${NC}" | tee -a "$LOG_FILE"; }
err()  { echo -e "${RED}[ERROR] $*${NC}" | tee -a "$LOG_FILE" >&2; }

# 以下交互函数沿用 fscarmen/sing-box：彩色提示与 readline 行编辑输入
warning() { echo -e "\033[31m\033[01m$*\033[0m"; }
hint()    { echo -e "\033[33m\033[01m$*\033[0m"; }
INFO_PROMPT_HEAD=$'\001\033[32m\033[01m\002'
INFO_PROMPT_TAIL=$'\001\033[0m\002'
reading() {
    local prompt
    if [[ -t 0 ]]; then
        printf -v prompt '%b' "$1"
        read -er -p "$INFO_PROMPT_HEAD$prompt$INFO_PROMPT_TAIL" "$2"
    else
        read -rp "$1" "$2"
    fi
}

# join_by <分隔符> <元素...>：把参数用分隔符拼成一行输出（分隔符可多字符，如 ", "）
join_by() {
    local sep="$1" out="" x
    shift
    for x in "$@"; do out="${out:+$out$sep}$x"; done
    echo "$out"
}

# ---- 节点名（仿 fscarmen：IP 国旗 emoji + 主机名，可手动指定）----
# 国家代码转国旗：两个字母各映射到 regional indicator（U+1F1E6 起），纯 bash 拼 UTF-8
flag_emoji() {
    local cc="$1" i ch code
    for i in 0 1; do
        ch="${cc:i:1}"
        printf -v code '%d' "'$ch"
        # regional indicator = 0x1F1E6 + (字母 - 'A')，UTF-8 四字节 F0 9F 87 A6 起
        printf "\360\237\207\\$(printf '%03o' $((0xA6 + code - 65)))"
    done
}

# detect_country_code：结果放 COUNTRY_CODE（^[A-Z]{2}$），查不到为空。
# 多来源容错、每源短超时；只查国家代码，不发送任何凭据/配置，失败不阻塞安装。
COUNTRY_CODE=""
detect_country_code() {
    COUNTRY_CODE=""
    local out=""
    out=$(curl -fsSL --max-time 3 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null | grep -E '^loc=' | cut -d= -f2 || true)
    if [[ ! "$out" =~ ^[A-Z]{2}$ ]]; then
        out=$(curl -fsSL --max-time 3 "http://ip-api.com/json/?fields=countryCode" 2>/dev/null | grep -oE '"countryCode"[[:space:]]*:[[:space:]]*"[A-Z]{2}"' | grep -oE '[A-Z]{2}"$' | tr -d '"' || true)
    fi
    if [[ ! "$out" =~ ^[A-Z]{2}$ ]]; then
        out=$(curl -fsSL --max-time 3 https://ipinfo.io/country 2>/dev/null | tr -d '[:space:]' || true)
    fi
    if [[ ! "$out" =~ ^[A-Z]{2}$ ]]; then
        out=$(curl -fsSL --max-time 3 https://ifconfig.co/country-iso 2>/dev/null | tr -d '[:space:]' || true)
    fi
    [[ "$out" =~ ^[A-Z]{2}$ ]] && COUNTRY_CODE="$out"
    return 0
}

# auto_node_name：结果放 AUTO_NODE_NAME = 「国旗 主机名」；探测不到国家只用主机名并 warn
AUTO_NODE_NAME=""
auto_node_name() {
    local host
    host=$(hostname 2>/dev/null || uname -n 2>/dev/null || echo "")
    host="${host//[[:space:]]/}"
    [[ -z "$host" ]] && host="sing-box"
    detect_country_code
    if [[ -n "$COUNTRY_CODE" ]]; then
        AUTO_NODE_NAME="$(flag_emoji "$COUNTRY_CODE") $host"
    else
        warn "未能探测公网 IP 所在国家，节点名只用主机名：$host（可 --node-name 手动指定）"
        AUTO_NODE_NAME="$host"
    fi
}

# strip_flag_prefix：去掉名字开头的国旗 emoji（两个 regional indicator，UTF-8 各 4 字节）及随后空格。
# NODE_NAME 只存主机名部分，国旗每次生成时按 IP 国家固定拼在前面，手动改名只改主机名部分。
strip_flag_prefix() {
    local s="$1"
    if [[ "$s" == $'\360\237\207'* ]]; then
        s="${s:8}"
        s="${s# }"
    fi
    printf '%s' "$s"
}

# resolve_node_name：定本次生效节点名，结果放 node_name（国旗 + 主机名部分）与 node_name_enc。
# NODE_NAME 只存主机名部分（手动指定或自动主机名）；国旗固定按 IP 国家拼，不可改。
node_name_enc=""
resolve_node_name() {
    NODE_NAME="$(strip_flag_prefix "${NODE_NAME:-}")"
    if [[ "$NODE_NAME_FORCE_AUTO" == "1" || -z "$NODE_NAME" || "$NODE_NAME" == "sing-box" ]]; then
        local host
        host=$(hostname 2>/dev/null || uname -n 2>/dev/null || echo "")
        host="${host//[[:space:]]/}"
        [[ -z "$host" ]] && host="sing-box"
        NODE_NAME="$host"
        NODE_NAME_FORCE_AUTO=0; NODE_NAME_LEGACY_DEFAULT=0
    fi
    detect_country_code
    if [[ -n "$COUNTRY_CODE" ]]; then
        node_name="$(flag_emoji "$COUNTRY_CODE") $NODE_NAME"
    else
        warn "未能探测公网 IP 所在国家，节点名只用主机名部分：$NODE_NAME"
        node_name="$NODE_NAME"
    fi
    node_name_enc=$(url_encode_fragment "$node_name")
}

# url_encode_fragment：链接 # 后面的名字编码空格与特殊字符，emoji 等 UTF-8 原样保留
url_encode_fragment() {
    local s="$1" out="" i ch
    for ((i = 0; i < ${#s}; i++)); do
        ch="${s:i:1}"
        case "$ch" in
            ' ') out+="%20" ;;
            '#') out+="%23" ;;
            '&') out+="%26" ;;
            '?') out+="%3F" ;;
            '%') out+="%25" ;;
            '"') out+="%22" ;;
            '<') out+="%3C" ;;
            '>') out+="%3E" ;;
            '\\') out+="%5C" ;;
            '^') out+="%5E" ;;
            '`') out+="%60" ;;
            '{') out+="%7B" ;;
            '|') out+="%7C" ;;
            '}') out+="%7D" ;;
            *) out+="$ch" ;;
        esac
    done
    printf '%s' "$out"
}

# ================= 3. 协议元数据与选择解析 =================
# 7 个协议的唯一定义处：下面四个平行数组按下标对齐，顺序即端口列表对齐顺序。
# 向导、端口推算、配置生成、防火墙都从这里取，不再各处硬编码同一份列表。
PROTO_NAMES=(xtls-reality hysteria2 tuic vless-ws-tls anytls-reality naive snell)
PROTO_LETTERS=(b c d e f g h)                     # a=全选，字母连续编号 b-h
PROTO_TRANSPORTS=(tcp udp udp tcp tcp both tcp)  # 防火墙放行类型，both=TCP+UDP
PROTO_CF_PORTS=(443 443 8443 2096 8443 2083 2053) # CF443系默认端口（2087 空置）
DEFAULT_PROTOCOLS=$(join_by ',' "${PROTO_NAMES[@]}")

is_supported_protocol() {
    local p
    for p in "${PROTO_NAMES[@]}"; do [[ "$p" == "$1" ]] && return 0; done
    return 1
}

# protocol_index <协议名>：输出下标，不支持时返回 1
protocol_index() {
    local i
    for i in "${!PROTO_NAMES[@]}"; do
        if [[ "${PROTO_NAMES[i]}" == "$1" ]]; then echo "$i"; return 0; fi
    done
    return 1
}

protocol_transport() { local idx; idx=$(protocol_index "$1") || return 1; echo "${PROTO_TRANSPORTS[idx]}"; }
protocol_cf_port()   { local idx; idx=$(protocol_index "$1") || return 1; echo "${PROTO_CF_PORTS[idx]}"; }

# 协议名归一化：接受字母 b-h、旧名和简称；认不出的原样返回，交给调用方报错
normalize_protocol() {
    if [[ ${#1} -eq 1 ]]; then
        local i
        for i in "${!PROTO_LETTERS[@]}"; do
            if [[ "${PROTO_LETTERS[i]}" == "$1" ]]; then echo "${PROTO_NAMES[i]}"; return 0; fi
        done
    fi
    case "$1" in
        xtls|vless-reality|xtls-reality|xtls+reality) echo "xtls-reality" ;;
        hy2|hysteria2) echo "hysteria2" ;;
        tuic) echo "tuic" ;;
        vless-ws|vless-ws-tls|vless+ws+tls) echo "vless-ws-tls" ;;
        anytls|anytls-reality|anytls+reality) echo "anytls-reality" ;;
        naive) echo "naive" ;;
        snell|snell-v6) echo "snell" ;;
        *) echo "$1" ;;
    esac
}

parse_cdn() {
    CDN_HOST=""; CDN_PORT="${CDN_PORT:-443}"
    [[ -z "${CDN:-}" ]] && return 0
    local raw="$CDN"
    if [[ "$raw" =~ ^[0-9]+$ ]]; then
        if [[ "$raw" -ge 1 && "$raw" -le "${#CDN_DOMAIN[@]}" ]]; then
            CDN_HOST="${CDN_DOMAIN[$((raw - 1))]}"
        else
            err "CDN 序号超出范围：$raw（1-${#CDN_DOMAIN[@]}）"; exit 1
        fi
    elif [[ "$raw" =~ ^\[([0-9a-fA-F:]+)\](:([0-9]+))?$ ]]; then
        CDN_HOST="${BASH_REMATCH[1]}"
        [[ -n "${BASH_REMATCH[3]:-}" ]] && CDN_PORT="${BASH_REMATCH[3]}"
    elif [[ "$raw" =~ ^([^:]+):([0-9]+)$ ]]; then
        CDN_HOST="${BASH_REMATCH[1]}"; CDN_PORT="${BASH_REMATCH[2]}"
    else
        CDN_HOST="$raw"
    fi
    # TLS 的 WS 走 80 没意义（CF 的 80 是 HTTP 端口），强制回 443
    if [[ "$CDN_PORT" == "80" ]]; then warn "CDN_PORT=80 对 TLS 的 WS 无效，已改成 443"; CDN_PORT="443"; fi
    case "$CDN_PORT" in
        443|2053|2083|2087|2096|8443) ;;
        *) warn "CDN_PORT=$CDN_PORT 不在 Cloudflare 支持的 HTTPS 端口里（443/2053/2083/2087/2096/8443），CDN 链接可能连不上" ;;
    esac
    CDN="$CDN_HOST"
}

list_cdn() {
    echo "CDN 优选候选（--cdn 序号 / 域名）："
    local i
    for i in "${!CDN_DOMAIN[@]}"; do echo "  $((i + 1)). ${CDN_DOMAIN[i]}"; done
    echo "也可直接给域名 / IP[:端口]，例如 --cdn openai.com 或 --cdn 1.1.1.1:443"
}

# ================= 4. 参数解析 =================
print_usage() {
    cat <<EOF
sing-box 安装脚本 $SCRIPT_VERSION（7 协议，交互参考 fscarmen/sing-box）
用法：
  bash $0                 主菜单
  bash $0 -l              极速安装（全选 + CF443系端口 + Argo 默认临时隧道）
  bash $0 setup           自定义安装（分步向导）
  bash $0 install [参数]  非交互安装，如 --protocols b,c,d --ports 443,443,8443（空位=默认 CF 端口）
  sb                      主菜单（安装后可用）
  sb -n 节点  sb -d 改参数  sb -r 增删协议  sb -s 启停 sing-box
  sb -a 启停 Argo  sb -t 流量统计（sb -t reset 重置）  sb -v 更新 sing-box（尝试最新版含预发布，失败回退稳定版）  sb -u 卸载  sb -l 极速安装
  bash $0 generate-config | port-map | update | uninstall | status | --cdn-list
节点名默认自动生成「IP 国旗 emoji + 主机名」，手动指定加 --node-name <名字>
完整客户端配置生成到 $CONFIG_DIR/sub/sing-box.json（外部模板+出站注入），换模板加 --client-template <URL|本地路径>
Argo 隧道默认开启临时隧道（所有安装路径，ws 与订阅随之可用）；--argo false / --no-argo 关，sb -a 停，sb -d 可改固定隧道/关。已配固定隧道或明确关过的机器重跑沿用原设置
订阅经 Argo 隧道对外访问（默认随 Argo 开，--subscribe-argo false 可关，sb -d 可重置 token）；按 Host 动态订阅默认关，--dynamic-sub true 或 sb -d 第 13 项开启
Alpine：强制 OpenRC（缺包自动 apk 安装、未启动强行拉起），服务注册 /etc/init.d/sing-box* 并开机自启；sb -s / sb -a 启停，日志在 $CONFIG_DIR/log/*.log
Hy2 Realm 打洞默认关（无公网入口/NAT 机器用，--hy2-realm true 开，默认公共 realm.hy2.io，sb -d 第 12 项可开关；与端口跳跃互斥）
流量统计默认开（本地 clash_api + 采样守护，跨重启累计，纯本地不上报；--stats false 可关，sb -t 查看）
守护进程 sb-agent（Go，订阅/分流/watcher/统计/隧道自愈单进程，服务压到 sing-box+cloudflared+sb-agent 三个；临时域名 NXDOMAIN 自动重启隧道换域名）：
  二进制放脚本同目录（sb-agent 或 sb-agent-linux-amd64/arm64）、--agent-bin <路径> 或 --agent-url <URL，{arch} 占位符>；
  无二进制时订阅/统计/Argo 分流报错退出（必需组件）。临时隧道 ws 与订阅共用同一域名
二进制下载（sing-box/cloudflared/sb-agent）GitHub 直连失败自动试镜像前缀（默认 https://gh-proxy.com/，SB_GH_MIRROR 可覆盖、设空/none/off 禁用）
协议字母：a=全选 b=xtls-reality c=hysteria2 d=tuic e=vless-ws-tls f=anytls-reality g=naive h=snell
EOF
}
# 全局：CMD=子命令，PORT/PROTOCOLS 等参数变量（见第 1 节默认值说明）
CMD=""
CLI_PORTS_SET=0; CLI_PROTOCOLS_SET=0
parse_args() {
    PROTOCOLS="$DEFAULT_PROTOCOLS"; NON_INTERACTIVE=0
    # --cdn-list 是独立工具，不跟 install/generate-config 走
    if [[ "${1:-}" == "--cdn-list" ]]; then list_cdn; exit 0; fi
    if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then print_usage; exit 0; fi
    # 无参数进主菜单（仿 fscarmen）；stdin 是管道时菜单照常读，EOF 立即退出不挂死
    CMD="${1:-menu}"
    shift || true
    case "$CMD" in
        -l) CMD="fast" ;;
        -n) CMD="nodes" ;;
        -d) CMD="change" ;;
        -r) CMD="protocols" ;;
        -s) CMD="toggle-singbox" ;;
        -a) CMD="toggle-argo" ;;
        -t) CMD="stats" ;;
        -v) CMD="update" ;;
        -u) CMD="uninstall" ;;
    esac
    STATS_ACTION=""
    if [[ "$CMD" == "stats" && "${1:-}" == "reset" ]]; then STATS_ACTION="reset"; shift; fi
    if [[ "$CMD" == "install" || "$CMD" == "generate-config" || "$CMD" == "fast" ]]; then
        case " $* " in
            *" --fresh "*) PORTS=""; NODE_NAME=""; NODE_NAME_MANUAL=0; NODE_NAME_FORCE_AUTO=1; NODE_NAME_LEGACY_DEFAULT=0; CLIENT_TEMPLATE=""; AGENT_URL=""; SUBSCRIBE_TOKEN=""; SUBSCRIBE_ARGO="true"; DYNAMIC_SUB="false"; STATS="true"; STATS_SECRET=""; HY2_REALM="false"; HY2_REALM_ID=""; ARGO="true"; ARGO_DOMAIN=""; ARGO_AUTH="" ;;
            *) load_last_args ;;
        esac
    fi
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --port|--port=*|--dual-443|--dual-443=*|--port-layout|--port-layout=*)
                err "旧端口参数 $1 已移除：端口默认 CF443系，手动指定请用 --ports（与协议顺序对齐，空位=默认）"
                exit 1;;
            --ports) PORTS="$2"; CLI_PORTS_SET=1; shift 2;;
            --protocol|--protocols) PROTOCOLS="$2"; CLI_PROTOCOLS_SET=1; shift 2;;
            --non-interactive) NON_INTERACTIVE=1; shift;;
            --sni) SNI="$2"; shift 2;;
            --vless-domain) VLESS_HOST_DOMAIN="$2"; shift 2;;
            --server-ip) SERVER_IP_OVERRIDE="$2"; SERVER_IP="$2"; shift 2;;
            --hy2-hopping) HY2_HOPPING="$2"; shift 2;;
            --fresh) shift;;
            --port-map) PORT_MAP="$2"; shift 2;;
            --hy2-obfs) HY2_OBFS="$2"; shift 2;;
            --hy2-up) HY2_UP="$2"; shift 2;;
            --hy2-down) HY2_DOWN="$2"; shift 2;;
            --hy2-realm)
                case "$2" in
                    true|false) HY2_REALM="$2" ;;
                    http://*|https://*) HY2_REALM="true"; HY2_REALM_URL="$2" ;;
                    *) err "--hy2-realm 只支持 true|false 或 realm server URL，当前：$2"; exit 1 ;;
                esac
                shift 2;;
            --hy2-realm-url) HY2_REALM_URL="$2"; shift 2;;
            --hy2-realm-token) HY2_REALM_TOKEN="$2"; shift 2;;
            --hy2-realm-id) HY2_REALM_ID="$2"; shift 2;;
            --hy2-realm-stun) HY2_REALM_STUN="$2"; shift 2;;
            --cdn) CDN="$2"; shift 2;;
            --cdn-port) CDN_PORT="$2"; shift 2;;
            --cdn-list) list_cdn; exit 0;;
            --argo)
                case "${2:-}" in
                    true|false) ARGO="$2"; shift 2;;
                    *) ARGO="true"; shift;;
                esac;;
            --argo=true|--argo=false) ARGO="${1#--argo=}"; shift;;
            --no-argo) ARGO="false"; shift;;
            --argo-temp) ARGO="true"; ARGO_DOMAIN=""; ARGO_AUTH=""; shift;;
            --argo-domain) ARGO_DOMAIN="$2"; shift 2;;
            --argo-auth) ARGO_AUTH="$2"; shift 2;;
            --uuid) UUID_OVERRIDE="$2"; shift 2;;
            --subscribe) SUBSCRIBE="$2"; shift 2;;
            --stats)
                case "$2" in true|false) STATS="$2" ;; *) err "--stats 只支持 true|false，当前：$2"; exit 1 ;; esac
                shift 2;;
            --subscribe-argo)
                case "$2" in true|false) SUBSCRIBE_ARGO="$2" ;; *) err "--subscribe-argo 只支持 true|false，当前：$2"; exit 1 ;; esac
                shift 2;;
            --dynamic-sub)
                case "$2" in true|false) DYNAMIC_SUB="$2" ;; *) err "--dynamic-sub 只支持 true|false，当前：$2"; exit 1 ;; esac
                shift 2;;
            --agent-bin) AGENT_BIN="$2"; shift 2;;
            --agent-url) if [[ "$2" == "-" ]]; then AGENT_URL=""; else AGENT_URL="$2"; fi; shift 2;;
            --client-template)
                if [[ "$2" == "-" || "$2" == "default" ]]; then CLIENT_TEMPLATE=""; else CLIENT_TEMPLATE="$2"; fi
                shift 2;;
            --node-name)
                if [[ "$2" == "-" || "$2" == "auto" ]]; then
                    NODE_NAME=""; NODE_NAME_MANUAL=0; NODE_NAME_FORCE_AUTO=1; NODE_NAME_LEGACY_DEFAULT=0
                else
                    NODE_NAME="$2"; NODE_NAME_MANUAL=1; NODE_NAME_FORCE_AUTO=0; NODE_NAME_LEGACY_DEFAULT=0
                fi
                shift 2;;
            --force-config) FORCE_CONFIG=1; shift;;
            -f|--config-file) err "-f 配置文件安装方式已移除，请用主菜单、setup 向导或命令行参数"; exit 1;;
            -h|--help) print_usage; exit 0;;
            *) warn "未知参数：$1"; shift;;
        esac
    done
    export PROTOCOLS SUBSCRIBE SUBSCRIBE_ARGO DYNAMIC_SUB STATS HY2_HOPPING HY2_REALM HY2_REALM_URL HY2_REALM_TOKEN HY2_REALM_ID HY2_REALM_STUN PORT_MAP PORTS HY2_OBFS CDN CDN_PORT ARGO ARGO_DOMAIN VLESS_HOST_DOMAIN SERVER_IP_OVERRIDE CLIENT_TEMPLATE
}

# ================= 5. 参数记忆 =================
# last-args.conf 是上次生成成功后自动存的参数（含凭据，600 权限），
# 下次 install/generate-config 自动沿用，命令行参数覆盖它，--fresh 忽略。
# 它只由脚本自己读写，不是用户配置文件——用户参数一律走命令行 / setup 向导。
SAVED_PROTOCOLS=""        # last-args 里存的协议列表（端口列表与它对齐，子集变化时靠它重映射）
LOAD_MIGRATE=1            # 0 时不做旧端口迁移
load_last_args_file() {
    local f="$1"
    local tmp; tmp=$(mktemp)
    # 先看文件里旧版端口字段长什么样（v6.2 起不再写 PORT_LAYOUT）
    local file_layout file_port file_dual
    file_layout=$(grep -E '^PORT_LAYOUT=' "$f" | tail -1 | cut -d= -f2- || true)
    file_port=$(grep -E '^PORT=' "$f" | tail -1 | cut -d= -f2- || true)
    file_dual=$(grep -E '^DUAL_443=' "$f" | tail -1 | cut -d= -f2- || true)
    grep -E '^(PORT|PORTS|PROTOCOLS|SNI|SERVER_IP|HY2_HOPPING|HY2_OBFS|HY2_UP|HY2_DOWN|HY2_REALM|HY2_REALM_URL|HY2_REALM_TOKEN|HY2_REALM_ID|HY2_REALM_STUN|DUAL_443|PORT_MAP|PORT_LAYOUT|CDN|CDN_PORT|ARGO|ARGO_DOMAIN|ARGO_AUTH|VLESS_HOST_DOMAIN|NODE_NAME|CLIENT_TEMPLATE|AGENT_URL|SUBSCRIBE|SUBSCRIBE_ARGO|DYNAMIC_SUB|SUBSCRIBE_TOKEN|STATS|STATS_SECRET|UUID_CONFIRM|REALITY_PRIVATE|REALITY_PUBLIC)=' "$f" > "$tmp" || true
    # shellcheck disable=SC1090
    set -a; source "$tmp"; set +a; rm -f "$tmp"
    # 记忆里没写 ARGO = 未表态：置空，安装/生成/向导时默认开（临时隧道）；
    # 写了 ARGO=false（明确关过）或固定隧道凭据则原样沿用，不擅自重开/覆盖。
    grep -qE '^ARGO=' "$f" || ARGO=""
    [[ -z "${ARGO:-}" && -n "${ARGO_AUTH:-}" ]] && ARGO="true"   # 有固定隧道凭据即视为已开启
    SAVED_PROTOCOLS="${PROTOCOLS:-}"
    # 节点名迁移：旧参数记忆缺失或旧默认 sing-box = 未手动指定，生成时自动换国旗+主机名；
    # 手动设过的名字（非 sing-box）原样保留
    if [[ -z "${NODE_NAME:-}" || "${NODE_NAME:-}" == "sing-box" ]]; then
        NODE_NAME=""; NODE_NAME_LEGACY_DEFAULT=1
    else
        NODE_NAME_LEGACY_DEFAULT=0
    fi
    if [[ "$LOAD_MIGRATE" == "1" && -n "$SAVED_PROTOCOLS" ]]; then
        if [[ -z "${PORTS:-}" && "$file_layout" == "cf" ]]; then
            # 旧版 CF 布局没存端口列表（anytls 2053、snell 23456）：转显式列表沿用
            PORTS=$(old_cf_ports_for "$SAVED_PROTOCOLS")
            warn "检测到旧版端口，已沿用旧端口（$PORTS），客户端链接不变；想恢复 CF443系默认用 sb -d 选 1，手动指定用 --ports"
        elif [[ -z "${PORTS:-}" && ( "$file_layout" == "legacy" || -n "$file_port" || "$file_dual" == "true" ) ]]; then
            PORTS=$(legacy_ports_for "$SAVED_PROTOCOLS" "${file_port:-443}" "${file_dual:-false}")
            warn "检测到旧版端口，已沿用旧端口（$PORTS），客户端链接不变；想恢复 CF443系默认用 sb -d 选 1，手动指定用 --ports"
        elif [[ -n "${PORTS:-}" && "$PORTS" == "$(default_ports_for "$SAVED_PROTOCOLS")" ]]; then
            PORTS=""   # 存的正好是默认 CF 端口，归一化为默认
        elif [[ -n "${PORTS:-}" && ( "$file_layout" == "random" || "$file_layout" == "legacy" || "$file_layout" == "cf" ) ]]; then
            # v6.1 落盘的端口（含旧随机抽取结果）原样沿用，不悄悄变更
            warn "已沿用现有端口（$PORTS），客户端链接不变；想恢复 CF443系默认用 sb -d 选 1，手动指定用 --ports"
        fi
    fi
    unset PORT DUAL_443 PORT_LAYOUT
    [[ -n "${UUID_CONFIRM:-}" ]] && UUID_OVERRIDE="${UUID_CONFIRM:-}"
    return 0
}

# 目录分类：conf/ sub/ cert/ log/ 子目录，隐藏状态与二进制留根。
# ensure_layout：建子目录 + 旧平铺结构迁移（只留平铺→分类一代，v6.20 中间态
# conf/client.json、sub/64、sub/sub 等不再迁移；只移不存在目标的文件，不丢凭证）。
ensure_layout() {
    [[ -d "$CONFIG_DIR" ]] || return 0
    mkdir -p "$CONFIG_DIR/conf" "$CONFIG_DIR/sub" "$CONFIG_DIR/cert" "$CONFIG_DIR/log"
    local pair src dst
    for pair in \
        "config.json conf/config.json" "client.json sub/sing-box.json" \
        "subscription-info.txt sub/subscription-info.txt" "client-info.txt sub/subscription-info.txt" \
        "client-template.json conf/client-template.json" "last-args.conf conf/last-args.conf" \
        "subscription.b64 sub/subscription.b64" "subscription.txt sub/subscription.txt" \
        "cert.pem cert/cert.pem" "cert_200.pem cert/cert_200.pem" "key.pem cert/key.pem" \
        "sing-box.log log/sing-box.log" "argo.log log/argo.log" "agent.log log/agent.log"; do
        src="$CONFIG_DIR/${pair%% *}"; dst="$CONFIG_DIR/${pair##* }"
        if [[ -f "$src" && ! -e "$dst" ]]; then mv "$src" "$dst"; fi
    done
    local bak
    for bak in "$CONFIG_DIR"/config.json.bak.*; do
        [[ -e "$bak" ]] || continue
        [[ -e "$CONFIG_DIR/conf/$(basename "$bak")" ]] || mv "$bak" "$CONFIG_DIR/conf/"
    done
}

# 配置即状态（v6.39）：可从 conf/config.json 反推的字段不再存 last-args。
# 反推：PROTOCOLS/PORTS（inbound tag+listen_port，ws 18081 回环口记空位）、
# UUID（首个 users 凭证）、SNI（reality/hy2/tuic server_name）、REALITY_PRIVATE、
# HY2_OBFS/UP/DOWN/REALM 全家、STATS（experimental.clash_api 存在即开）。
# config 缺失/解析失败时静默跳过，旧 last-args 字段仍可兜底（兼容一次迁移）。
derive_state_from_config() {
    local cfg="$CONFIG_DIR/conf/config.json"
    [[ -f "$cfg" ]] && command -v jq >/dev/null 2>&1 || return 0
    local out
    out=$(jq -r '
      (.inbounds // []) as $in
      | [ ($in | map(.tag) | join(",")),
          ($in | map(if .tag=="vless-ws-tls" and .listen_port==18081 then "" else (.listen_port|tostring) end) | join(",")),
          ([$in[].users[]? | (.uuid // .password // .username // empty)] | first // ""),
          ([$in[] | select(.tag=="xtls-reality" or .tag=="hysteria2" or .tag=="tuic") | .tls.server_name // empty] | first // ""),
          ([$in[] | .tls.reality.private_key // empty] | first // ""),
          ([$in[] | select(.tag=="hysteria2") | .obfs.type // "none"] | first // ""),
          ([$in[] | select(.tag=="hysteria2") | .up_mbps // empty] | first // ""),
          ([$in[] | select(.tag=="hysteria2") | .down_mbps // empty] | first // ""),
          ([$in[] | select(.tag=="hysteria2") | .realm.server_url // empty] | first // ""),
          ([$in[] | select(.tag=="hysteria2") | .realm.token // empty] | first // ""),
          ([$in[] | select(.tag=="hysteria2") | .realm.realm_id // empty] | first // ""),
          ([$in[] | select(.tag=="hysteria2") | .realm.stun_servers // [] | join(",")] | first // ""),
          (if .experimental.clash_api then "true" else "false" end)
        ] | join("\u001f")' "$cfg" 2>/dev/null) || return 0
    [[ -n "$out" ]] || return 0
    local d_protocols d_ports d_uuid d_sni d_priv d_obfs d_up d_down d_rurl d_rtok d_rid d_rstun d_stats
    IFS=$'\x1f' read -r d_protocols d_ports d_uuid d_sni d_priv d_obfs d_up d_down d_rurl d_rtok d_rid d_rstun d_stats <<< "$out"
    [[ -n "$d_protocols" ]] || return 0
    # ws 未开 CDN/Argo 时生成被跳过、config 无此入站：旧状态里有 ws 则保留协议/端口
    if [[ ",${SAVED_PROTOCOLS:-}," == *",vless-ws-tls,"* && ",$d_protocols," != *",vless-ws-tls,"* ]]; then
        :
    else
        PROTOCOLS="$d_protocols"; SAVED_PROTOCOLS="$d_protocols"
    fi
    # 端口与默认布局一致则归一化为空（默认），否则显式列表沿用
    if [[ "$PROTOCOLS" == "$d_protocols" ]]; then
        if [[ "$d_ports" == "$(default_ports_for "$d_protocols")" ]]; then PORTS=""; else PORTS="$d_ports"; fi
    fi
    [[ -n "$d_uuid" ]] && UUID_OVERRIDE="$d_uuid"
    [[ -n "$d_sni" ]] && SNI="$d_sni"
    [[ -n "$d_priv" ]] && REALITY_PRIVATE="$d_priv"
    if [[ " $d_protocols " == *"hysteria2"* ]]; then
        [[ -n "$d_obfs" ]] && HY2_OBFS="$d_obfs"
        HY2_UP="$d_up"; HY2_DOWN="$d_down"
        if [[ -n "$d_rurl" ]]; then
            HY2_REALM="true"; HY2_REALM_URL="$d_rurl"; HY2_REALM_TOKEN="$d_rtok"
            HY2_REALM_ID="$d_rid"; HY2_REALM_STUN="$d_rstun"
        else
            HY2_REALM="false"
        fi
    fi
    STATS="$d_stats"
    # Reality 公钥不在服务端 config 里，从客户端 sing-box.json 出站反推
    local client="$CONFIG_DIR/sub/sing-box.json" d_pub=""
    if [[ -f "$client" ]]; then
        d_pub=$(jq -r '[.outbounds[]? | .tls.reality.public_key // empty] | first // ""' "$client" 2>/dev/null || true)
        [[ -n "$d_pub" ]] && REALITY_PUBLIC="$d_pub"
    fi
    return 0
}

save_last_args() {
    local uuid="$1" priv="$2" pub="$3"
    mkdir -p "$CONFIG_DIR/conf"
    {
        echo "# sing-box 最小状态（自动生成；协议/端口/凭证等从 conf/config.json 反推，此文件只存不可反推项，含 Argo 凭据勿外传）"
        [[ -n "${SERVER_IP:-${server_ip:-}}" ]] && echo "SERVER_IP=${SERVER_IP:-$server_ip}"
        [[ -n "${HY2_HOPPING:-}" ]] && echo "HY2_HOPPING=$HY2_HOPPING"
        [[ -n "${PORT_MAP:-}" ]] && echo "PORT_MAP=$PORT_MAP"
        [[ -n "${CDN:-}" ]] && echo "CDN=$CDN"
        [[ -n "${CDN_PORT:-}" ]] && echo "CDN_PORT=$CDN_PORT"
        echo "SUBSCRIBE=${SUBSCRIBE:-true}"
        echo "SUBSCRIBE_ARGO=${SUBSCRIBE_ARGO:-true}"
        echo "DYNAMIC_SUB=${DYNAMIC_SUB:-false}"
        echo "ARGO=${ARGO:-false}"
        [[ -n "${ARGO_DOMAIN:-}" ]] && echo "ARGO_DOMAIN=$ARGO_DOMAIN"
        [[ -n "${ARGO_AUTH:-}" ]] && echo "ARGO_AUTH='$ARGO_AUTH'"
        [[ -n "${VLESS_HOST_DOMAIN:-}" ]] && echo "VLESS_HOST_DOMAIN=$VLESS_HOST_DOMAIN"
        # 节点名含空格/emoji/特殊字符，单引号转义后写入，source 回读不走样也不执行
        if [[ -n "${NODE_NAME:-}" ]]; then
            local node_name_quoted=${NODE_NAME//\'/\'\\\'\'}
            echo "NODE_NAME='$node_name_quoted'"
        fi
        if [[ -n "${AGENT_URL:-}" ]]; then
            local agent_url_quoted=${AGENT_URL//\'/\'\\\'\'}
            echo "AGENT_URL='$agent_url_quoted'"
        fi
        if [[ -n "${CLIENT_TEMPLATE:-}" ]]; then
            local client_template_quoted=${CLIENT_TEMPLATE//\'/\'\\\'\'}
            echo "CLIENT_TEMPLATE='$client_template_quoted'"
        fi
    } > "$CONFIG_DIR/conf/last-args.conf"
    chmod 600 "$CONFIG_DIR/conf/last-args.conf"
}

load_last_args() {
    local f="$CONFIG_DIR/conf/last-args.conf"
    if [[ -f "$f" ]]; then
        load_last_args_file "$f"
        info "已沿用上次参数 $f（--fresh 可忽略）"
    fi
    derive_state_from_config
}

# ================= 6. 系统检测与优化 =================
check_root() {
    if [[ $EUID -ne 0 ]]; then
        err "请用 root 权限执行：sudo bash $0 $*"
        exit 1
    fi
    mkdir -p "$(dirname "$LOG_FILE")" "$CONFIG_DIR/conf" "$CONFIG_DIR/sub" "$CONFIG_DIR/cert" "$CONFIG_DIR/log"
    touch "$LOG_FILE"
}

detect_os() {
    if [[ -f /etc/os-release ]]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        OS_ID="${ID:-unknown}"
        OS_LIKE="${ID_LIKE:-}"
    else
        OS_ID="unknown"; OS_LIKE=""
    fi
    case "$OS_ID" in
        debian|ubuntu) PKG="deb" ;;
        centos|rhel|fedora|rocky|almalinux) PKG="rpm" ;;
        alpine) PKG="apk" ;;
        arch|manjaro) PKG="arch" ;;
        *)
            case "$OS_LIKE" in
                *debian*) PKG="deb" ;;
                *rhel*|*fedora*) PKG="rpm" ;;
                *) PKG="tar" ;;
            esac
            ;;
    esac
    info "系统：$OS_ID，套件类型：$PKG"
}

detect_arch() {
    local m; m=$(uname -m)
    case "$m" in
        x86_64|amd64) ARCH="amd64" ;;
        aarch64|arm64) ARCH="arm64" ;;
        armv7l) ARCH="armv7" ;;
        armv6l) ARCH="armv6" ;;
        *) err "不支持的架构：$m"; exit 1 ;;
    esac
    info "架构：$ARCH ($m)"
}

install_deps() {
    info "安装依赖：curl jq tar openssl..."
    case "$PKG" in
        deb) apt-get update -qq && apt-get install -y -qq curl jq tar openssl ca-certificates ;;
        rpm) (dnf install -y -q curl jq tar openssl ca-certificates 2>/dev/null || yum install -y -q curl jq tar openssl ca-certificates) ;;
        apk) apk add --no-cache bash curl jq tar openssl ca-certificates openrc ;;
        arch) pacman -Sy --noconfirm curl jq tar openssl ca-certificates ;;
        *) warn "未知包管理器，请手动确保 curl / jq / tar 已安装" ;;
    esac
}

# ---- 安装状态记录（卸载零误伤恢复）----
# $CONFIG_DIR/.install-state（600），每行一条：
#   sysctl|<key>|<原本存在1/0>|<原值>
#   fw|<backend>|<tcp/udp>|<端口或范围>|<原本已放行1/0>
# 首次记录后不覆盖；新端口放行前追加记录其原始状态。
INSTALL_STATE_FILE() { echo "$CONFIG_DIR/.install-state"; }
SYSCTL_OPT_KEYS=(net.core.default_qdisc net.ipv4.tcp_congestion_control net.ipv4.tcp_fastopen net.core.rmem_max net.core.wmem_max fs.file-max)
SYSCTL_OPT_VALS=(fq bbr 3 16777216 16777216 1000000)

state_recorded() { # <前缀匹配串>：状态文件已有该条目
    local f; f=$(INSTALL_STATE_FILE)
    [[ -f "$f" ]] && grep -q "^$1" "$f" 2>/dev/null
}
state_append() { # <行>
    local f; f=$(INSTALL_STATE_FILE)
    mkdir -p "$CONFIG_DIR/conf" "$CONFIG_DIR/sub" "$CONFIG_DIR/cert" "$CONFIG_DIR/log"
    touch "$f"; chmod 600 "$f"
    echo "$1" >> "$f"
}

# record_sysctl_state：首次优化前记录 6 项原始存在性与原值（只记一次）
record_sysctl_state() {
    state_recorded 'sysctl|' && return 0
    local i key line val
    for i in "${!SYSCTL_OPT_KEYS[@]}"; do
        key="${SYSCTL_OPT_KEYS[$i]}"
        line=$(grep -E "^[[:space:]]*${key//./\\.}=" "$SYSCTL_CONF" 2>/dev/null | tail -1 || true)
        if [[ -n "$line" ]]; then
            val="${line#*=}"; val="${val//[[:space:]]/}"
            state_append "sysctl|$key|1|$val"
        else
            state_append "sysctl|$key|0|"
        fi
    done
}

# fw_rule_exists <backend> <proto> <port>：该后端是否已有放行
fw_rule_exists() {
    local backend="$1" proto="$2" port="$3"
    case "$backend" in
        iptables|ip6tables)
            command -v "$backend" >/dev/null 2>&1 || return 1
            "$backend" -C INPUT -p "$proto" --dport "$port" -j ACCEPT 2>/dev/null ;;
        ufw)
            command -v ufw >/dev/null 2>&1 || return 1
            ufw status 2>/dev/null | grep -qE "^${port}/${proto}[[:space:]]+ALLOW" ;;
        firewalld)
            command -v firewall-cmd >/dev/null 2>&1 || return 1
            firewall-cmd --permanent --query-port="$port/$proto" >/dev/null 2>&1 ;;
    esac
}

# record_fw_state <proto> <port>：放行前记录四后端原始状态（已记录不覆盖）
record_fw_state() {
    local proto="$1" port="$2" backend existed
    for backend in iptables ip6tables ufw firewalld; do
        state_recorded "fw|$backend|$proto|$port|" && continue
        existed=0; fw_rule_exists "$backend" "$proto" "$port" && existed=1
        state_append "fw|$backend|$proto|$port|$existed"
    done
}

optimize_system() {
    info "优化系统：BBR + 文件上限..."
    record_sysctl_state
    if ! grep -q "net.core.default_qdisc=fq" "$SYSCTL_CONF" 2>/dev/null; then
        local i
        for i in "${!SYSCTL_OPT_KEYS[@]}"; do
            grep -qE "^[[:space:]]*${SYSCTL_OPT_KEYS[$i]//./\\.}=${SYSCTL_OPT_VALS[$i]}$" "$SYSCTL_CONF" 2>/dev/null \
                || echo "${SYSCTL_OPT_KEYS[$i]}=${SYSCTL_OPT_VALS[$i]}" >> "$SYSCTL_CONF"
        done
    fi
    sysctl -p >/dev/null 2>&1 || true
    if ! is_alpine; then
        mkdir -p /etc/systemd/system/sing-box.service.d
        cat > /etc/systemd/system/sing-box.service.d/limits.conf <<'EOF'
[Service]
LimitNOFILE=1000000
LimitNPROC=100000
EOF
    fi
    if sysctl net.ipv4.tcp_congestion_control 2>/dev/null | grep -q bbr; then
        log "BBR 已启用"
    else
        warn "BBR 未生效（可能 VPS 内核不支持，不影响 sing-box 运行）"
    fi
}

# ================= 7. 下载与安装 sing-box =================
# 版本探测：releases.atom 优先、GitHub API 兜底（API 403 时 atom 仍能拿到最新版），
# 都失败用 FALLBACK_VERSION。各包格式的架构名映射见 install_singbox 内注释。
# 安装默认最新稳定版（只认 x.y.z 正式版）；更新尝试最新版（含预发布），失败回退稳定版。
get_latest_stable_version() {
    local v=""
    v=$(curl -fsSL --max-time 10 "https://github.com/$REPO/releases.atom" 2>/dev/null \
        | grep -o 'releases/tag/v[0-9][^"<]*' | sed 's|releases/tag/v||' \
        | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1 || true)
    if [[ -n "$v" ]]; then echo "$v"; return 0; fi
    v=$(curl -fsSL --max-time 15 "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null | grep -o '"tag_name": *"v[^"]*"' | head -1 | sed 's/.*v//;s/"//g' || true)
    if [[ ! "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        # warn 走 stderr：返回值靠 stdout 捕获，warn 混进 stdout 会把版本号污染成多行，下载 URL 直接坏掉
        warn "atom 和 API 都抓不到最新稳定版，用 fallback：v$FALLBACK_VERSION" >&2
        v="$FALLBACK_VERSION"
    fi
    echo "$v"
}

# get_latest_any_version：含预发布的最新版（如 1.15.0-alpha.1）；查不到输出空，调用方用稳定版
get_latest_any_version() {
    local v=""
    v=$(curl -fsSL --max-time 10 "https://github.com/$REPO/releases.atom" 2>/dev/null \
        | grep -o 'releases/tag/v[0-9][^"<]*' | sed 's|releases/tag/v||' \
        | grep -E '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' | sort -V | tail -1 || true)
    if [[ -n "$v" ]]; then echo "$v"; return 0; fi
    v=$(curl -fsSL --max-time 15 "https://api.github.com/repos/$REPO/releases?per_page=20" 2>/dev/null \
        | grep -o '"tag_name": *"v[^"]*"' | sed 's/.*v//;s/"//g' \
        | grep -E '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' | sort -V | tail -1 || true)
    echo "$v"
    return 0
}

get_installed_version() {
    # 只认 $BIN_PATH 且必须真能执行：PATH 里残留的坏二进制（架构/libc 不对）
    # 会报 cannot execute: required file not found，不能拿它当已安装版本。
    # 预发布版本（如 1.15.0-alpha.1）也要完整识别，供更新比较/提示。
    if [[ -x "$BIN_PATH" ]]; then
        "$BIN_PATH" version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?' | head -1 || true
    fi
}

# 系统是不是 musl libc（Alpine 等）：glibc 构建在 musl 上无法执行，
# 报错就是 cannot execute: required file not found（ELF 解释器缺失）。
is_musl() {
    ls /lib/ld-musl-*.so.1 >/dev/null 2>&1 && return 0
    ldd --version 2>&1 | grep -qi musl
}

# download_binary <URL> <目标路径> [校验命令...]：三处二进制下载统一入口
# （sing-box tar/deb/rpm、cloudflared、sb-agent）。校验命令里的 {} 替换为下载的
# 临时文件路径（如 '{}' --version、tar -tzf '{}'），不给则默认 test -s。
# 先下到目标同目录临时文件，校验通过才原子 mv 落位；下载/校验失败清理临时文件、
# 不动已有目标（不落坏二进制）。GitHub URL（github.com/raw.githubusercontent.com）
# 直连失败自动试镜像前缀：默认 https://gh-proxy.com/，SB_GH_MIRROR 可覆盖前缀，
# 设空/none/off 禁用。日志走 stderr，不污染 stdout 捕获。
download_binary() {
    local url="$1" dest="$2"; shift 2
    [[ -n "$url" && -n "$dest" ]] || return 1
    local -a verify=("$@")
    [[ ${#verify[@]} -gt 0 ]] || verify=(test -s '{}')
    local mirror="${SB_GH_MIRROR-https://gh-proxy.com/}"
    local -a urls=("$url")
    case "$mirror" in ""|none|off|-) mirror="" ;; esac
    if [[ -n "$mirror" ]]; then
        case "$url" in
            https://github.com/*|https://raw.githubusercontent.com/*)
                urls+=("${mirror%/}/$url") ;;
        esac
    fi
    mkdir -p "$(dirname "$dest")" || return 1
    local tmp="${dest}.tmp.$$" u i
    for i in "${!urls[@]}"; do
        u="${urls[$i]}"
        [[ $i -gt 0 ]] && warn "直连下载失败，改试镜像：$u" >&2
        rm -f "$tmp"
        curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 15 --max-time 300 -o "$tmp" "$u" || continue
        chmod 755 "$tmp" 2>/dev/null || true
        local -a vcmd=() a
        for a in "${verify[@]}"; do vcmd+=("${a//\{\}/$tmp}"); done
        if "${vcmd[@]}" >/dev/null 2>&1; then
            mv -f "$tmp" "$dest" && return 0
        fi
        warn "下载校验失败：$u" >&2
    done
    rm -f "$tmp"
    return 1
}

# 用 tar 包安装到 $BIN_PATH；musl 系统且上游有 -musl 包的架构改下 musl 版
install_singbox_tar() {
    local version="$1" suffix=""
    if is_musl; then
        case "$ARCH" in amd64|arm64|armv7) suffix="-musl" ;; esac
    fi
    local base="sing-box-${version}-linux-${ARCH}${suffix}"
    download_binary "https://github.com/$REPO/releases/download/v${version}/${base}.tar.gz" "${base}.tar.gz" tar -tzf '{}' || return 1
    tar -xzf "${base}.tar.gz" || return 1
    install -m 755 "${base}/sing-box" "$BIN_PATH" || return 1
}

# 验证 $BIN_PATH 真能跑；不能跑就报清架构/libc，而不是拖到配置验证才误报
verify_singbox_bin() {
    if "$BIN_PATH" version >/dev/null 2>&1; then return 0; fi
    err "sing-box 二进制无法执行：$BIN_PATH（架构 $(uname -m)，$(is_musl && echo musl || echo glibc) 系统）"
    err "多半是架构或 libc 不匹配。请把下面输出发给维护者：uname -m; cat /etc/os-release; file $BIN_PATH"
    return 1
}

install_singbox() {
    local version="$1" installed
    installed=$(get_installed_version || true)
    if [[ "$installed" == "$version" ]]; then
        log "sing-box v$version 已经是最新，无需重装"
        return 0
    fi
    [[ -n "$installed" ]] && info "由 v$installed 升级到 v$version" || info "安装 sing-box v$version"

    local tmp; tmp=$(mktemp -d)
    local orig_dir="$PWD"
    cd "$tmp" || { rm -rf "$tmp"; return 1; }
    local rc=0
    case "$PKG" in
        deb)
            # 上游 deb 架构名：amd64 / arm64 / armhf(armv7) / armel(armv6)
            local deb_arch="$ARCH"
            case "$ARCH" in armv7) deb_arch="armhf" ;; armv6) deb_arch="armel" ;; esac
            local deb="sing-box_${version}_linux_${deb_arch}.deb"
            download_binary "https://github.com/$REPO/releases/download/v${version}/$deb" "$deb" || rc=1
            if [[ $rc -eq 0 ]]; then dpkg -i "$deb" || apt-get install -f -y -qq || rc=1; fi
            ;;
        rpm)
            # 上游 rpm 文件名：sing-box_<版本>_linux_<x86_64|aarch64|armv7hl|armv6hl>.rpm
            local rpm_arch=""
            case "$ARCH" in
                amd64) rpm_arch="x86_64" ;; arm64) rpm_arch="aarch64" ;;
                armv7) rpm_arch="armv7hl" ;; armv6) rpm_arch="armv6hl" ;;
            esac
            local rpm="sing-box_${version}_linux_${rpm_arch}.rpm"
            download_binary "https://github.com/$REPO/releases/download/v${version}/$rpm" "$rpm" || rc=1
            if [[ $rc -eq 0 ]]; then rpm -Uvh "$rpm" || dnf install -y "./$rpm" || rc=1; fi
            ;;
        tar|apk|arch)
            install_singbox_tar "$version" || rc=1
            ;;
        *)
            install_singbox_tar "$version" || rc=1
            ;;
    esac
    # deb/rpm 把二进制装在 /usr/bin，但 systemd 和本脚本都用 $BIN_PATH；
    # 同步一份过去，顺带覆盖 /usr/local/bin 里残留的坏二进制。
    if [[ $rc -eq 0 && ( "$PKG" == "deb" || "$PKG" == "rpm" ) && -x /usr/bin/sing-box ]]; then
        install -m 755 /usr/bin/sing-box "$BIN_PATH" || rc=1
    fi
    if [[ $rc -eq 0 ]] && ! "$BIN_PATH" version >/dev/null 2>&1; then
        warn "$BIN_PATH 无法执行，改用 tar 包重装（按架构/libc 选包）"
        install_singbox_tar "$version" || rc=1
    fi
    if [[ $rc -eq 0 ]] && ! verify_singbox_bin; then
        rc=1
    fi
    cd "$orig_dir" 2>/dev/null || true
    rm -rf "$tmp"
    if [[ $rc -ne 0 ]]; then
        err "sing-box v$version 下载/安装/验证失败"
        return 1
    fi
    log "sing-box v$(get_installed_version) 安装完成"
    return 0
}

# ================= 8. 证书 =================
ensure_cert() {
    local cert="$CONFIG_DIR/cert/cert.pem" key="$CONFIG_DIR/cert/key.pem"
    if [[ ! -f "$cert" || ! -f "$key" ]]; then
        openssl req -x509 -newkey rsa:2048 -keyout "$key" -out "$cert" -days 3650 -nodes \
            -subj "/CN=${SNI:-www.microsoft.com}" >/dev/null 2>&1
        chmod 600 "$key"; chmod 644 "$cert"
        # 日志走 stderr：返回值靠 stdout 捕获，info 混进 stdout 会导致 JSON 非法（v2.2 实测踩过的坑）
        info "已生成自签证书 $cert（客户端需 allow insecure / 跳过验证）" >&2
    fi
    echo "$cert $key"
}

ensure_cert_200() {
    local cert200="$CONFIG_DIR/cert/cert_200.pem" key="$CONFIG_DIR/cert/key.pem"
    local sni="${SNI:-www.microsoft.com}"
    local cur_san=""
    if [[ -f "$cert200" ]]; then
        cur_san=$(openssl x509 -noout -ext subjectAltName -in "$cert200" 2>/dev/null | grep -o 'DNS:[^,]*' | head -1 | cut -d: -f2 || true)
    fi
    if [[ ! -f "$cert200" ]] || ! openssl x509 -checkend 0 -noout -in "$cert200" >/dev/null 2>&1 || [[ "$cur_san" != "$sni" ]]; then
        openssl req -x509 -new -key "$key" -out "$cert200" -days 200 -nodes \
            -subj "/CN=$sni" -addext "subjectAltName=DNS:$sni" >/dev/null 2>&1
        chmod 644 "$cert200"
        info "已生成 Naive 专用 200 天自签证书 $cert200（SAN=$sni，到期需重跑 generate-config 刷新）" >&2
    fi
    echo "$cert200"
}

# ================= 9. 配置生成 =================
# 生成上下文：下面这些全局变量由 generate_config 填好，各协议的 gen_inbound_* 直接读，
# 避免每个函数传十几个参数。gen_inbound_* 的参数统一为：监听端口 链接端口 short_id 输出文件。
protocols_arr=()                                  # 本次选中的协议（归一化后，顺序即端口顺序）
ports_arr=()                                      # --ports 逐个指定端口（可空位）
map_arr=()                                        # --port-map 外网映射端口（可空位）
effective_ports=()                                # 本次生效监听端口（与 protocols_arr 对齐，prepare_effective_ports 填）
sni=""                                            # 生效的 SNI
vless_domain=""                                   # VLESS-WS 的域名（CDN 的 SNI/Host）
server_ip=""                                      # 链接里用的服务器地址
uuid=""                                           # 统一凭证，7 协议共用
hy2_obfs_password=""                              # Hy2 混淆密码（每次生成随机）
priv=""                                           # Reality 私钥（xtls/anytls 共用）
pub=""                                            # Reality 公钥（写进链接）
cert=""                                           # 自签证书路径
key=""                                            # 自签证书私钥路径
cert200=""                                        # Naive 专用 200 天证书路径
cert_pubkey_sha256=""                             # 自签证书公钥 SHA256（base64），客户端 hy2/tuic 出站钉扎用
node_name=""                                      # 链接名后缀
ws_enabled="false"                                # vless-ws-tls 是否真的生成（开了 CDN/Argo 才生成）
gen_tmp=""                                        # 生成过程的临时目录（inbound 片段、links.txt）

protocols_include() {
    local p
    for p in "${protocols_arr[@]}"; do [[ "$p" == "$1" ]] && return 0; done
    return 1
}

# validate_protocols <逗号分隔的协议列表>：归一化+校验，结果填 protocols_arr；不支持的直接报错退出
validate_protocols() {
    protocols_arr=()
    local -a raw_arr=()
    IFS=',' read -ra raw_arr <<< "$1"
    local p norm
    for p in "${raw_arr[@]}"; do
        norm=$(normalize_protocol "$p")
        if is_supported_protocol "$norm"; then
            protocols_arr+=("$norm")
        else
            err "不支持的协议：$p（只留：xtls-reality / hysteria2 / tuic / vless-ws-tls / anytls-reality / naive / snell）"; exit 1
        fi
    done
}

# Reality 密钥只生成一次，xtls-reality 和 anytls-reality 共用
prepare_reality_keys() {
    if protocols_include xtls-reality || protocols_include anytls-reality; then
        local keys=""
        if [[ -n "${REALITY_PRIVATE:-}" ]]; then
            priv="${REALITY_PRIVATE:-}"
            warn "使用上次保存的 REALITY_PRIVATE，PublicKey 需自行确认"
            pub="${REALITY_PUBLIC:-FROM_PRIVATE_KEY}"
        else
            keys=$("$BIN_PATH" generate reality-keypair 2>/dev/null || true)
            # grep 无匹配时 pipefail 会让赋值失败、set -e 静默退出，必须 || true 兜住
            priv=$(echo "$keys" | grep PrivateKey | awk '{print $2}' || true)
            pub=$(echo "$keys" | grep PublicKey | awk '{print $2}' || true)
            if [[ -z "$priv" ]]; then
                if ! "$BIN_PATH" version >/dev/null 2>&1; then
                    verify_singbox_bin
                    err "无法生成 Reality 密钥：sing-box 二进制跑不起来。先重跑 install 修复二进制，再重跑 generate-config"
                    exit 1
                fi
                priv=$(openssl rand -base64 32 | tr -d '\n'); pub="NEED_GENERATE"
            fi
        fi
    fi
    return 0
}

prepare_certs() {
    if protocols_include hysteria2 || protocols_include tuic || protocols_include vless-ws-tls || protocols_include naive; then
        read -r cert key <<< "$(ensure_cert)"
        cert_pubkey_sha256=$( (openssl x509 -in "$cert" -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform der 2>/dev/null | openssl dgst -sha256 -binary 2>/dev/null | openssl enc -base64 2>/dev/null | tr -d '\n') || true)
        # 分享链接 pinSHA256 = 叶子证书指纹十六进制（sing-box.json 出站 certificate_public_key_sha256 用公钥 base64）
        cert_pubkey_sha256_hex=$( (openssl x509 -in "$cert" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f') || true)
    fi
    if protocols_include naive; then
        cert200=$(ensure_cert_200)
    fi
}

# legacy_ports_for <协议列表> <旧起始端口> <旧双开 true/false>：旧版布局的端口列表（迁移用）
legacy_ports_for() {
    local -a arr=() out=()
    IFS=',' read -ra arr <<< "$1"
    local proto idx port
    for proto in "${arr[@]}"; do
        idx=$(protocol_index "$proto") || idx=0
        port=$(($2 + idx))
        if [[ "$proto" == "hysteria2" && "$3" == "true" ]]; then port="$2"; fi
        out+=("$port")
    done
    local IFS=','; echo "${out[*]}"
}

# old_cf_ports_for <协议列表>：v6.1 之前 CF 布局的端口（snell=23456），迁移沿用
old_cf_ports_for() {
    local -a arr=() out=() old_cf=(443 443 8443 2096 2053 2083 23456)
    IFS=',' read -ra arr <<< "$1"
    local proto idx
    for proto in "${arr[@]}"; do
        idx=$(protocol_index "$(normalize_protocol "$proto")") || idx=0
        out+=("${old_cf[idx]}")
    done
    local IFS=','; echo "${out[*]}"
}

# default_ports_for <协议列表>：CF443系默认端口列表（与协议顺序对齐）
default_ports_for() {
    local -a arr=() out=()
    IFS=',' read -ra arr <<< "$1"
    local proto
    for proto in "${arr[@]}"; do out+=("$(protocol_cf_port "$(normalize_protocol "$proto")")"); done
    local IFS=','; echo "${out[*]}"
}

# remap_ports_for <旧协议列表> <旧端口列表> <新协议列表>：按协议名重映射，新增协议空位（=默认）
remap_ports_for() {
    local -a old_arr=() old_ports=() new_arr=() out=()
    IFS=',' read -ra old_arr <<< "$1"
    IFS=',' read -ra old_ports <<< "$2"
    IFS=',' read -ra new_arr <<< "$3"
    local proto j found
    for proto in "${new_arr[@]}"; do
        found=""
        for j in "${!old_arr[@]}"; do
            if [[ "$(normalize_protocol "${old_arr[j]}")" == "$(normalize_protocol "$proto")" ]]; then found="${old_ports[j]:-}"; break; fi
        done
        out+=("$found")
    done
    local IFS=','; echo "${out[*]}"
}

# ports_list_valid <端口列表> <协议列表>：个数/范围/同传输重复校验，空位=默认端口
ports_list_valid() {
    local list="${1// /}" protos="$2"
    local -a parr=() ports=() eff=()
    IFS=',' read -ra parr <<< "$protos"
    if [[ -n "$list" ]]; then IFS=',' read -ra ports <<< "$list"; fi
    [[ ${#ports[@]} -le ${#parr[@]} ]] || return 1
    local i j port t1 t2
    for i in "${!parr[@]}"; do
        port="${ports[i]:-}"
        if [[ -n "$port" ]]; then
            [[ "$port" =~ ^[0-9]+$ ]] || return 1
            [[ "$port" -ge 1 && "$port" -le 65535 ]] || return 1
        else
            port=$(protocol_cf_port "$(normalize_protocol "${parr[i]}")")
        fi
        # Argo 本机回源/订阅服务端口不能被其它协议占
        if [[ "$port" == "$ARGO_ORIGIN_PORT" && "$(normalize_protocol "${parr[i]}")" != "vless-ws-tls" ]]; then return 1; fi
        if [[ "$port" == "$SUBSCRIBE_PORT" || "$port" == "$ARGO_METRICS_PORT_WS" ]]; then return 1; fi
        eff+=("$port")
    done
    for i in "${!parr[@]}"; do
        for j in "${!parr[@]}"; do
            [[ $j -gt $i ]] || continue
            [[ "${eff[i]}" == "${eff[j]}" ]] || continue
            t1=$(protocol_transport "$(normalize_protocol "${parr[i]}")")
            t2=$(protocol_transport "$(normalize_protocol "${parr[j]}")")
            # 同号只允许 TCP/UDP 互补（如 xtls/hy2 的 443、tuic/anytls 的 8443）
            if [[ "$t1" == "both" || "$t2" == "both" || "$t1" == "$t2" ]]; then return 1; fi
        done
    done
    return 0
}

# prepare_effective_ports：算出 effective_ports（与 protocols_arr 对齐）。
# 手动列表（--ports / 沿用旧端口）优先，空位用 CF443系默认；子集变化时按协议名重映射。
prepare_effective_ports() {
    local cur_str; cur_str=$(join_by ',' "${protocols_arr[@]}")
    if [[ -n "${PORTS:-}" && "$CLI_PORTS_SET" == "0" && -n "${SAVED_PROTOCOLS:-}" && "$SAVED_PROTOCOLS" != "$cur_str" ]]; then
        local remapped; remapped=$(remap_ports_for "$SAVED_PROTOCOLS" "$PORTS" "$cur_str")
        ports_arr=()
        IFS=',' read -ra ports_arr <<< "$remapped"
        # read 会丢尾部空位，补齐到协议个数，保证落盘对齐
        while [[ ${#ports_arr[@]} -lt ${#protocols_arr[@]} ]]; do ports_arr+=(""); done
    fi
    if ! ports_list_valid "$(local IFS=','; echo "${ports_arr[*]}")" "$cur_str"; then
        err "端口列表非法：${PORTS:-}（--ports 需与协议顺序对齐、空位=默认、1-65535、同传输不重复）"; exit 1
    fi
    effective_ports=()
    local i proto port
    for i in "${!protocols_arr[@]}"; do
        proto="${protocols_arr[i]}"
        port="${ports_arr[i]:-}"
        [[ -n "$port" ]] || port=$(protocol_cf_port "$proto")
        effective_ports+=("$port")
    done
    # PORTS 只存手动/沿用列表（空位保留）；全空归一化为空，save_last_args 不落盘
    local joined; joined=$(local IFS=','; echo "${ports_arr[*]}")
    joined="${joined%"${joined##*[!,-]}"}"   # 去尾部逗号
    if [[ "$joined" =~ ^,+$ ]]; then joined=""; fi
    PORTS="$joined"
    return 0
}

# normalize_port_map：port-map 按内网端口去重。服务商 NAT 按内网端口映射
# （如 59876->443 TCP+UDP 一起），共用同一内网端口的协议（xtls 443/TCP 与
# hy2 443/UDP、anytls 8443/TCP 与 tuic 8443/UDP）必须共用同一外网端口。
# 旧逐协议填法（同内网端口填了不同外网端口）以第一个非空值为准自动纠正并
# warn——选自动纠正而非报错，是为了旧 last-args 重跑能直接迁移、不中断安装。
# vless-ws-tls 链接走 CDN/Argo，外网映射对它无意义，映射位清空不占位。
# 结果写回 map_arr 与 PORT_MAP（落盘即纠正后的值）。
normalize_port_map() {
    [[ -n "${PORT_MAP:-}" ]] || return 0
    local i proto internal ext
    local -A canon=()
    # 第一遍：每个内网端口取第一个非空外网端口为基准，并校验格式
    for i in "${!protocols_arr[@]}"; do
        proto="${protocols_arr[i]}"
        [[ "$proto" == "vless-ws-tls" ]] && continue
        internal="${effective_ports[i]}"
        ext="${map_arr[i]:-}"
        if [[ -n "$ext" ]]; then
            if ! [[ "$ext" =~ ^[0-9]+$ ]] || [[ "$ext" -lt 1 || "$ext" -gt 65535 ]]; then
                err "--port-map 外网端口非法：$ext（$proto，须 1-65535 或空位）"; exit 1
            fi
            [[ -z "${canon[$internal]:-}" ]] && canon[$internal]="$ext"
        fi
    done
    # 第二遍：同内网端口统一到基准值，不同的 warn 纠正；ws 清空
    for i in "${!protocols_arr[@]}"; do
        proto="${protocols_arr[i]}"
        if [[ "$proto" == "vless-ws-tls" ]]; then
            if [[ -n "${map_arr[i]:-}" ]]; then
                warn "vless-ws-tls 走 CDN/Argo 不占 NAT 映射位，已忽略其外网端口 ${map_arr[i]}"
                map_arr[i]=""
            fi
            continue
        fi
        internal="${effective_ports[i]}"
        ext="${map_arr[i]:-}"
        if [[ -n "${canon[$internal]:-}" && "$ext" != "${canon[$internal]}" ]]; then
            if [[ -n "$ext" ]]; then
                warn "port-map 纠正：$proto 与同内网端口 $internal 的协议共用外网端口 ${canon[$internal]}（原填 $ext 已改，服务商按内网端口映射）"
            fi
            map_arr[i]="${canon[$internal]}"
        fi
    done
    while [[ ${#map_arr[@]} -lt ${#protocols_arr[@]} ]]; do map_arr+=(""); done
    local joined; joined=$(local IFS=','; echo "${map_arr[*]}")
    joined="${joined%"${joined##*[!,-]}"}"
    if [[ "$joined" =~ ^,+$ ]]; then joined=""; fi
    PORT_MAP="$joined"
    return 0
}

# resolve_listen_port <协议> <下标>：输出该协议生效监听端口（先跑 prepare_effective_ports）
resolve_listen_port() {
    local proto="$1" i="$2"
    if [[ -n "${effective_ports[$i]:-}" ]]; then echo "${effective_ports[$i]}"
    else protocol_cf_port "$proto"; fi
}

ports_label() {
    if [[ -n "${PORTS:-}" ]]; then echo "手动/沿用端口（$PORTS，空位=默认）"
    else echo "CF443系默认"; fi
}

# ---- 各协议 inbound + 订阅链接 + client-info（防火墙放行统一在 open_protocol_firewall）----
gen_inbound_xtls_reality() {
    local port="$1" link_port="$2" shortid="$3" f="$4"
    # 只留 vision：flow=xtls-rprx-vision，不写 multiplex 字段
    cat > "$f" <<EOF
{"type":"vless","tag":"xtls-reality","listen":"::","listen_port":$port,"tcp_fast_open":true,"users":[{"uuid":"$uuid","flow":"xtls-rprx-vision"}],"tls":{"enabled":true,"server_name":"$sni","reality":{"enabled":true,"handshake":{"server":"$sni","server_port":443},"private_key":"$priv","short_id":["$shortid"]}}}
EOF
    jq -n --arg tag "$node_name-xtls-reality" --arg server "$server_ip" --argjson port "$link_port" \
        --arg uuid "$uuid" --arg sni "$sni" --arg pbk "$pub" --arg sid "$shortid" \
        '{type:"vless",tag:$tag,server:$server,server_port:$port,uuid:$uuid,flow:"xtls-rprx-vision",tls:{enabled:true,server_name:$sni,utls:{enabled:true,fingerprint:"chrome"},reality:{enabled:true,public_key:$pbk,short_id:$sid}}}' \
        > "$gen_tmp/outbound-xtls-reality.json"
    echo "vless://$uuid@$server_ip:$link_port?encryption=none&flow=xtls-rprx-vision&security=reality&sni=$sni&fp=chrome&pbk=$pub&sid=$shortid&type=tcp&headerType=none#$node_name_enc-xtls-reality" >> "$gen_tmp/links.txt"
    { echo "协议：XTLS + Reality（只留 vision 流控）"; echo "地址：$server_ip 端口：$port UUID：$uuid SNI：$sni PublicKey：$pub ShortId：$shortid"; echo ""; } >> "$CONFIG_DIR/sub/subscription-info.txt"
}

gen_inbound_hysteria2() {
    local port="$1" link_port="$2" shortid="$3" f="$4"
    local obfs_block=""
    if [[ "$HY2_OBFS" == "gecko" ]]; then
        obfs_block=",\"obfs\":{\"type\":\"gecko\",\"password\":\"$hy2_obfs_password\",\"min_packet_size\":512,\"max_packet_size\":1200}"
    elif [[ "$HY2_OBFS" == "salamander" ]]; then
        obfs_block=",\"obfs\":{\"type\":\"salamander\",\"password\":\"$hy2_obfs_password\"}"
    fi
    local bw_block=""
    if [[ -n "$HY2_UP" ]]; then bw_block="$bw_block,\"up_mbps\":$HY2_UP"; fi
    if [[ -n "$HY2_DOWN" ]]; then bw_block="$bw_block,\"down_mbps\":$HY2_DOWN"; fi
    local realm_block=""
    if [[ "${HY2_REALM:-false}" == "true" ]]; then
        local stun_json
        stun_json=$(printf '%s' "$HY2_REALM_STUN" | jq -R 'split(",") | map(select(length > 0))')
        realm_block=",\"realm\":{\"server_url\":\"$HY2_REALM_URL\",\"token\":\"$HY2_REALM_TOKEN\",\"realm_id\":\"${HY2_REALM_ID:-$uuid}\",\"stun_servers\":$stun_json}"
    fi
    cat > "$f" <<EOF
{"type":"hysteria2","tag":"hysteria2","listen":"::","listen_port":$port$bw_block,"users":[{"password":"$uuid"}],"ignore_client_bandwidth":false,"idle_timeout":"60s","keep_alive_period":"15s"$obfs_block$realm_block,"tls":{"enabled":true,"server_name":"$sni","alpn":["h3"],"certificate_path":"$cert","key_path":"$key"}}
EOF
    # 客户端带宽与服务端上限对应：客户端上行=服务端接收上限 HY2_DOWN，下行=服务端发送上限 HY2_UP
    jq -n --arg tag "$node_name-hysteria2" --arg server "$server_ip" --argjson port "$link_port" \
        --arg uuid "$uuid" --arg sni "$sni" --arg obfs "$HY2_OBFS" --arg obfspw "$hy2_obfs_password" \
        --argjson up "${HY2_DOWN:-0}" --argjson down "${HY2_UP:-0}" --arg hopping "$HY2_HOPPING" \
        --arg pin "$cert_pubkey_sha256" \
        --arg realm "${HY2_REALM:-false}" --arg realm_url "$HY2_REALM_URL" --arg realm_token "$HY2_REALM_TOKEN" \
        --arg realm_id "${HY2_REALM_ID:-$uuid}" --arg realm_stun "$HY2_REALM_STUN" \
        '{type:"hysteria2",tag:$tag,password:$uuid}
         + (if $realm == "true" then {realm:{server_url:$realm_url,token:$realm_token,realm_id:$realm_id,stun_servers:($realm_stun | split(",") | map(select(length > 0)))}} else {server:$server,server_port:$port} end)
         + (if $up > 0 then {up_mbps:$up} else {} end)
         + (if $down > 0 then {down_mbps:$down} else {} end)
         + (if $hopping != "" then {server_ports:[$hopping],hop_interval:"30s"} else {} end)
         + (if $obfs != "none" then {obfs:({type:$obfs,password:$obfspw} + (if $obfs == "gecko" then {min_packet_size:512,max_packet_size:1200} else {} end))} else {} end)
         + {tls:({enabled:true,server_name:$sni,alpn:["h3"]} + (if $pin != "" then {certificate_public_key_sha256:[$pin]} else {insecure:true} end))}' \
        > "$gen_tmp/outbound-hysteria2.json"
    local hy2_link="hysteria2://$uuid@$server_ip:$link_port?sni=$sni"
    if [[ -n "$cert_pubkey_sha256" ]]; then hy2_link="$hy2_link&pinSHA256=$cert_pubkey_sha256_hex"; else hy2_link="$hy2_link&insecure=1"; fi
    if [[ -n "$HY2_HOPPING" ]]; then hy2_link="$hy2_link&mport=${HY2_HOPPING/:/-}"; fi
    if [[ "$HY2_OBFS" != "none" ]]; then hy2_link="$hy2_link&obfs=$HY2_OBFS&obfs-password=$hy2_obfs_password"; fi
    echo "${hy2_link}#$node_name_enc-hysteria2" >> "$gen_tmp/links.txt"
    { echo "协议：Hysteria2（UDP，obfs=$HY2_OBFS，无伪装页）"; echo "地址：$server_ip 端口：$port 密码：$uuid SNI：$sni 混淆密码：$hy2_obfs_password"; if [[ "$HY2_OBFS" == "gecko" ]]; then echo "注意：gecko 需客户端 sing-box >=1.14 或 Mihomo >=1.19.34，v2rayNG 会按 salamander 解析而失败"; fi; if [[ -n "$HY2_HOPPING" ]]; then echo "端口跳跃：$HY2_HOPPING"; fi; if [[ "${HY2_REALM:-false}" == "true" ]]; then echo "Realm 打洞：server_url=$HY2_REALM_URL token=$HY2_REALM_TOKEN realm_id=${HY2_REALM_ID:-$uuid} stun=$HY2_REALM_STUN"; echo "注意：普通 hysteria2:// 分享链接不带 realm（上面链接是直连地址，无公网入口时连不上）；realm 客户端请用 sing-box.json 的 hysteria2 出站，或在 Mihomo 里加 realm-opts: {enable: true, server-url: $HY2_REALM_URL, token: $HY2_REALM_TOKEN, realm-id: ${HY2_REALM_ID:-$uuid}, stun-servers: [$HY2_REALM_STUN]}；v2rayN 可填 Hy2RealmUrl: realm://$HY2_REALM_TOKEN@${HY2_REALM_URL#https://}/${HY2_REALM_ID:-$uuid}（stun 参数按需加）"; fi; echo ""; } >> "$CONFIG_DIR/sub/subscription-info.txt"
}

gen_inbound_tuic() {
    local port="$1" link_port="$2" shortid="$3" f="$4"
    cat > "$f" <<EOF
{"type":"tuic","tag":"tuic","listen":"::","listen_port":$port,"users":[{"uuid":"$uuid","password":"$uuid"}],"congestion_control":"bbr","zero_rtt_handshake":false,"heartbeat":"10s","idle_timeout":"60s","keep_alive_period":"15s","tls":{"enabled":true,"server_name":"$sni","alpn":["h3"],"certificate_path":"$cert","key_path":"$key"}}
EOF
    jq -n --arg tag "$node_name-tuic" --arg server "$server_ip" --argjson port "$link_port" \
        --arg uuid "$uuid" --arg sni "$sni" --arg pin "$cert_pubkey_sha256" \
        '{type:"tuic",tag:$tag,server:$server,server_port:$port,uuid:$uuid,password:$uuid,congestion_control:"bbr",udp_relay_mode:"native",zero_rtt_handshake:false,heartbeat:"10s",tls:({enabled:true,server_name:$sni,alpn:["h3"]} + (if $pin != "" then {certificate_public_key_sha256:[$pin]} else {insecure:true} end))}' \
        > "$gen_tmp/outbound-tuic.json"
    local tuic_link="tuic://$uuid:$uuid@$server_ip:$link_port?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=$sni"
    if [[ -n "$cert_pubkey_sha256" ]]; then tuic_link="$tuic_link&pinSHA256=$cert_pubkey_sha256_hex"; else tuic_link="$tuic_link&allow_insecure=1"; fi
    echo "${tuic_link}#$node_name_enc-tuic" >> "$gen_tmp/links.txt"
    { echo "协议：TUIC v5（UDP + QUIC，BBR，zero_rtt=false）"; echo "地址：$server_ip 端口：$port UUID：$uuid 密码：$uuid SNI：$sni"; echo ""; } >> "$CONFIG_DIR/sub/subscription-info.txt"
}

gen_inbound_vless_ws_tls() {
    local port="$1" link_port="$2" shortid="$3" f="$4"
    # WS 路径 /<uuid>-vless，max_early_data=2560，TLS 1.3，multiplex 开启
    local ws_path="/${uuid}-vless"
    if [[ "$ARGO_ENABLED" == "true" ]]; then
        # 本机纯 WS（127.0.0.1:18081，不带 TLS）：cloudflared 回源就是它，TLS 在 CF 边缘。
        cat > "$f" <<EOF
{"type":"vless","tag":"vless-ws-tls","listen":"127.0.0.1","listen_port":18081,"users":[{"uuid":"$uuid"}],"transport":{"type":"ws","path":"$ws_path","max_early_data":2560,"early_data_header_name":"Sec-WebSocket-Protocol"},"multiplex":{"enabled":true,"padding":true}}
EOF
        if [[ "$ARGO_ENABLED" == "true" ]]; then
            { echo "协议：VLESS + WS + TLS（Argo 隧道：cloudflared 回源到本机 18081，类型：$ARGO_TYPE，隧道域名：${ARGO_DOMAIN_EFF:-TRY_CLOUDFLARE_WS（临时隧道）}）"; echo ""; } >> "$CONFIG_DIR/sub/subscription-info.txt"
        fi
    else
        cat > "$f" <<EOF
{"type":"vless","tag":"vless-ws-tls","listen":"::","listen_port":$port,"tcp_fast_open":true,"users":[{"uuid":"$uuid"}],"transport":{"type":"ws","path":"$ws_path","max_early_data":2560,"early_data_header_name":"Sec-WebSocket-Protocol"},"tls":{"enabled":true,"server_name":"$vless_domain","min_version":"1.3","max_version":"1.3","certificate_path":"$cert","key_path":"$key"},"multiplex":{"enabled":true,"padding":true}}
EOF
        { echo "协议：VLESS + WS + TLS（CDN 回源入站，无直连链接）"; echo "地址：$server_ip 端口：$port UUID：$uuid 域名/SNI：$vless_domain WS 路径：$ws_path（自签证书，客户端需 allow insecure）"; echo ""; } >> "$CONFIG_DIR/sub/subscription-info.txt"
    fi
    if [[ "$ARGO_ENABLED" == "true" ]]; then
        jq -n --arg tag "$node_name-vless-ws-tls-argo" --arg server "${ARGO_DOMAIN_EFF:-TRY_CLOUDFLARE_WS}" \
            --arg uuid "$uuid" --arg path "$ws_path" \
            '{type:"vless",tag:$tag,server:$server,server_port:443,uuid:$uuid,tls:{enabled:true,server_name:$server,utls:{enabled:true,fingerprint:"chrome"}},transport:{type:"ws",path:$path,headers:{Host:$server},max_early_data:2560,early_data_header_name:"Sec-WebSocket-Protocol"},multiplex:{enabled:true,padding:true}}' \
            > "$gen_tmp/outbound-vless-ws-tls.json"
    elif [[ -n "$CDN_HOST" ]]; then
        jq -n --arg tag "$node_name-vless-ws-tls-cdn" --arg server "$CDN_HOST" --argjson port "$CDN_PORT" \
            --arg uuid "$uuid" --arg sni "$vless_domain" --arg path "$ws_path" \
            '{type:"vless",tag:$tag,server:$server,server_port:$port,uuid:$uuid,tls:{enabled:true,server_name:$sni,utls:{enabled:true,fingerprint:"chrome"}},transport:{type:"ws",path:$path,headers:{Host:$sni},max_early_data:2560,early_data_header_name:"Sec-WebSocket-Protocol"},multiplex:{enabled:true,padding:true}}' \
            > "$gen_tmp/outbound-vless-ws-tls.json"
    fi
    if [[ -n "$CDN_HOST" ]]; then
        # CDN 优选链接：连 CDN 地址:CDN_PORT，SNI/Host 仍是自己的域名；服务端入站不变
        echo "vless://$uuid@$CDN_HOST:$CDN_PORT?encryption=none&security=tls&sni=$vless_domain&fp=chrome&type=ws&host=$vless_domain&path=%2F${uuid}-vless#$node_name_enc-vless-ws-tls-cdn" >> "$gen_tmp/links.txt"
        { echo "  CDN 优选链接：$CDN_HOST:$CDN_PORT（SNI/Host=$vless_domain，需 Cloudflare 橙色云朵 + Origin Rule 回源到端口 $port）"; echo ""; } >> "$CONFIG_DIR/sub/subscription-info.txt"
    fi
    if [[ "$ARGO_ENABLED" == "true" ]]; then
        # Argo 链接：连隧道域名:443，SNI/Host 都是隧道域名，Cloudflare 真证书，不用 allowInsecure
        local argo_server="${ARGO_DOMAIN_EFF:-TRY_CLOUDFLARE_WS}"
        echo "vless://$uuid@$argo_server:443?encryption=none&security=tls&sni=$argo_server&fp=chrome&type=ws&host=$argo_server&path=%2F${uuid}-vless#$node_name_enc-vless-ws-tls-argo" >> "$gen_tmp/links.txt"
        { echo "  Argo 隧道链接：$argo_server:443（类型：$ARGO_TYPE）"; echo ""; } >> "$CONFIG_DIR/sub/subscription-info.txt"
    fi
}

gen_inbound_anytls_reality() {
    local port="$1" link_port="$2" shortid="$3" f="$4"
    # AnyTLS 用 Reality 形态：tls 里加 reality，与 xtls 共用同一对 Reality 密钥
    cat > "$f" <<EOF
{"type":"anytls","tag":"anytls-reality","listen":"::","listen_port":$port,"tcp_fast_open":true,"users":[{"password":"$uuid"}],"tls":{"enabled":true,"server_name":"$sni","reality":{"enabled":true,"handshake":{"server":"$sni","server_port":443},"private_key":"$priv","short_id":["$shortid"]}}}
EOF
    jq -n --arg tag "$node_name-anytls-reality" --arg server "$server_ip" --argjson port "$link_port" \
        --arg uuid "$uuid" --arg sni "$sni" --arg pbk "$pub" --arg sid "$shortid" \
        '{type:"anytls",tag:$tag,server:$server,server_port:$port,password:$uuid,tls:{enabled:true,server_name:$sni,utls:{enabled:true,fingerprint:"chrome"},reality:{enabled:true,public_key:$pbk,short_id:$sid}}}' \
        > "$gen_tmp/outbound-anytls-reality.json"
    echo "anytls://$uuid@$server_ip:$link_port?security=reality&sni=$sni&pbk=$pub&sid=$shortid&fp=chrome#$node_name_enc-anytls-reality" >> "$gen_tmp/links.txt"
    { echo "协议：AnyTLS + Reality"; echo "地址：$server_ip 端口：$port 密码：$uuid SNI：$sni PublicKey：$pub ShortId：$shortid"; echo ""; } >> "$CONFIG_DIR/sub/subscription-info.txt"
}

gen_inbound_naive() {
    local port="$1" link_port="$2" shortid="$3" f="$4"
    # naive：username=password=UUID，不写 network 即 TCP+UDP 都开
    # （http2 走 TCP、quic 走 UDP），TLS 用 200 天自签证书 cert_200.pem
    cat > "$f" <<EOF
{"type":"naive","tag":"naive","listen":"::","listen_port":$port,"tcp_fast_open":true,"quic_congestion_control":"bbr","users":[{"username":"$uuid","password":"$uuid"}],"tls":{"enabled":true,"certificate_path":"$cert200","key_path":"$key"}}
EOF
    jq -n --arg tag2 "$node_name-naive-http2" --arg tagq "$node_name-naive-quic" \
        --arg server "$server_ip" --argjson port "$link_port" --arg uuid "$uuid" --arg sni "$sni" \
        --slurpfile certarr <(jq -R -s 'split("\n") | map(select(length > 0))' "$cert200") \
        '[{type:"naive",tag:$tag2,server:$server,server_port:$port,username:$uuid,password:$uuid,udp_over_tcp:true,quic:false,tls:{enabled:true,server_name:$sni,certificate:$certarr[0]}},
          {type:"naive",tag:$tagq,server:$server,server_port:$port,username:$uuid,password:$uuid,udp_over_tcp:false,quic:true,quic_congestion_control:"bbr",tls:{enabled:true,server_name:$sni,certificate:$certarr[0]}}]' \
        > "$gen_tmp/outbound-naive.json"
    local cert200_url
    cert200_url=$(jq -sRr @uri "$cert200")
    echo "naive+https://$uuid:$uuid@$server_ip:$link_port?uot=1&security=tls&sni=$sni&tls_certificate=$cert200_url#$node_name_enc-naive-http2" >> "$gen_tmp/links.txt"
    echo "naive+quic://$uuid:$uuid@$server_ip:$link_port?congestion_control=bbr&security=tls&sni=$sni&tls_certificate=$cert200_url#$node_name_enc-naive-quic" >> "$gen_tmp/links.txt"
    { echo "协议：NaiveProxy（TCP http2 + UDP quic 两条链接）"; echo "地址：$server_ip 端口：$port 用户名：$uuid 密码：$uuid SNI：$sni"; echo "证书：$cert200（200 天自签，链接里已带 tls_certificate 钉住；到期后重跑 generate-config 刷新，记得带原 --uuid）"; echo "注意：不是所有客户端都支持 naive，v2rayN / Shadowrocket 可用，Clash 系一般不行；sing-box 客户端需要带 cronet 库的构建，官方标准包会报 cronet: library not found"; echo ""; } >> "$CONFIG_DIR/sub/subscription-info.txt"
}

gen_inbound_snell() {
    local port="$1" link_port="$2" shortid="$3" f="$4"
    # Snell v6，psk=UUID（36 字节，符合 12-255 字节要求），mode=default。
    # 入站只听 TCP（sing-box 1.14 无 network 字段可开 UDP 监听，实测 unknown
    # field）；标准 v6 的 UDP 是 over TCP 中继，链接 udp=1 是客户端中继开关，
    # 与实际一致，保留。NAT 映射只需 TCP。
    cat > "$f" <<EOF
{"type":"snell","tag":"snell","listen":"::","listen_port":$port,"tcp_fast_open":true,"version":6,"psk":"$uuid","mode":"default"}
EOF
    jq -n --arg tag "$node_name-snell" --arg server "$server_ip" --argjson port "$link_port" --arg uuid "$uuid" \
        '{type:"snell",tag:$tag,server:$server,server_port:$port,version:6,psk:$uuid,mode:"default",reuse:true}' \
        > "$gen_tmp/outbound-snell.json"
    local snell_b64
    snell_b64=$(printf 'chacha20-ietf-poly1305:%s@%s:%s' "$uuid" "$server_ip" "$link_port" | base64 -w0 2>/dev/null || printf 'chacha20-ietf-poly1305:%s@%s:%s' "$uuid" "$server_ip" "$link_port" | base64)
    echo "snell://$snell_b64?version=6&mode=default&reuse=1&udp=1#$node_name_enc-snell" >> "$gen_tmp/links.txt"
    { echo "协议：Snell v6（TCP，UDP over TCP 中继）"; echo "地址：$server_ip 端口：$port PSK：$uuid（mode=default）"; echo ""; } >> "$CONFIG_DIR/sub/subscription-info.txt"
}


# ---- 完整客户端配置（仿 fscarmen：外部订阅模板 + 出站注入）----
# fscarmen 的机制：模板在外部仓库（本脚本默认 Maxrxf/client_template），sing-box 模板文件名为
# sing-box，脚本运行时 wget 拉取（经 GitHub 反代），模板 outbounds 里留
# "<OUTBOUND_REPLACE>" 占节点出站、分组 outbounds 里留 "<NODE_REPLACE>" 占节点
# tag 列表，脚本拼好出站 JSON 后 sed 替换占位符再 jq 格式化，产物写
# /etc/sing-box/subscribe/sing-box 经 nginx 订阅分发，sb -n 只展示 outbounds 段。
# 本脚本的差异：产物直接写 /etc/sing-box/sub/sing-box.json（无 nginx 订阅服务）；
# 合并用 jq 结构化注入不用 sed 拼 JSON；默认模板拉取后缓存，失败用缓存，
# 再失败用下面内嵌的等价模板（自有编写，不复制上游原文——上游仓库未声明许可证）。

# validate_client_template <文件>：合法 JSON 对象且含两个占位符才算可用模板
validate_client_template() {
    jq -e 'type == "object"
        and (.outbounds | type == "array")
        and ([.outbounds[] | select(. == "<OUTBOUND_REPLACE>")] | length >= 1)
        and ([.outbounds[] | select(type == "object") | (.outbounds // [])[] | select(. == "<NODE_REPLACE>")] | length >= 1)' \
        "$1" >/dev/null 2>&1
}

# write_embedded_client_template <输出文件>：内嵌等价模板兜底（dns/tun+mixed/分组/分流骨架）
write_embedded_client_template() {
    cat > "$1" <<'EOF'
{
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
EOF
}

# prepare_client_template：把本次要用的模板备到 $gen_tmp/client-template.json。
# 显式指定（--client-template / sb -d / last-args 里的自定义来源）失败返回 1，
# 调用方在写服务端配置前中止；默认模板拉取失败依次用缓存、内嵌模板，不阻塞安装。
prepare_client_template() {
    local out="$gen_tmp/client-template.json" fetched="$gen_tmp/client-template.fetch"
    local cache="$CONFIG_DIR/conf/client-template.json" cache_src="$CONFIG_DIR/.client-template-source"
    mkdir -p "$CONFIG_DIR/conf" "$CONFIG_DIR/sub" "$CONFIG_DIR/cert" "$CONFIG_DIR/log"
    if [[ -n "${CLIENT_TEMPLATE:-}" ]]; then
        if [[ "$CLIENT_TEMPLATE" == http://* || "$CLIENT_TEMPLATE" == https://* ]]; then
            if ! curl -fsSL --retry 2 --max-time 15 -o "$fetched" "$CLIENT_TEMPLATE" 2>/dev/null; then
                err "自定义客户端模板拉取失败：$CLIENT_TEMPLATE"
                return 1
            fi
        else
            if [[ ! -f "$CLIENT_TEMPLATE" ]]; then
                err "自定义客户端模板文件不存在：$CLIENT_TEMPLATE"
                return 1
            fi
            cp "$CLIENT_TEMPLATE" "$fetched" || { err "读取自定义客户端模板失败：$CLIENT_TEMPLATE"; return 1; }
        fi
        if ! validate_client_template "$fetched"; then
            err "自定义客户端模板非法：需为 JSON 对象，outbounds 含 \"<OUTBOUND_REPLACE>\" 且分组含 \"<NODE_REPLACE>\" 占位符（$CLIENT_TEMPLATE）"
            return 1
        fi
        cp "$fetched" "$out"
        CLIENT_TEMPLATE_SOURCE="自定义模板 $CLIENT_TEMPLATE"
        return 0
    fi
    if curl -fsSL --retry 2 --max-time 15 -o "$fetched" "$DEFAULT_CLIENT_TEMPLATE_URL" 2>/dev/null \
        && validate_client_template "$fetched"; then
        cp "$fetched" "$out"
        cp "$fetched" "$cache" && chmod 644 "$cache"
        printf '%s' "$DEFAULT_CLIENT_TEMPLATE_URL" > "$cache_src" && chmod 644 "$cache_src"
        CLIENT_TEMPLATE_SOURCE="默认模板 Maxrxf/client_template（已缓存到 client-template.json）"
        return 0
    fi
    # 缓存只认当前默认来源拉的：默认模板换过仓库时旧缓存（如 fscarmen 的）作废，
    # 拉取失败宁可用内嵌兜底也不用旧来源缓存。无来源记录的旧缓存同理作废。
    if [[ -f "$cache" && "$(cat "$cache_src" 2>/dev/null || true)" != "$DEFAULT_CLIENT_TEMPLATE_URL" ]]; then
        warn "缓存模板来源与当前默认模板（Maxrxf/client_template）不一致，已作废旧缓存"
        rm -f "$cache" "$cache_src"
    fi
    if [[ -f "$cache" ]] && validate_client_template "$cache"; then
        warn "默认客户端模板拉取失败，改用缓存模板 $cache"
        cp "$cache" "$out"
        CLIENT_TEMPLATE_SOURCE="缓存模板 client-template.json（默认模板拉取失败）"
        return 0
    fi
    warn "默认客户端模板拉取失败且无可用缓存，改用脚本内嵌等价模板"
    write_embedded_client_template "$out"
    CLIENT_TEMPLATE_SOURCE="内嵌等价模板（默认模板拉取失败且无缓存）"
    return 0
}

# generate_client_config：把各协议出站片段按选中顺序注入模板占位符，写 sing-box.json（600）。
# 合并用 jq 结构化完成；失败保留上一份 sing-box.json，不写半成品。
generate_client_config() {
    local -a frags=()
    local proto
    for proto in "${protocols_arr[@]}"; do
        [[ -f "$gen_tmp/outbound-$proto.json" ]] && frags+=("$gen_tmp/outbound-$proto.json")
    done
    if [[ ${#frags[@]} -eq 0 ]]; then
        warn "没有可注入的客户端出站，跳过 sing-box.json 生成"
        return 1
    fi
    local nodes_file="$gen_tmp/client-nodes.json" merged="$gen_tmp/client-merged.json"
    jq -s 'map(if type == "array" then .[] else . end)' "${frags[@]}" > "$nodes_file" || return 1
    jq --slurpfile nodes "$nodes_file" '
        ($nodes[0]) as $n | ($n | map(.tag)) as $tags
        | .outbounds |= map(
            if . == "<OUTBOUND_REPLACE>" then $n[]
            elif type == "object" and ((.outbounds // null) | type == "array")
            then .outbounds |= map(if . == "<NODE_REPLACE>" then $tags[] else . end)
            else . end)' \
        "$gen_tmp/client-template.json" > "$merged" || return 1
    jq -e '.outbounds | type == "array" and length > 0' "$merged" >/dev/null || return 1
    local tmp_out="$CONFIG_DIR/.client.json.tmp.$$"
    cp "$merged" "$tmp_out" || return 1
    chmod 600 "$tmp_out"
    mv "$tmp_out" "$CONFIG_DIR/sub/sing-box.json" || { rm -f "$tmp_out"; return 1; }
    log "已生成完整客户端配置 $CONFIG_DIR/sub/sing-box.json（模板来源：$CLIENT_TEMPLATE_SOURCE）"
    return 0
}

# 配置校验前置：新服务端配置写出后、其余产物与服务重启前先 sing-box check。
# 失败自动回滚最新备份并中止生成（调用方 generate 后才 start_service，中止即不重启，
# 旧服务进程继续按旧配置运行）；无备份则保留新配置在盘上但同样不重启，修好后重跑。
rollback_server_config() {
    local latest=""
    latest=$(ls -t "$CONFIG_FILE".bak.* 2>/dev/null | head -n 1 || true)
    if [[ -n "$latest" && -f "$latest" ]]; then
        cp "$latest" "$CONFIG_FILE"
        warn "已回滚服务端配置到备份 $latest，旧服务保持运行，未重启"
    else
        warn "无配置备份可回滚：新配置保留在 $CONFIG_FILE，旧服务进程未重启（仍按旧配置运行）；修复后重跑 generate-config"
    fi
}

validate_server_config() {
    if ! "$BIN_PATH" version >/dev/null 2>&1; then
        verify_singbox_bin
        err "新配置无法验证：sing-box 二进制跑不起来，与配置内容无关。修好二进制后重跑 generate-config 即可（凭证沿用）"
        rollback_server_config
        rm -rf "$gen_tmp"
        exit 1
    fi
    local check_out=""
    if ! check_out=$("$BIN_PATH" check -c "$CONFIG_FILE" 2>&1); then
        err "新服务端配置校验失败（$CONFIG_FILE），sing-box check 输出："
        [[ -n "$check_out" ]] && echo "$check_out" | tee -a "$LOG_FILE" >&2
        rollback_server_config
        rm -rf "$gen_tmp"
        exit 1
    fi
    log "服务端配置校验通过（sing-box check）"
}

# 客户端配置同样校验，但只 warn 不阻断服务端（模板问题不该拖垮服务端生成）。
validate_client_config() {
    local client_file="$CONFIG_DIR/sub/sing-box.json" check_out=""
    [[ -f "$client_file" ]] || return 0
    if ! check_out=$("$BIN_PATH" check -c "$client_file" 2>&1); then
        warn "客户端配置校验未通过（$client_file），服务端不受影响；sing-box check 输出："
        [[ -n "$check_out" ]] && echo "$check_out" | tee -a "$LOG_FILE" >&2
        return 0
    fi
    log "客户端配置校验通过（sing-box check）"
}

# 合并各协议 inbound、校验服务端配置、写订阅与 client-info、保存参数记忆
write_generated_outputs() {
    if [[ "${STATS:-true}" == "true" ]]; then
        # 本地流量统计：clash_api 只听回环 + 独立 secret；采样守护读 /connections 聚合。
        # 注意只动服务端 config，sing-box.json 模板自带的 experimental 不受影响。
        jq -s --arg ctrl "127.0.0.1:$STATS_PORT" --arg secret "$STATS_SECRET" \
            '{log:{level:"info",timestamp:true},inbounds:.,outbounds:[{type:"direct",tag:"direct"}],experimental:{clash_api:{external_controller:$ctrl,secret:$secret}}}' \
            "$gen_tmp"/inbound-*.json > "$CONFIG_FILE"
    else
        jq -s '{log:{level:"info",timestamp:true},inbounds:.,outbounds:[{type:"direct",tag:"direct"}]}' "$gen_tmp"/inbound-*.json > "$CONFIG_FILE"
    fi
    validate_server_config

    # 伪装方式一览，写进 client-info，免得以后忘了哪个协议靠什么伪装
    {
        echo "节点名：$node_name"
        echo "  xtls-reality / anytls-reality：无本地伪装页，靠 Reality 握手转发到 SNI 站伪装"
        echo "  hysteria2：无伪装页，靠混淆沉默抗探测"
        echo "  vless-ws-tls：无伪装页，只走 CDN/Argo 藏源站 IP"
        echo "  naive：本身就是 HTTPS 形态，未认证请求不会暴露代理身份"
        echo "  tuic / snell：无，没有 HTTP 层，无法在自己端口上提供网页"
        echo "端口：$(ports_label)"
        echo "完整客户端配置：$CONFIG_DIR/sub/sing-box.json（外部模板 + 出站注入，模板来源：${CLIENT_TEMPLATE_SOURCE:-默认}；含凭据，权限 600，勿外传）"
        if [[ "$ARGO_TUNNEL_ENABLED" == "true" && "$ARGO_TYPE" == "token" ]]; then
            echo "Argo 隧道：开（类型：token，订阅固定域名：$ARGO_DOMAIN，ws 临时域名：${ARGO_DOMAIN_EFF:-TRY_CLOUDFLARE_WS}）"
        else
            echo "Argo 隧道：$([ "$ARGO_TUNNEL_ENABLED" == "true" ] && echo "开（类型：$ARGO_TYPE，域名：${ARGO_DOMAIN_EFF:-临时隧道}）" || echo "关")"
        fi
        echo "流量统计：$([ "${STATS:-true}" == "true" ] && echo "开（sb -t 查看，sb -t reset 重置；本地 API 127.0.0.1:$STATS_PORT，纯本地不上报）" || echo "关（--stats true 或 sb -d 可开启）")"
        echo ""
    } >> "$CONFIG_DIR/sub/subscription-info.txt"

    save_last_args "$uuid" "$priv" "$pub"
    if [[ "$SUBSCRIBE" != "false" ]]; then
        cp "$gen_tmp/links.txt" "$CONFIG_DIR/sub/subscription.txt"
        base64 -w0 "$gen_tmp/links.txt" > "$CONFIG_DIR/sub/subscription.b64" 2>/dev/null || base64 "$gen_tmp/links.txt" > "$CONFIG_DIR/sub/subscription.b64"
        { echo "订阅文件：$CONFIG_DIR/sub/subscription.txt（明文，每行一个链接）"; echo "订阅 base64：$CONFIG_DIR/sub/subscription.b64（可直接贴给 V2rayN / Clash / Shadowrocket 导入）"; } >> "$CONFIG_DIR/sub/subscription-info.txt"
    fi
    if [[ -n "${PORT_MAP:-}" ]]; then
        { echo "端口映射（内网监听 -> 外网链接）：映射列表 $PORT_MAP（与协议顺序对齐，空位=同号；共用内网端口的协议共用外网端口，ws 走 Argo 不占位）"; echo ""; } >> "$CONFIG_DIR/sub/subscription-info.txt"
    fi
    # 订阅对外链接（经 Argo）：临时模式域名启动后由守护回填 TRY_CLOUDFLARE_SUB；
    # Json/Token 固定隧道订阅走固定域名（Token 需面板 ingress 指 18080）
    {
        if [[ "$SUBSCRIBE_ENABLED" == "true" ]]; then
            local sub_domain="TRY_CLOUDFLARE_SUB"
            [[ "$ARGO_TYPE" == "json" || "$ARGO_TYPE" == "token" ]] && sub_domain="$ARGO_DOMAIN"
            echo "订阅链接（经 Argo 隧道，含全部凭据，勿外传）："
            echo "  订阅（单链接自动分格式：sing-box 客户端得 JSON，Throne 等得 base64）：https://$sub_domain/$SUBSCRIBE_TOKEN/sub"
            echo "  手动指定格式（兜底）：在上面链接后加 ?format=txt|sing-box（txt=明文，sing-box=完整 JSON 配置）"
            echo "  动态订阅：$([ "${DYNAMIC_SUB:-false}" == "true" ] && echo "开（用域名/IPv4/IPv6 访问订阅，直连节点地址换成该 Host，ws 不变）" || echo "关（--dynamic-sub true 或 sb -d 第 13 项开启）")"
            if [[ "$ARGO_TYPE" == "token" ]]; then
                echo "  注：Token 模式订阅走固定域名，Cloudflare 面板 ingress 需把固定域名 $ARGO_DOMAIN 路由指向 http://127.0.0.1:$AGENT_PORT（sb-agent 分流口）；ws 走独立临时隧道，域名重启会变，守护自动刷新 ws 链接，客户端靠固定订阅链接更新即可"
            elif [[ "$ARGO_TYPE" == "temp" ]]; then
                echo "  注：订阅与 ws 共用同一临时隧道域名（sb-agent 分流），域名重启会变，守护自动刷新上面的链接"
            fi
        elif [[ "${ARGO:-false}" == "true" && "${SUBSCRIBE_ARGO:-true}" != "true" ]]; then
            echo "订阅链接：已关闭（--subscribe-argo false / sb -d 可开启）；本地订阅文件仍在 $CONFIG_DIR 下"
        else
            echo "订阅链接：无（Argo 未开启，订阅无外部访问；本地订阅文件在 $CONFIG_DIR 下，开启 Argo 后自动带上）"
        fi
        echo ""
    } >> "$CONFIG_DIR/sub/subscription-info.txt"
    if is_alpine; then
        { echo ""; alpine_autostart_note; } >> "$CONFIG_DIR/sub/subscription-info.txt"
    fi
    { echo "链接："; cat "$gen_tmp/links.txt"; } >> "$CONFIG_DIR/sub/subscription-info.txt"

    if ! generate_client_config; then
        rm -rf "$gen_tmp"
        if [[ -n "${CLIENT_TEMPLATE:-}" ]]; then
            err "客户端配置生成失败（自定义模板 $CLIENT_TEMPLATE）：服务端配置已生成并通过验证，旧 sing-box.json（如有）保留未动；修好模板后重跑 generate-config 即可"
            exit 1
        fi
        warn "客户端配置生成失败，旧 sing-box.json（如有）保留未动；服务端配置不受影响"
    else
        validate_client_config
    fi
    rm -rf "$gen_tmp"
    log "已生成 ${#protocols_arr[@]} 个协议的配置，详情见 $CONFIG_DIR/sub/subscription-info.txt"
}

# truncate_logs_once：generate 时顺带截断一次（agent 周期轮转之外兜底）， log/ 下超 5MB 的日志，保留尾部 1MB（copytruncate 语义：
# 尾部写回文件头再截断，O_APPEND 写进程不受影响、不产生空洞文件）。
truncate_logs_once() {
    local f size tmp
    for f in "$CONFIG_DIR/log/sing-box.log" "$CONFIG_DIR/log/argo.log" "$CONFIG_DIR/log/agent.log"; do
        [[ -f "$f" ]] || continue
        size=$(stat -c %s "$f" 2>/dev/null || stat -f %z "$f" 2>/dev/null || echo 0)
        [[ "$size" -gt 5242880 ]] || continue
        tmp=$(mktemp) || continue
        if tail -c 1048576 "$f" > "$tmp" 2>/dev/null; then
            # 对齐行边界：去掉尾部第一行残缺部分
            tail -n +2 "$tmp" > "$tmp.aligned" 2>/dev/null && mv "$tmp.aligned" "$tmp"
            cat "$tmp" > "$f"  # 写回同一 inode，写进程 fd 不失效
            info "日志截断：$f $size -> $(stat -c %s "$f" 2>/dev/null || echo ?) 字节"
        fi
        rm -f "$tmp" "$tmp.aligned"
    done
}

generate_config() {
    rm -f "$CONFIG_DIR/.argo-temp-domain" "$CONFIG_DIR/.argo-subscribe-temp-domain"  # v6.19 迁移：状态文件统一为 .argo-domain
    # Argo 未表态（全新安装/记忆里没写）默认开临时隧道；明确关过/固定隧道沿用
    [[ -z "${ARGO:-}" ]] && ARGO="true"
    local protocols_str="${PROTOCOLS:-$DEFAULT_PROTOCOLS}"
    sni="${SNI:-www.microsoft.com}"
    vless_domain="${VLESS_HOST_DOMAIN:-$sni}"
    export SNI="$sni"
    # CDN 优选：只影响 VLESS-WS 的客户端链接，服务端入站不变
    CDN_HOST=""; parse_cdn
    if [[ -n "$CDN_HOST" ]]; then
        if [[ -z "$VLESS_HOST_DOMAIN" ]]; then
            warn "已开 CDN 优选（$CDN_HOST:$CDN_PORT），但没给 VLESS_HOST_DOMAIN：CDN 链接需要一个已在 Cloudflare 开橙色云朵的域名做 SNI/Host，否则连不上；直连链接不受影响"
        fi
    fi
    server_ip="${SERVER_IP_OVERRIDE:-$(curl -fsSL --max-time 5 ifconfig.me 2>/dev/null || echo "SERVER_IP")}"
    # 统一凭证：一个 UUID 走全部协议
    uuid="${UUID_OVERRIDE:-$(cat /proc/sys/kernel/random/uuid)}"
    hy2_obfs_password=$(openssl rand -base64 18 | tr -d '/+=\n')

    validate_protocols "$protocols_str"
    case "$HY2_OBFS" in
        gecko|salamander|none) ;;
        *) err "HY2_OBFS 只支持 gecko / salamander / none，当前：$HY2_OBFS"; exit 1 ;;
    esac
    if [[ "${HY2_REALM:-false}" == "true" ]]; then
        if [[ -n "${HY2_HOPPING:-}" ]]; then
            err "Hy2 Realm 与端口跳跃不能同时使用（二选一）：关掉 --hy2-hopping 或 --hy2-realm false"
            exit 1
        fi
        [[ -n "${HY2_REALM_ID:-}" ]] || HY2_REALM_ID="$uuid"
        if [[ ! "$HY2_REALM_ID" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$ ]]; then
            err "HY2_REALM_ID 格式不对（1-64 字符，字母数字开头，可含 - _）：$HY2_REALM_ID"
            exit 1
        fi
        warn "Hy2 Realm 已开启：经 $HY2_REALM_URL 会合打洞（realm_id=$HY2_REALM_ID），有公网入口时不建议用"
    fi
    if [[ "$HY2_OBFS" != "none" ]]; then
        warn "Hy2 混淆 $HY2_OBFS 已开启：流量不再是标准 QUIC/HTTP3，靠混淆沉默抗探测"
    fi
    # Argo：VLESS-WS 入站改成本机纯 WS 由 cloudflared 回源；订阅服务也经 Argo 暴露
    ensure_subscribe_token
    if [[ "${STATS:-true}" == "true" ]]; then
        ensure_stats_secret
        # 统计端口被别的进程占着时 clash_api 起不来（sing-box 自身占着是重生成常态，不 warn）
        local stats_listener=""
        stats_listener=$(ss -tlnp 2>/dev/null | grep -E "127\.0\.0\.1:$STATS_PORT[[:space:]]" || true)
        if [[ -n "$stats_listener" && "$stats_listener" != *"sing-box"* ]]; then
            warn "流量统计端口 127.0.0.1:$STATS_PORT 已被其他进程占用，clash_api 可能启动失败；释放该端口后重跑 generate-config，或 --stats false 关闭统计"
        fi
    fi
    resolve_agent_mode
    truncate_logs_once
    detect_argo_type "${protocols_arr[*]}"
    # 订阅/统计/临时隧道依赖 sb-agent，缺失在写配置前报错（无回退）
    if agent_needed; then require_agent; fi

    if [[ -f "$CONFIG_FILE" ]]; then
        cp "$CONFIG_FILE" "$CONFIG_FILE.bak.$(date +%Y%m%d%H%M%S)"
        # 备份只留最近 1 个，旧的删掉
        ls -t "$CONFIG_FILE".bak.* 2>/dev/null | tail -n +2 | while read -r old_bak; do rm -f "$old_bak"; done
        warn "旧配置已备份（只保留最近 1 个）"
    fi

    # 不要用 trap ... RETURN：bash 里子函数返回也会触发，会提前删掉临时目录（v2.2 实测踩过的坑）
    gen_tmp=$(mktemp -d)
    if ! prepare_client_template; then
        rm -rf "$gen_tmp"
        err "客户端模板不可用，已中止生成：服务端现有配置未改动，旧 sing-box.json（如有）保留。修好模板来源后重跑，或 --client-template default 恢复默认模板"
        exit 1
    fi
    priv=""; pub=""; cert=""; key=""; cert200=""
    prepare_reality_keys
    prepare_certs

    clear_hy2_hopping_redirect
    : > "$CONFIG_DIR/sub/subscription-info.txt"
    : > "$gen_tmp/links.txt"
    resolve_node_name
    ports_arr=()
    if [[ -n "${PORTS:-}" ]]; then IFS=',' read -ra ports_arr <<< "$PORTS"; fi
    map_arr=()
    if [[ -n "${PORT_MAP:-}" ]]; then IFS=',' read -ra map_arr <<< "$PORT_MAP"; fi
    prepare_effective_ports
    normalize_port_map

    # vless-ws-tls 只为 CDN/Argo 存在；都没开时跳过它（直连用 xtls/anytls），端口下标照常占位
    ws_enabled="false"
    if [[ -n "$CDN_HOST" || "$ARGO_ENABLED" == "true" ]]; then ws_enabled="true"; fi
    if protocols_include vless-ws-tls && [[ "$ws_enabled" != "true" ]]; then
        if [[ ${#protocols_arr[@]} -eq 1 ]]; then
            err "只选了 vless-ws-tls 但没开 CDN/Argo：WS 直连已移除，请加 --cdn/--argo，或改选 xtls-reality/anytls-reality"; exit 1
        fi
        warn "vless-ws-tls 未开 CDN/Argo，已跳过（直连请用 xtls-reality/anytls-reality）"
    fi

    local i=0 proto port link_port shortid f
    for proto in "${protocols_arr[@]}"; do
        port=$(resolve_listen_port "$proto" "$i")
        link_port="${map_arr[$i]:-$port}"
        f="$gen_tmp/inbound-$i.json"
        shortid=$(openssl rand -hex 4)
        if [[ "$proto" == "vless-ws-tls" && "$ws_enabled" != "true" ]]; then
            i=$((i + 1)); continue
        fi
        case "$proto" in
            xtls-reality)   gen_inbound_xtls_reality   "$port" "$link_port" "$shortid" "$f" ;;
            hysteria2)      gen_inbound_hysteria2      "$port" "$link_port" "$shortid" "$f" ;;
            tuic)           gen_inbound_tuic           "$port" "$link_port" "$shortid" "$f" ;;
            vless-ws-tls)   gen_inbound_vless_ws_tls   "$port" "$link_port" "$shortid" "$f" ;;
            anytls-reality) gen_inbound_anytls_reality "$port" "$link_port" "$shortid" "$f" ;;
            naive)          gen_inbound_naive          "$port" "$link_port" "$shortid" "$f" ;;
            snell)          gen_inbound_snell          "$port" "$link_port" "$shortid" "$f" ;;
        esac
        open_protocol_firewall "$proto" "$port"
        jq -e . "$f" >/dev/null || { err "生成 $proto 的 inbound JSON 失败"; exit 1; }
        i=$((i + 1))
    done

    write_generated_outputs
}

# ================= 10. 防火墙与 Hy2 端口跳跃 =================
add_iptables_rule() {
    local proto="$1" dport="$2"
    command -v iptables >/dev/null 2>&1 || return 0
    iptables -C INPUT -p "$proto" --dport "$dport" -j ACCEPT 2>/dev/null && return 0
    local line
    line=$(iptables -L INPUT --line-numbers -n 2>/dev/null | awk '$0 ~ /REJECT|DROP/ {print $1; exit}' || true)
    if [[ -n "$line" ]]; then
        iptables -I INPUT "$line" -p "$proto" --dport "$dport" -j ACCEPT 2>/dev/null || iptables -A INPUT -p "$proto" --dport "$dport" -j ACCEPT 2>/dev/null || true
    else
        iptables -A INPUT -p "$proto" --dport "$dport" -j ACCEPT 2>/dev/null || true
    fi
    return 0
}

open_firewall() {
    local port="$1" proto="${2:-both}"
    # 放行前记录原始状态（卸载只删脚本新增，含自定义端口/跳跃范围）
    [[ "$proto" == "tcp" || "$proto" == "both" ]] && record_fw_state tcp "$port"
    [[ "$proto" == "udp" || "$proto" == "both" ]] && record_fw_state udp "$port"
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        [[ "$proto" == "tcp" || "$proto" == "both" ]] && ufw allow "$port/tcp" >/dev/null 2>&1 || true
        [[ "$proto" == "udp" || "$proto" == "both" ]] && ufw allow "$port/udp" >/dev/null 2>&1 || true
        info "ufw 已放行 $port/$proto"
    elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state 2>/dev/null | grep -q running; then
        [[ "$proto" == "tcp" || "$proto" == "both" ]] && firewall-cmd --permanent --add-port="$port/tcp" >/dev/null 2>&1 || true
        [[ "$proto" == "udp" || "$proto" == "both" ]] && firewall-cmd --permanent --add-port="$port/udp" >/dev/null 2>&1 || true
        firewall-cmd --reload >/dev/null 2>&1 || true
        info "firewalld 已放行 $port/$proto"
    else
        info "未检测到启用中的防火墙，尝试 iptables 直插"
    fi
    [[ "$proto" == "tcp" || "$proto" == "both" ]] && add_iptables_rule tcp "$port"
    [[ "$proto" == "udp" || "$proto" == "both" ]] && add_iptables_rule udp "$port"
    return 0
}

# open_protocol_firewall <协议> <监听端口>：按协议元数据里的传输类型放行。
# 两个例外：vless-ws-tls 只在 CDN 模式放行公网端口（Argo 模式源站不对公网）；
# hysteria2 开了端口跳跃时还要放行跳跃范围并加 nat REDIRECT。
open_protocol_firewall() {
    local proto="$1" port="$2" transport
    if [[ "$proto" == "vless-ws-tls" ]]; then
        if [[ -n "$CDN_HOST" ]]; then open_firewall "$port" tcp; fi
        return 0
    fi
    transport=$(protocol_transport "$proto")
    case "$transport" in
        tcp)  open_firewall "$port" tcp ;;
        udp)  open_firewall "$port" udp ;;
        both) open_firewall "$port" tcp; open_firewall "$port" udp ;;
    esac
    if [[ "$proto" == "hysteria2" && -n "$HY2_HOPPING" ]]; then
        open_firewall "$HY2_HOPPING" udp
        setup_hy2_hopping_redirect "$HY2_HOPPING" "$port"
    fi
}

clear_hy2_hopping_redirect() {
    local state="$CONFIG_DIR/hy2-hopping.state" range="" port="" cmd
    if [[ -f "$state" ]]; then
        read -r range port < "$state" || true
        if [[ -n "$range" && -n "$port" ]]; then
            for cmd in iptables ip6tables; do
                command -v "$cmd" >/dev/null 2>&1 || continue
                while "$cmd" -t nat -C PREROUTING -p udp --dport "$range" -m comment --comment "sing-box-hy2-hopping" -j REDIRECT --to-ports "$port" 2>/dev/null; do
                    "$cmd" -t nat -D PREROUTING -p udp --dport "$range" -m comment --comment "sing-box-hy2-hopping" -j REDIRECT --to-ports "$port" 2>/dev/null || break
                done
            done
        fi
        rm -f "$state"
    fi
    return 0
}

setup_hy2_hopping_redirect() {
    local range="$1" port="$2" cmd ok=0
    if ! [[ "$range" =~ ^[0-9]+:[0-9]+$ ]]; then
        warn "端口跳跃范围格式不对（应为 起:止，如 50000:51000）：$range，跳过重定向"
        return 0
    fi
    clear_hy2_hopping_redirect
    for cmd in iptables ip6tables; do
        command -v "$cmd" >/dev/null 2>&1 || continue
        if "$cmd" -t nat -C PREROUTING -p udp --dport "$range" -m comment --comment "sing-box-hy2-hopping" -j REDIRECT --to-ports "$port" 2>/dev/null; then
            ok=1
        elif "$cmd" -t nat -A PREROUTING -p udp --dport "$range" -m comment --comment "sing-box-hy2-hopping" -j REDIRECT --to-ports "$port" 2>/dev/null; then
            ok=1
        fi
    done
    if [[ "$ok" == "1" ]]; then
        mkdir -p "$CONFIG_DIR/conf" "$CONFIG_DIR/sub" "$CONFIG_DIR/cert" "$CONFIG_DIR/log"
        echo "$range $port" > "$CONFIG_DIR/hy2-hopping.state"
        log "Hy2 端口跳跃已启用：UDP $range -> $port（nat REDIRECT，重启后需重新生成配置恢复）"
    else
        warn "端口跳跃重定向规则添加失败（无 iptables 或权限不足），跳跃端口将无法连通"
    fi
    return 0
}

# ================= 10b. Alpine 服务管理（强制 OpenRC，仿 fscarmen） =================
# Alpine 没有 systemd，强制 OpenRC：缺 openrc 包 apk 安装，未启动强行拉起，仍失败报错退出，
# 不再有手动 nohup 回退层。每个服务生成 /etc/init.d/sing-box-<name>（sing-box 本体为
# /etc/init.d/sing-box），rc-update add default 开机自启，启停/状态走 rc-service，
# 日志仍落 $CONFIG_DIR/<name>.log。旧手动层 run-*.sh/*.pid 迁移时清理、旧进程按 pid 停防双跑。
# name 取值：sing-box / argo / argo-ws / subscribe / stats / agent
# （argo-subscribe 为旧 Token 订阅临时隧道，仅迁移清理）。manual_* 是统一入口，只走 rc-service。
is_alpine() {
    if [[ -n "${PKG:-}" ]]; then [[ "$PKG" == "apk" ]]; return; fi
    grep -qE '^ID="?alpine"?$' /etc/os-release 2>/dev/null
}

# has_openrc：OpenRC 工具齐全且 init.d 可写
has_openrc() {
    command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1 \
        && [[ -x /sbin/openrc-run && -d /etc/init.d && -w /etc/init.d ]]
}

# ensure_openrc：Alpine 强制 OpenRC（仿 fscarmen）。缺包 apk 安装；未启动强行拉起；
# 仍不可用则报错退出，不降级。非 Alpine 直接返回。
ensure_openrc() {
    is_alpine || return 0
    if ! has_openrc; then
        info "Alpine 缺 OpenRC，安装 openrc 包..."
        apk add --no-cache openrc >/dev/null 2>&1 || true
    fi
    if has_openrc && ! rc-service --list 2>/dev/null | grep -q '^openrc'; then
        info "OpenRC 未启动，强行拉起..."
        rc-update add openrc boot >/dev/null 2>&1 || true
        rc-service openrc start >/dev/null 2>&1 || true
    fi
    if ! has_openrc; then
        err "Alpine 强制 OpenRC，但 OpenRC 不可用（rc-service/rc-update/openrc-run 缺失或 /etc/init.d 不可写）。请手动 apk add openrc 并确认 OpenRC 已启动后重跑。"
        exit 1
    fi
}

# openrc_svc <name>：手动层服务名 -> OpenRC 服务名
openrc_svc() {
    if [[ "$1" == "sing-box" ]]; then echo "sing-box"; else echo "sing-box-$1"; fi
}

# service_configured <name>：该服务是否已配置（OpenRC init 脚本存在）
service_configured() {
    local svc; svc=$(openrc_svc "$1")
    [[ -f "/etc/init.d/$svc" ]]
}

# manual_pid <name>：当前 pid（看 /run/<svc>.pid）
manual_pid() {
    local svc; svc=$(openrc_svc "$1")
    if [[ -f "/run/$svc.pid" ]]; then cat "/run/$svc.pid" 2>/dev/null || true; fi
}

# write_openrc_service <name> <label> <命令字符串>
# 现有命令都是简单 argv（无环境变量/重定向/管道），拆首词为 command、余下为 command_args；
# 首词无路径时解析为绝对路径，避免 OpenRC 环境 PATH 差异。args 里的 " $ ` \ 转义防注入。
write_openrc_service() {
    local name="$1" label="$2" cmd="$3" svc bin args
    svc=$(openrc_svc "$name")
    bin="${cmd%% *}"
    if [[ "$cmd" == *" "* ]]; then args="${cmd#* }"; else args=""; fi
    if [[ "$bin" != */* ]]; then
        local resolved; resolved=$(command -v "$bin" 2>/dev/null || true)
        [[ -n "$resolved" ]] && bin="$resolved"
    fi
    args="${args//\\/\\\\}"; args="${args//\"/\\\"}"; args="${args//\$/\\$}"; args="${args//\`/\\\`}"
    cat > "/etc/init.d/$svc" <<EOF
#!/sbin/openrc-run
# sing-box-openrc：$label，由安装脚本生成，别手动改（重跑 generate-config 会覆盖）。
name="$svc"
description="$label"
command="$bin"
command_args="$args"
command_background="yes"
pidfile="/run/$svc.pid"
directory="$CONFIG_DIR"
output_log="$CONFIG_DIR/log/$name.log"
error_log="$CONFIG_DIR/log/$name.log"

depend() {
    need net
}
EOF
    chmod +x "/etc/init.d/$svc"
    rc-update add "$svc" default >/dev/null 2>&1 || true
    # 迁移：删旧手动 run 脚本；旧手动进程在 manual_start 时按 pid 停掉再 rc 启动，防双跑
    rm -f "$CONFIG_DIR/run-$name.sh"
}

# openrc_remove <name>：停服务、删自启、删 init 脚本（uninstall/关功能时用）
openrc_remove() {
    local svc; svc=$(openrc_svc "$1")
    rc-service "$svc" stop >/dev/null 2>&1 || true
    rc-update del "$svc" default >/dev/null 2>&1 || true
    rm -f "/etc/init.d/$svc" "/run/$svc.pid" "$CONFIG_DIR/run-$1.sh" "$CONFIG_DIR/$1.pid"
}

# ---- 服务定义模板（OpenRC/systemd 去重）：register_service 按 key 生成定义 ----
# systemd_unit_name <key>：key -> systemd unit 名（OpenRC 名走 openrc_svc）
systemd_unit_name() {
    case "$1" in
        agent) echo "sing-box-agent" ;;
        *) echo "$1" ;;
    esac
}

# write_systemd_unit <unit> <描述> <ExecStart> <After> [额外行]
write_systemd_unit() {
    local unit="$1" desc="$2" exec_cmd="$3" after="$4" extra="${5:-}"
    {
        echo "[Unit]"
        printf 'Description=%s\n' "$desc"
        echo "After=$after"
        echo ""
        echo "[Service]"
        echo "Type=simple"
        echo "WorkingDirectory=$CONFIG_DIR"
        echo "ExecStart=$exec_cmd"
        echo "Restart=on-failure"
        [[ -n "$extra" ]] && printf '%s\n' "$extra"
        echo ""
        echo "[Install]"
        echo "WantedBy=multi-user.target"
    } > "/etc/systemd/system/$unit.service"
}

# register_service <key> <label> <命令>：Alpine 写 OpenRC init，systemd 写 unit 并 enable。
# key 取值 sing-box/agent/argo/argo-ws，描述与加固参数按 key 模板化。
register_service() {
    local key="$1" label="$2" cmd="$3"
    if is_alpine; then
        ensure_openrc
        write_openrc_service "$key" "$label" "$cmd"
        return 0
    fi
    local unit desc after extra
    unit=$(systemd_unit_name "$key")
    case "$key" in
        sing-box)
            desc=$'sing-box service\nDocumentation=https://sing-box.sagernet.org/'; after="network.target nss-lookup.target"
            extra="User=root
ExecReload=/bin/kill -HUP \$MAINPID
RestartSec=3
LimitNOFILE=1000000
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true" ;;
        agent)
            desc="sing-box agent daemon (subscribe/dispatch/watcher/stats, localhost only)"
            after="network.target sing-box.service"
            extra="RestartSec=3s
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$CONFIG_DIR
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX" ;;
        *)
            desc="Cloudflare Tunnel ($key)"; after="network.target"
            extra="NoNewPrivileges=yes
TimeoutStartSec=0
RestartSec=5s" ;;
    esac
    write_systemd_unit "$unit" "$desc" "$cmd" "$after" "$extra"
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable "$unit" >/dev/null 2>&1 || true
    return 0
}

# remove_service_unit <unit>：停用并删除 systemd unit（旧多服务迁移清理共用）
remove_service_unit() {
    systemctl stop "$1" 2>/dev/null || true
    systemctl disable "$1" 2>/dev/null || true
    rm -f "/etc/systemd/system/$1.service"
    systemctl daemon-reload 2>/dev/null || true
    return 0
}

# legacy_pid_running <name>：旧手动层 pid 文件进程是否活着（迁移期判断）
legacy_pid_running() {
    local pid=""
    [[ -f "$CONFIG_DIR/$1.pid" ]] || return 1
    pid=$(cat "$CONFIG_DIR/$1.pid" 2>/dev/null || true)
    [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null
}

# legacy_pid_stop <name>：按旧 pid 文件停进程（先 TERM，等 5 秒再 KILL），清理 pid
legacy_pid_stop() {
    local name="$1" pid="" i=0
    if [[ -f "$CONFIG_DIR/$name.pid" ]]; then
        pid=$(cat "$CONFIG_DIR/$name.pid" 2>/dev/null || true)
    fi
    if [[ -z "$pid" ]] || ! kill -0 "$pid" 2>/dev/null; then
        rm -f "$CONFIG_DIR/$name.pid"
        return 0
    fi
    kill "$pid" 2>/dev/null || true
    while [[ $i -lt 25 ]] && kill -0 "$pid" 2>/dev/null; do sleep 0.2; i=$((i + 1)); done
    if kill -0 "$pid" 2>/dev/null; then
        kill -9 "$pid" 2>/dev/null || true
        sleep 0.5
    fi
    rm -f "$CONFIG_DIR/$name.pid"
    return 0
}

# manual_running <name>：rc-service 状态（init 脚本未生成时看旧手动 pid，迁移期）
manual_running() {
    local svc; svc=$(openrc_svc "$1")
    if [[ -f "/etc/init.d/$svc" ]]; then
        rc-service "$svc" status >/dev/null 2>&1
        return
    fi
    legacy_pid_running "$1"
}

# manual_start <name> <label>：rc-service 启动（先停旧手动进程防双跑）
manual_start() {
    local name="$1" label="$2" svc
    svc=$(openrc_svc "$name")
    ensure_openrc
    if [[ ! -f "/etc/init.d/$svc" ]]; then
        warn "$label 的 OpenRC 服务未生成：/etc/init.d/$svc（重跑 install 或 generate-config 会重新生成）"
        return 1
    fi
    if manual_running "$name"; then
        echo "$label 已在运行（pid $(manual_pid "$name")）"
        return 0
    fi
    legacy_pid_stop "$name"
    rm -f "$CONFIG_DIR/$name.pid" "$CONFIG_DIR/run-$name.sh"
    if rc-service "$svc" start >/dev/null 2>&1; then
        sleep 1
        if manual_running "$name"; then
            echo "$label 已启动（pid $(manual_pid "$name")，日志 $CONFIG_DIR/log/$name.log）"
            return 0
        fi
    fi
    warn "$label 启动失败，看日志：tail -n 20 $CONFIG_DIR/log/$name.log"
    return 1
}

# manual_stop <name> <label>：rc-service 停止并清旧手动残留
manual_stop() {
    local name="$1" label="$2" svc pid=""
    svc=$(openrc_svc "$name")
    pid=$(manual_pid "$name")
    if [[ -f "/etc/init.d/$svc" ]] && manual_running "$name"; then
        rc-service "$svc" stop >/dev/null 2>&1 || true
        echo "$label 已停止（pid $pid）"
    fi
    legacy_pid_stop "$name"
    rm -f "$CONFIG_DIR/$name.pid"
    return 0
}

# manual_restart <name> <label>：停旧起新（改参数/更新后让新配置生效）
manual_restart() {
    manual_stop "$1" "$2" >/dev/null 2>&1 || true
    manual_start "$1" "$2"
}

# alpine_autostart_note：OpenRC 自启说明
alpine_autostart_note() {
    cat <<EOF
Alpine + OpenRC：服务已注册为 OpenRC 服务（/etc/init.d/sing-box*）并开机自启，
日常用 sb -s（sing-box）/ sb -a（Argo+订阅）启停，或 rc-service sing-box start|stop|status，
日志在 $CONFIG_DIR/log/*.log。
EOF
}

# ================= 10c. Go 守护进程 sb-agent =================
# 单进程替代 python 订阅服务/stats 采样/临时域名 watcher/独立订阅隧道。
# 二进制获取顺序：--agent-bin/SB_AGENT_BIN > 脚本同目录 sb-agent-linux-<arch>、
# sb-agent > $CONFIG_DIR/sb-agent（已安装副本）> PATH > --agent-url 下载。
# 找到后复制到 $CONFIG_DIR/sb-agent 并 --version 校验；找不到 AGENT_MODE=false，
# 需要 agent 的功能经 require_agent 报错退出（v6.30 起无 python 回退）。
resolve_agent_mode() {
    [[ "$AGENT_RESOLVED" == "1" ]] && return 0
    AGENT_RESOLVED=1; AGENT_MODE="false"
    local arch="${ARCH:-amd64}" script_dir="" cand=""
    [[ -f "$0" ]] && script_dir=$(cd "$(dirname "$0")" 2>/dev/null && pwd || true)
    local candidates=()
    [[ -n "${AGENT_BIN:-}" ]] && candidates+=("$AGENT_BIN")
    if [[ -n "$script_dir" ]]; then
        candidates+=("$script_dir/sb-agent-linux-$arch" "$script_dir/sb-agent/sb-agent" "$script_dir/sb-agent")
    fi
    candidates+=("$CONFIG_DIR/sb-agent")
    command -v sb-agent >/dev/null 2>&1 && candidates+=("$(command -v sb-agent)")
    for cand in "${candidates[@]}"; do
        [[ -n "$cand" && -x "$cand" ]] || continue
        if "$cand" --version >/dev/null 2>&1; then
            mkdir -p "$CONFIG_DIR/conf" "$CONFIG_DIR/sub" "$CONFIG_DIR/cert" "$CONFIG_DIR/log"
            if [[ "$(readlink -f "$cand" 2>/dev/null || echo "$cand")" != "$(readlink -f "$CONFIG_DIR/sb-agent" 2>/dev/null || echo "$CONFIG_DIR/sb-agent")" ]]; then
                cp "$cand" "$CONFIG_DIR/sb-agent" && chmod 755 "$CONFIG_DIR/sb-agent"
            fi
            AGENT_BIN="$CONFIG_DIR/sb-agent"; AGENT_MODE="true"
            info "sb-agent 已启用（$("$AGENT_BIN" --version 2>/dev/null)，订阅/分流/watcher/统计单进程）"
            return 0
        fi
    done
    if [[ -n "${AGENT_URL:-}" ]]; then
        local url="${AGENT_URL//\{arch\}/$arch}"
        info "下载 sb-agent（$arch）..."
        mkdir -p "$CONFIG_DIR/conf" "$CONFIG_DIR/sub" "$CONFIG_DIR/cert" "$CONFIG_DIR/log"
        if download_binary "$url" "$CONFIG_DIR/sb-agent" '{}' --version; then
            AGENT_BIN="$CONFIG_DIR/sb-agent"; AGENT_MODE="true"
            info "sb-agent 已下载启用（$("$AGENT_BIN" --version 2>/dev/null)）"
            return 0
        fi
        warn "sb-agent 下载/校验失败（$url）"
        return 0
    fi
    return 0
}

# require_agent：订阅/统计/Argo 分流依赖 sb-agent，缺失直接报错并给获取方式（无回退）
require_agent() {
    resolve_agent_mode
    [[ "$AGENT_MODE" == "true" ]] && return 0
    err "未找到 sb-agent 二进制，订阅/流量统计/Argo 分流无法工作。获取方式任选其一：把 sb-agent-linux-<arch> 放到脚本同目录；或 --agent-bin <路径> 指定；或 --agent-url <URL> 下载（URL 支持 {arch} 占位符）。"
    exit 1
}

# agent_needed：agent 是否需要常驻（订阅/统计/临时域名 watcher 任一需要）
agent_needed() {
    [[ "${SUBSCRIBE_ENABLED:-false}" == "true" ]] && return 0
    [[ "${STATS:-true}" == "true" ]] && return 0
    [[ "${ARGO_TYPE:-}" == "temp" && "${ARGO_TUNNEL_ENABLED:-false}" == "true" ]] && return 0
    [[ "${ARGO_TYPE:-}" == "token" && "${ARGO_ENABLED:-false}" == "true" ]] && return 0
    return 1
}

# cleanup_legacy：已删功能残留迁移清理（唯一清单，幂等）。
# 旧 python 订阅/统计服务、bash watcher（ws/sub）、旧 Token 订阅临时隧道
# argo-subscribe：停服务、删 OpenRC/systemd 定义、删脚本与 run/pid 残留。
# 清单每项 "<OpenRC/manual 名> <systemd unit 名>"；现行 sing-box/agent/argo/
# argo-ws 不在此列，永不误清。关订阅/关统计/关 Argo 与 agent 迁移共用此函数。
cleanup_legacy() {
    local pair name unit
    for pair in \
        "subscribe sing-box-subscribe" "stats sing-box-stats" \
        "argo-ws-temp-watch argo-ws-temp-watch" "argo-sub-temp-watch argo-sub-temp-watch" \
        "argo-subscribe argo-subscribe"; do
        name="${pair%% *}"; unit="${pair##* }"
        if is_alpine; then manual_stop "$name" "旧服务 $name" >/dev/null 2>&1 || true; openrc_remove "$name"; fi
        remove_service_unit "$unit"
        rm -f "$CONFIG_DIR/run-$name.sh" "$CONFIG_DIR/$name.pid"
    done
    rm -f "$CONFIG_DIR/subscribe-server.py" "$CONFIG_DIR/stats-sampler.py" \
        "$CONFIG_DIR/argo-ws-temp-watch.sh" "$CONFIG_DIR/argo-sub-temp-watch.sh"
    return 0
}

# tunnel_restart_cmd <argo|argo-ws>：隧道自愈重启命令（逗号分隔 argv，
# agent 直接 exec 不经 shell）。OpenRC 服务名 sing-box-<name>，systemd unit 同名。
tunnel_restart_cmd() {
    if is_alpine; then echo "rc-service,$(openrc_svc "$1"),restart"
    else echo "systemctl,restart,$1"; fi
}

# setup_agent_service：注册并重启 sb-agent（OpenRC sing-box-agent / systemd 同名 unit）。
# 参数按当前全局状态组装：订阅开关、ws 反代、watcher（临时隧道）、统计开关、
# 隧道自愈重启命令（临时隧道传主隧道、Token 模式传 ws 临时隧道 argo-ws，Json 固定隧道不传）。
setup_agent_service() {
    resolve_agent_mode
    if ! agent_needed; then
        remove_agent_service
        return 0
    fi
    require_agent
    ensure_subscribe_token
    [[ "${STATS:-true}" == "true" ]] && ensure_stats_secret
    local watch="false" argo_restart_cmd=""
    if [[ "${ARGO_TYPE:-}" == "temp" && "${ARGO_TUNNEL_ENABLED:-false}" == "true" ]]; then
        watch="true"
        argo_restart_cmd=$(tunnel_restart_cmd argo)
    fi
    # Token 模式订阅固定、ws 临时：watcher 盯 ws 临时隧道域名，自愈重启 argo-ws
    if [[ "${ARGO_TYPE:-}" == "token" && "${ARGO_ENABLED:-false}" == "true" ]]; then
        watch="true"
        argo_restart_cmd=$(tunnel_restart_cmd argo-ws)
    fi
    local agent_cmd="$AGENT_BIN --config-dir $CONFIG_DIR --dispatch-port $AGENT_PORT --subscribe-port $SUBSCRIBE_PORT --ws-origin 127.0.0.1:$ARGO_ORIGIN_PORT --metrics-port $ARGO_METRICS_PORT_WS --stats-port $STATS_PORT --subscribe=${SUBSCRIBE_ENABLED:-false} --ws-proxy=${ARGO_ENABLED:-false} --watch=$watch --stats=${STATS:-true} --argo-restart-cmd=$argo_restart_cmd --server-ip=${server_ip:-${SERVER_IP:-}} --dynamic-sub=${DYNAMIC_SUB:-false}"
    register_service agent "sb-agent 守护进程" "$agent_cmd"
    if is_alpine; then
        manual_restart agent "sb-agent 守护进程" || warn "sb-agent 启动失败，看日志：tail -n 20 $CONFIG_DIR/log/agent.log"
        return 0
    fi
    systemctl restart sing-box-agent 2>/dev/null || systemctl start sing-box-agent 2>/dev/null || warn "sb-agent 启动失败，请用 systemctl status sing-box-agent 查看"
    log "sb-agent 已启动（sing-box-agent.service，分流 127.0.0.1:$AGENT_PORT）"
    return 0
}

remove_agent_service() {
    if is_alpine; then manual_stop agent "sb-agent 守护进程" >/dev/null 2>&1 || true; openrc_remove agent; fi
    remove_service_unit sing-box-agent
    rm -f "$CONFIG_DIR/run-agent.sh" "$CONFIG_DIR/agent.pid"
    return 0
}
# ensure_subscribe_token：独立随机令牌（不用协议 UUID），落盘 token 文件供订阅服务读
ensure_subscribe_token() {
    if [[ -z "${SUBSCRIBE_TOKEN:-}" ]]; then
        SUBSCRIBE_TOKEN=$(openssl rand -hex 16 2>/dev/null || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
    fi
    mkdir -p "$CONFIG_DIR/conf" "$CONFIG_DIR/sub" "$CONFIG_DIR/cert" "$CONFIG_DIR/log"
    printf '%s' "$SUBSCRIBE_TOKEN" > "$CONFIG_DIR/.subscribe-token"
    chmod 600 "$CONFIG_DIR/.subscribe-token"
    return 0
}

# ensure_stats_secret：clash_api 的独立随机 secret（不用协议 UUID/订阅 token），
# 落盘 .stats-secret（600）供采样守护读；参数记忆里也存一份，改参数/更新保持不变
ensure_stats_secret() {
    if [[ -z "${STATS_SECRET:-}" ]]; then
        STATS_SECRET=$(openssl rand -hex 16 2>/dev/null || head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
    fi
    mkdir -p "$CONFIG_DIR/conf" "$CONFIG_DIR/sub" "$CONFIG_DIR/cert" "$CONFIG_DIR/log"
    printf '%s' "$STATS_SECRET" > "$CONFIG_DIR/.stats-secret"
    chmod 600 "$CONFIG_DIR/.stats-secret"
    return 0
}

detect_argo_type() {
    # $1=协议列表（逗号分隔）。ARGO=true 时按认证方式定模式；ws 选中才启用 ws 隧道，
    # 订阅开关开着则订阅也经 Argo 暴露（没选 ws 也可只给订阅开隧道）。
    ARGO_ENABLED="false"; ARGO_TUNNEL_ENABLED="false"; SUBSCRIBE_ENABLED="false"
    ARGO_TYPE=""; ARGO_RUNS=""; ARGO_DOMAIN_EFF=""
    [[ "${ARGO:-false}" == "true" ]] || return 0
    local has_ws="false"
    [[ "$1" == *"vless-ws-tls"* ]] && has_ws="true"
    if [[ "$has_ws" != "true" && "${SUBSCRIBE_ARGO:-true}" != "true" ]]; then
        warn "没选 vless-ws-tls 且订阅 Argo 已关闭，Argo 已跳过"
        return 0
    fi
    if [[ -n "${ARGO_AUTH:-}" && "$ARGO_AUTH" == *"TunnelSecret"* ]]; then
        [[ -n "${ARGO_DOMAIN:-}" ]] || { err "Json 模式 Argo 需要 --argo-domain（固定隧道域名）"; exit 1; }
        ARGO_TYPE="json"; ARGO_DOMAIN_EFF="$ARGO_DOMAIN"
        local tunnel_id=""
        if command -v jq >/dev/null 2>&1; then
            tunnel_id=$(printf '%s' "$ARGO_AUTH" | jq -r '.TunnelID // empty' 2>/dev/null || true)
        fi
        if [[ -z "$tunnel_id" ]]; then
            tunnel_id=$(printf '%s' "$ARGO_AUTH" | grep -o '"TunnelID"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | cut -d'"' -f4 || true)
        fi
        if [[ -z "$tunnel_id" ]]; then
            tunnel_id=$(printf '%s' "$ARGO_AUTH" | awk -F '"' '{print $12}' || true)
        fi
        [[ -n "$tunnel_id" ]] || { err "Argo Json 里找不到 TunnelID，请检查 --argo-auth 的内容"; exit 1; }
        mkdir -p "$CONFIG_DIR/conf" "$CONFIG_DIR/sub" "$CONFIG_DIR/cert" "$CONFIG_DIR/log"
        printf '%s' "$ARGO_AUTH" > "$CONFIG_DIR/tunnel.json"
        chmod 600 "$CONFIG_DIR/tunnel.json"
        {
            echo "tunnel: $tunnel_id"
            echo "credentials-file: $CONFIG_DIR/tunnel.json"
            echo "ingress:"
            # agent 分流：整域名指 18080，ws path 与订阅路径由 agent 按路径分
            [[ "${SUBSCRIBE_ARGO:-true}" == "true" ]] && ensure_subscribe_token
            echo "  - hostname: $ARGO_DOMAIN_EFF"
            echo "    service: http://127.0.0.1:$AGENT_PORT"
            echo "  - service: http_status:404"
        } > "$CONFIG_DIR/tunnel.yml"
        ARGO_RUNS="$CLOUDFLARED_BIN tunnel --edge-ip-version auto --protocol http2 --config $CONFIG_DIR/tunnel.yml run"
        info "Argo：Json 模式，隧道域名 $ARGO_DOMAIN_EFF"
    elif [[ -n "${ARGO_AUTH:-}" && "$ARGO_AUTH" =~ ^[A-Za-z0-9+/=._-]{120,250}$ ]]; then
        [[ -n "${ARGO_DOMAIN:-}" ]] || { err "Token 模式 Argo 需要 --argo-domain（固定隧道域名）"; exit 1; }
        # Token 模式订阅固定、ws 临时：ARGO_DOMAIN 为订阅固定域名（面板 ingress
        # 需指 agent 分流口 18080），ARGO_DOMAIN_EFF 为 ws 域名、临时隧道启动后回填
        ARGO_TYPE="token"; ARGO_DOMAIN_EFF=""
        ARGO_RUNS="$CLOUDFLARED_BIN tunnel --edge-ip-version auto --protocol http2 run --token $ARGO_AUTH"
        info "Argo：Token 模式，订阅走固定域名 $ARGO_DOMAIN（面板 ingress 请指向 http://127.0.0.1:$AGENT_PORT），ws 走独立临时隧道"
    elif [[ -z "${ARGO_AUTH:-}" && -z "${ARGO_DOMAIN:-}" ]]; then
        ARGO_TYPE="temp"; ARGO_DOMAIN_EFF=""
        ARGO_RUNS="$CLOUDFLARED_BIN tunnel --edge-ip-version auto --protocol http2 --no-autoupdate --metrics 127.0.0.1:$ARGO_METRICS_PORT_WS --url http://127.0.0.1:$AGENT_PORT"
        info "Argo：临时隧道模式，域名将从启动日志里抓（trycloudflare.com，每次重启都会变）"
    elif [[ -n "${ARGO_DOMAIN:-}" && -z "${ARGO_AUTH:-}" ]]; then
        err "给了 --argo-domain 却没给 --argo-auth：固定隧道需要 Json 或 Token 认证；想用临时隧道就别给域名，用 --argo-temp"; exit 1
    else
        err "ARGO_AUTH 无法识别：要么是含 TunnelSecret 的 Json，要么是 120-250 字符的 Token；API 建隧道那套本脚本没做"; exit 1
    fi
    [[ "$has_ws" == "true" ]] && ARGO_ENABLED="true"
    [[ "${SUBSCRIBE_ARGO:-true}" == "true" ]] && SUBSCRIBE_ENABLED="true"
    ARGO_TUNNEL_ENABLED="true"
    return 0
}

install_cloudflared() {
    [[ "$ARGO_TUNNEL_ENABLED" == "true" ]] || return 0
    if [[ -x "$CLOUDFLARED_BIN" ]]; then info "cloudflared 已安装"; return 0; fi
    local cf_arch=""
    case "$ARCH" in
        amd64) cf_arch="amd64" ;;
        arm64) cf_arch="arm64" ;;
        armv7|armv6) cf_arch="arm" ;;
        *) warn "未知架构 $ARCH，装不了 cloudflared，Argo 跳过"; return 1 ;;
    esac
    info "下载 cloudflared（Argo 用）..."
    mkdir -p "$CONFIG_DIR/conf" "$CONFIG_DIR/sub" "$CONFIG_DIR/cert" "$CONFIG_DIR/log"
    if download_binary "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-$cf_arch" "$CLOUDFLARED_BIN" '{}' --version; then
        info "cloudflared 已安装"; return 0
    fi
    warn "cloudflared 下载/校验失败，Argo 服务跳过"
    return 1
}

setup_subscribe_service() {
    resolve_agent_mode
    if [[ "$SUBSCRIBE_ENABLED" != "true" ]]; then
        cleanup_legacy
        return 0
    fi
    require_agent
    ensure_subscribe_token
    # agent 单进程服务订阅路径，旧多服务残留迁移清理；agent 本体由
    # setup_agent_service 注册（setup_argo 调用）
    cleanup_legacy
    return 0
}
setup_stats_service() {
    resolve_agent_mode
    if [[ "${STATS:-true}" != "true" ]]; then
        cleanup_legacy
    else
        require_agent
        ensure_stats_secret
    fi
    # agent 单进程采样（--stats 开关随 setup_agent_service 参数）；关统计时
    # 若订阅/watcher 也不需要，setup_agent_service 会一并移除 agent
    setup_agent_service
    return 0
}

fmt_bytes() {
    awk -v b="${1:-0}" 'BEGIN{
        split("B KB MB GB TB PB", u, " "); i=1
        while (b >= 1024 && i < 6) { b /= 1024; i++ }
        if (i == 1) printf "%d %s", b, u[i]; else printf "%.2f %s", b, u[i]
    }'
}

# show_stats [reset]：sb -t 查看本地流量统计；sb -t reset 重置累计基线
show_stats() {
    if [[ ! -f "$CONFIG_DIR/conf/last-args.conf" && ! -f "$CONFIG_FILE" ]]; then
        echo "sing-box 还没有安装，请先安装。"
        return 1
    fi
    if [[ -f "$CONFIG_DIR/conf/last-args.conf" ]]; then
        local _save_migrate="$LOAD_MIGRATE"; LOAD_MIGRATE=0
        load_last_args_file "$CONFIG_DIR/conf/last-args.conf" 2>/dev/null || true
        LOAD_MIGRATE="$_save_migrate"
    fi
    if [[ "${STATS:-true}" != "true" ]]; then
        echo "流量统计已关闭（sb -d 第 11 项或 --stats true 可开启，开启后重新生成配置生效）。"
        return 0
    fi
    if [[ ! -f "$CONFIG_DIR/.stats-secret" ]]; then
        echo "流量统计还没生效：当前配置是旧版本生成的，没有统计段。重跑一次 generate-config（或 sb -d 改任意参数）即可开启，凭证不变。"
        return 0
    fi
    if [[ "${1:-}" == "reset" ]]; then
        if [[ -x "$CONFIG_DIR/sb-agent" ]] && "$CONFIG_DIR/sb-agent" --config-dir "$CONFIG_DIR" --stats-port "$STATS_PORT" --reset 2>/dev/null; then
            echo "流量统计已重置，从现在起重新累计。"
            return 0
        fi
        echo "重置失败（sb-agent 不可用或需要 root 写 $CONFIG_DIR/.stats-state.json，请确认 agent 已安装并用 sudo sb -t reset）。"
        return 1
    fi
    # 查看前先采样一次，把最新量并入累计（守护在跑时这步只是补一刀）
    if [[ -x "$CONFIG_DIR/sb-agent" ]]; then
        "$CONFIG_DIR/sb-agent" --config-dir "$CONFIG_DIR" --stats-port "$STATS_PORT" --once 2>/dev/null || true
    fi
    local secret live=""
    secret=$(cat "$CONFIG_DIR/.stats-secret" 2>/dev/null || true)
    live=$(curl -fsSL --max-time 3 -H "Authorization: Bearer $secret" "http://127.0.0.1:$STATS_PORT/connections" 2>/dev/null || true)
    echo "=================================================="
    echo " 流量统计（本地统计，不上报；上传=客户端→服务器，下载=服务器→客户端）"
    echo "=================================================="
    if [[ -z "$live" ]]; then
        echo "sing-box 未运行或统计 API（127.0.0.1:$STATS_PORT）不可达，下面是采样守护最后记录的累计值。"
    fi
    if [[ ! -f "$CONFIG_DIR/.stats-state.json" ]]; then
        echo "还没有采样数据（采样守护刚启动或 sing-box 还没跑起来），稍后再 sb -t。"
        return 0
    fi
    local since cum_up cum_down
    since=$(jq -r '.since // "未知"' "$CONFIG_DIR/.stats-state.json" 2>/dev/null || echo "未知")
    cum_up=$(jq -r '(.offset_up + .last_up)' "$CONFIG_DIR/.stats-state.json" 2>/dev/null || echo 0)
    cum_down=$(jq -r '(.offset_down + .last_down)' "$CONFIG_DIR/.stats-state.json" 2>/dev/null || echo 0)
    echo "统计起始：$since（跨 sing-box 重启累计，sb -t reset 重置）"
    echo "累计上传：$(fmt_bytes "$cum_up")"
    echo "累计下载：$(fmt_bytes "$cum_down")"
    echo "累计合计：$(fmt_bytes $((cum_up + cum_down)))"
    if [[ -n "$live" ]]; then
        local run_up run_down conn_n
        run_up=$(echo "$live" | jq -r '.uploadTotal // 0')
        run_down=$(echo "$live" | jq -r '.downloadTotal // 0')
        conn_n=$(echo "$live" | jq -r '(.connections // []) | length')
        echo "本次启动：上传 $(fmt_bytes "$run_up") / 下载 $(fmt_bytes "$run_down")"
        echo "当前连接：$conn_n"
    fi
    echo ""
    echo "按协议累计（采样聚合，连接在采样间隔内关闭会少计最后几秒）："
    printf "  %-16s %14s %14s %8s\n" "协议" "上传" "下载" "连接"
    local tag up down active
    while IFS=$'\x1f' read -r tag up down; do
        [[ -n "$tag" ]] || continue
        active=0
        if [[ -n "$live" ]]; then
            active=$(echo "$live" | jq -r --arg t "$tag" '[.connections[]? | select((.metadata.type // "") | endswith("/" + $t))] | length')
        fi
        printf "  %-16s %14s %14s %8s\n" "$tag" "$(fmt_bytes "$up")" "$(fmt_bytes "$down")" "$active"
    done < <(jq -r '.proto | to_entries | sort_by(-(.value.up + .value.down))[] | "\(.key)\t\(.value.up)\t\(.value.down)"' "$CONFIG_DIR/.stats-state.json" 2>/dev/null)
    return 0
}

# ---- 临时隧道域名刷新（统一一套）：agent watcher 常驻刷新，脚本侧只在
# generate 后 fetch 等域名、sb -n 前 refresh 现查，两者共用 query/apply ----
# query_temp_domain：经 cloudflared metrics /quicktunnel 现查 ws 临时域名
# （临时隧道模式主隧道与 Token 模式 ws 临时隧道共用 metrics 端口），journalctl 兜底
query_temp_domain() {
    local domain="" unit
    domain=$(curl -fsSL --max-time 3 "http://127.0.0.1:$ARGO_METRICS_PORT_WS/quicktunnel" 2>/dev/null | grep -oE '[a-zA-Z0-9.-]+\.trycloudflare\.com' | head -1 || true)
    if [[ -z "$domain" ]]; then
        for unit in argo argo-ws; do
            domain=$(journalctl -u "$unit" --no-pager -n 500 2>/dev/null | grep -oE 'https://[a-zA-Z0-9.-]+\.trycloudflare\.com' | tail -1 | sed 's|https://||' || true)
            [[ -n "$domain" ]] && break
        done
    fi
    printf '%s' "$domain"
}

# apply_temp_domain <域名>：ws 占位符/旧临时域名回填订阅文件并重算 b64，写状态文件。
# 临时隧道模式 ws/订阅同域名，订阅占位符一并刷新；Token 模式订阅为固定域名、
# 无订阅占位符，只刷 ws 链接。旧域名只可能是旧 ws 临时域名，不碰固定订阅域名。
apply_temp_domain() {
    local domain="$1" old="" f
    [[ -n "$domain" ]] || return 0
    old=$(cat "$CONFIG_DIR/.argo-domain" 2>/dev/null || true)
    for f in "$CONFIG_DIR/sub/subscription.txt" "$CONFIG_DIR/sub/subscription-info.txt" "$CONFIG_DIR/sub/sing-box.json"; do
        [[ -f "$f" ]] || continue
        sed -i "s/TRY_CLOUDFLARE_WS/$domain/g; s/TRY_CLOUDFLARE_SUB/$domain/g" "$f" 2>/dev/null || true
        [[ -n "$old" && "$old" != "$domain" ]] && sed -i "s/$old/$domain/g" "$f" 2>/dev/null || true
    done
    if [[ -f "$CONFIG_DIR/sub/subscription.txt" ]]; then
        base64 -w0 "$CONFIG_DIR/sub/subscription.txt" > "$CONFIG_DIR/sub/subscription.b64" 2>/dev/null || base64 "$CONFIG_DIR/sub/subscription.txt" > "$CONFIG_DIR/sub/subscription.b64"
    fi
    printf '%s' "$domain" > "$CONFIG_DIR/.argo-domain" 2>/dev/null || true
    ARGO_DOMAIN_EFF="$domain"
    return 0
}

# fetch_temp_domain：generate 后等 ws 临时隧道域名出现并回填（最多 30 秒）
fetch_temp_domain() {
    local domain="" i=0
    while [[ $i -lt 30 ]]; do
        domain=$(query_temp_domain)
        [[ -n "$domain" ]] && break
        sleep 1; i=$((i + 1))
    done
    if [[ -z "$domain" ]]; then
        warn "还没取到 ws 临时隧道域名（Argo 可能还在连 Cloudflare），sb-agent 守护会继续盯，拿到后自动回填；也可稍后看日志（systemd: journalctl -u argo -u argo-ws；Alpine: tail $CONFIG_DIR/log/argo.log $CONFIG_DIR/log/argo-ws.log）"
        return 0
    fi
    apply_temp_domain "$domain"
    log "Argo ws 临时隧道域名：$domain（重启后会变）"
    return 0
}

# refresh_temp_domain_live：sb -n 前现查 ws 临时域名，变了就回填（仿 fscarmen）
refresh_temp_domain_live() {
    local domain; domain=$(query_temp_domain)
    [[ -n "$domain" ]] && apply_temp_domain "$domain"
    return 0
}
# start_cloudflared_service <name> <命令> <label>：模板注册并启动隧道（OpenRC/systemd 统一）
start_cloudflared_service() {
    local name="$1" cmd="$2" label="$3"
    register_service "$name" "$label" "$cmd"
    if is_alpine; then
        manual_restart "$name" "$label" || warn "$label 启动失败，看日志：tail -n 20 $CONFIG_DIR/log/$name.log"
        return 0
    fi
    systemctl restart "$name" 2>/dev/null || systemctl start "$name" 2>/dev/null || warn "$name 服务启动失败，请用 systemctl status $name 查看"
    log "$label 服务已启动（$name.service）"
    return 0
}

# stop_cloudflared_service <name> <label>
stop_cloudflared_service() {
    if is_alpine; then
        manual_stop "$1" "$2" >/dev/null 2>&1 || true
        openrc_remove "$1"
    fi
    remove_service_unit "$1"
    return 0
}
setup_argo() {
    resolve_agent_mode
    if [[ "$ARGO_TUNNEL_ENABLED" != "true" ]]; then
        # Argo 关：停并删全部隧道与旧多服务残留，不留残留对外暴露
        cleanup_legacy
        stop_cloudflared_service argo "Argo"
        stop_cloudflared_service argo-ws "ws 临时隧道"
        return 0
    fi
    require_agent
    setup_subscribe_service
    # agent 先起（分流源站就绪），旧多服务残留已由 setup_subscribe_service 的
    # cleanup_legacy 清理，隧道随后
    setup_agent_service
    install_cloudflared || { warn "cloudflared 不可用，Argo 隧道未启动（修好网络后重跑 generate-config）"; return 0; }
    # temp/json 单隧道 argo（temp 指分流 18080，json ingress 指 18080）；
    # token 订阅固定、ws 临时：argo 为 Token 固定隧道（面板 ingress 指 18080
    # 供订阅），argo-ws 为 ws 独立临时隧道指分流端口，watcher 回填 ws 域名
    case "$ARGO_TYPE" in
        temp)
            stop_cloudflared_service argo-ws "ws 临时隧道"
            start_cloudflared_service argo "$ARGO_RUNS" "Argo"
            fetch_temp_domain
            ;;
        json)
            stop_cloudflared_service argo-ws "ws 临时隧道"
            start_cloudflared_service argo "$ARGO_RUNS" "Argo"
            ;;
        token)
            if [[ "$SUBSCRIBE_ENABLED" == "true" ]]; then
                start_cloudflared_service argo "$ARGO_RUNS" "Argo 固定隧道（订阅）"
            else
                stop_cloudflared_service argo "Argo 固定隧道（订阅）"
            fi
            if [[ "$ARGO_ENABLED" == "true" ]]; then
                start_cloudflared_service argo-ws "$CLOUDFLARED_BIN tunnel --edge-ip-version auto --protocol http2 --no-autoupdate --metrics 127.0.0.1:$ARGO_METRICS_PORT_WS --url http://127.0.0.1:$AGENT_PORT" "ws 临时隧道"
                fetch_temp_domain
            else
                stop_cloudflared_service argo-ws "ws 临时隧道"
            fi
            ;;
    esac
    return 0
}
# ================= 12. systemd 与服务控制 =================
setup_systemd() {
    if is_alpine; then
        register_service sing-box "sing-box" "$BIN_PATH run -c $CONFIG_FILE"
        info "Alpine + OpenRC：已生成 /etc/init.d/sing-box 并开机自启，安装后自动启动，sb -s 可启停"
        return 0
    fi
    if [[ ! -f /etc/systemd/system/sing-box.service && ! -f /lib/systemd/system/sing-box.service ]]; then
        register_service sing-box "sing-box" "$BIN_PATH run -c $CONFIG_FILE"
    else
        systemctl daemon-reload
        systemctl enable sing-box >/dev/null 2>&1 || true
    fi
}

start_service() {
    if is_alpine; then
        register_service sing-box "sing-box" "$BIN_PATH run -c $CONFIG_FILE"
        if manual_restart sing-box "sing-box"; then
            log "sing-box 运行中 ✅（pid $(manual_pid sing-box)，日志 $CONFIG_DIR/log/sing-box.log，sb -s 可启停）"
            return 0
        fi
        err "sing-box 启动失败，看日志：tail -n 50 $CONFIG_DIR/log/sing-box.log"
        tail -n 50 "$CONFIG_DIR/log/sing-box.log" 2>/dev/null || true
        exit 1
    fi
    systemctl restart sing-box
    sleep 2
    if systemctl is-active --quiet sing-box; then
        log "sing-box 运行中 ✅"
        systemctl status sing-box --no-pager -l | head -20
    else
        err "启动失败，看 log：journalctl -u sing-box -n 50 --no-pager"
        journalctl -u sing-box -n 50 --no-pager || true
        exit 1
    fi
}

# ================= 13. 交互与管理（参考 fscarmen：主菜单/极速/自定义/sb 快捷指令） =================
# port-map 只输出命令不改文件；其余交互直接在本进程内改全局参数后调用安装/生成。
port_map_wizard() {
    # 交互式端口映射工具：逐项询问，生成可直接执行的命令（不改任何文件）
    # --port-map 与「选中协议的顺序」对齐，所以必须先问清装哪些协议，
    # 否则子集安装时映射会整体错位（v4.2 只按全选 7 个推算，子集会错）。
    echo "=== 端口映射设置（NAT/LXC 主机用）==="
    echo "可选协议：$(join_by ', ' "${PROTO_NAMES[@]}")"
    local ext_base ans proto_input layout_input
    read -r -p "要装哪些协议（逗号分隔，回车=全选 7 个）: " proto_input
    local -a protos=()
    if [[ -z "$proto_input" ]]; then
        protos=("${PROTO_NAMES[@]}")
    else
        local -a raw_protos=()
        IFS=',' read -ra raw_protos <<< "$proto_input"
        local raw norm
        for raw in "${raw_protos[@]}"; do
            norm=$(normalize_protocol "${raw// /}")
            if ! is_supported_protocol "$norm"; then
                err "不支持的协议：$raw（只留：xtls-reality / hysteria2 / tuic / vless-ws-tls / anytls-reality / naive / snell）"; return 1
            fi
            if printf '%s\n' "${protos[@]}" | grep -qx "$norm"; then
                err "协议重复：$norm"; return 1
            fi
            protos+=("$norm")
        done
    fi
    echo "内网监听端口：1. CF443系默认（xtls/hy2 443、tuic/anytls 8443、ws 2096、naive 2083、snell 2053）"
    echo "              2. 手动指定（逗号分隔，与协议顺序对齐，空位=默认）"
    read -r -p "请选择 [1]: " layout_input; layout_input="${layout_input:-1}"
    local manual_ports=""
    case "$layout_input" in
        1) ;;
        2) PORTS_CHECK_PROTOCOLS=$(IFS=','; echo "${protos[*]}")
           ask_input "端口列表（如 443,443,8443，空位=默认）: " "" v_ports_list || return 1
           manual_ports="${INPUT_VAL// /}" ;;
        *) err "只能选 1（CF443系默认）或 2（手动指定）"; return 1 ;;
    esac
    local -a internals=() manual_arr=()
    [[ -n "$manual_ports" ]] && IFS=',' read -ra manual_arr <<< "$manual_ports"
    local proto idx2=0
    for proto in "${protos[@]}"; do
        if [[ -n "${manual_arr[$idx2]:-}" ]]; then internals+=("${manual_arr[$idx2]}")
        else internals+=("$(protocol_cf_port "$proto")"); fi
        idx2=$((idx2 + 1))
    done
    read -r -p "外网映射起始端口（宿主机分给你的起始端口，直接回车=逐项填写）: " ext_base
    # 服务商按内网端口映射：共用内网端口的协议只问一次、共用外网端口；
    # vless-ws-tls 走 CDN/Argo 不占映射位，直接空位。
    local -a maps=()
    local -A seen=()
    local idx=0 seq=0 internal external
    for proto in "${protos[@]}"; do
        internal="${internals[$idx]}"
        if [[ "$proto" == "vless-ws-tls" ]]; then
            echo "$proto 走 CDN/Argo，不占 NAT 映射位（空位）"
            maps+=("")
        elif [[ -n "${seen[$internal]:-}" || "${seen[$internal]+set}" == "set" ]]; then
            echo "$proto 内网 $internal 与前面协议共用，外网端口同为 ${seen[$internal]:-同号}"
            maps+=("${seen[$internal]:-}")
        else
            if [[ -n "$ext_base" ]]; then
                external=$((ext_base + seq)); seq=$((seq + 1))
                read -r -p "$proto 内网 $internal -> 外网 [$external]（回车确认，输入数字改，输入 - 跳过映射）: " ans
                if [[ "$ans" == "-" ]]; then external=""; elif [[ -n "$ans" ]]; then external="$ans"; fi
            else
                read -r -p "$proto 内网 $internal -> 外网端口（回车=同号）: " external
            fi
            seen[$internal]="$external"
            maps+=("$external")
        fi
        idx=$((idx + 1))
    done
    local map_str proto_str
    map_str=$(IFS=','; echo "${maps[*]}")
    proto_str=$(IFS=','; echo "${protos[*]}")
    local layout_flag=""
    [[ -n "$manual_ports" ]] && layout_flag=" --ports $manual_ports"
    echo ""
    echo "生成配置命令："
    echo "  bash $0 generate-config --protocols $proto_str$layout_flag --port-map $map_str"
    echo "安装命令："
    echo "  bash $0 install --protocols $proto_str$layout_flag --port-map $map_str"
    echo "说明：内网监听端口不变，订阅链接使用外网端口；CDN/Argo 链接不受映射影响。"
    echo "注意：--port-map 按上面的协议顺序对齐，共用内网端口的协议共用外网端口；之后改协议子集要重跑本工具，别直接套用旧映射。"
}

# ---- 交互工具（仿 fscarmen：分步提示、默认值回车即过、校验失败重试 5 次）----
INPUT_VAL=""
ask_input() {
    # ask_input <提示> <默认值> [校验函数名]；结果放 INPUT_VAL，EOF 返回 1
    local prompt="$1" def="${2:-}" validator="${3:-}" tries=0
    while [[ $tries -lt 5 ]]; do
        if ! read -r -p "$prompt" INPUT_VAL; then return 1; fi
        [[ -z "$INPUT_VAL" ]] && INPUT_VAL="$def"
        if [[ -z "$validator" ]] || "$validator" "$INPUT_VAL"; then return 0; fi
        tries=$((tries + 1))
        echo "输入有误，请重新输入（剩余 $((5 - tries)) 次）"
    done
    err "输入错误达 5 次，脚本退出"
    exit 1
}
v_port()    { [[ "$1" =~ ^[0-9]+$ ]] && [[ "$1" -ge 1 && "$1" -le 65535 ]]; }
v_nonempty(){ [[ -n "$1" ]]; }
v_yn()      { [[ "$1" =~ ^[YyNn]$ ]]; }
v_domain()  { [[ "$1" =~ ^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]]; }
v_obfs()    { [[ "$1" == "gecko" || "$1" == "salamander" || "$1" == "none" ]]; }
v_letters() { letters_to_protocols "$1" >/dev/null 2>&1; }
v_12()      { [[ "$1" =~ ^[12]$ ]]; }
v_ports_list() { ports_list_valid "$1" "${PORTS_CHECK_PROTOCOLS:-${PROTOCOLS:-$DEFAULT_PROTOCOLS}}"; }
v_123()     { [[ "$1" =~ ^[123]$ ]]; }
v_1234()    { [[ "$1" =~ ^[1234]$ ]]; }
v_01()      { [[ "$1" =~ ^[01]$ ]]; }
v_12345()   { [[ "$1" =~ ^[12345]$ ]]; }
v_argo_json()  { [[ "$1" == *'"TunnelSecret"'* && "$1" == *'"TunnelID"'* ]]; }
v_argo_token() { [[ "$1" =~ ^[A-Za-z0-9+/=._-]{120,250}$ ]]; }

# argo_guide_select [allow_cdn]：固定隧道引导三选一 + 关闭（wizard 与 sb -d 共用）。
# 1 Json（推荐，ws+订阅共用固定域名）2 Token（订阅固定、ws 临时）
# 3 临时隧道（兜底）4 关闭 Argo；allow_cdn=1 时多 5 CDN 优选（仅 wizard 选了 ws）。
# 结果写入 ARGO/ARGO_DOMAIN/ARGO_AUTH（选 CDN 时置 ARGO_GUIDE_CDN=1 由调用方处理）；
# 默认值按当前设置（无设置默认临时隧道，零配置可过）。
argo_guide_select() {
    local allow_cdn="${1:-0}" def=3
    ARGO_GUIDE_CDN=0
    if [[ "${ARGO:-}" == "false" && -z "${CDN:-}" ]]; then def=4
    elif [[ -n "${CDN:-}" && "$allow_cdn" == "1" ]]; then def=5
    elif [[ -n "${ARGO_AUTH:-}" ]]; then
        if v_argo_json "$ARGO_AUTH"; then def=1; else def=2; fi
    fi
    echo "  1. 固定隧道 Json（推荐：ws+订阅共用固定域名，链接永不变）"
    echo "     需域名托管 Cloudflare，并准备隧道凭据 Json（含 TunnelID/TunnelSecret，cloudflared tunnel create 生成）"
    echo "  2. 固定隧道 Token（订阅走固定域名、ws 走临时隧道）"
    echo "     需在 Cloudflare 面板把固定域名 ingress 路由指向 http://127.0.0.1:$AGENT_PORT（sb-agent 分流口）"
    echo "  3. 临时隧道（兜底：零配置，trycloudflare 随机域名，重启会变，守护自动刷新链接）"
    echo "  4. 关闭 Argo（ws 与订阅无隧道）"
    [[ "$allow_cdn" == "1" ]] && echo "  5. CDN 优选（要自己的 CF 域名 + Origin Rule，不用 Argo）"
    local validator=v_1234; [[ "$allow_cdn" == "1" ]] && validator=v_12345
    ask_input "请选择 [$def]: " "$def" "$validator" || return 1
    case "$INPUT_VAL" in
        1) ARGO="true"
           echo "  Json 模式：域名需已托管 Cloudflare，凭据 Json 在 cloudflared tunnel create 后生成（含 AccountTag/TunnelSecret/TunnelID）。"
           ask_input "固定隧道域名 [${ARGO_DOMAIN:-}]: " "${ARGO_DOMAIN:-}" v_domain || return 1
           ARGO_DOMAIN="$INPUT_VAL"
           local def_auth=""; v_argo_json "${ARGO_AUTH:-}" && def_auth="$ARGO_AUTH"
           ask_input "凭据 Json（一行粘贴，含 TunnelID/TunnelSecret${def_auth:+，回车保留现有}）: " "$def_auth" v_argo_json || return 1
           ARGO_AUTH="$INPUT_VAL" ;;
        2) ARGO="true"
           echo "  Token 模式：订阅走固定域名，请先在 Cloudflare 面板把该域名 ingress 路由指向 http://127.0.0.1:$AGENT_PORT；ws 另起临时隧道。"
           ask_input "固定隧道域名 [${ARGO_DOMAIN:-}]: " "${ARGO_DOMAIN:-}" v_domain || return 1
           ARGO_DOMAIN="$INPUT_VAL"
           local def_token=""; v_argo_token "${ARGO_AUTH:-}" && def_token="$ARGO_AUTH"
           ask_input "隧道 Token（120-250 字符${def_token:+，回车保留现有}）: " "$def_token" v_argo_token || return 1
           ARGO_AUTH="$INPUT_VAL" ;;
        3) ARGO="true"; ARGO_DOMAIN=""; ARGO_AUTH="" ;;
        4) ARGO="false" ;;
        5) ARGO_GUIDE_CDN=1 ;;
    esac
    return 0
}

# letters_to_protocols <a|字母组合如 bcd|逗号分隔名字>：输出逗号分隔协议名，非法返回 1
letters_to_protocols() {
    local input="${1// /}" out="" i ch
    [[ -z "$input" ]] && return 1
    if [[ "$input" == "a" ]]; then echo "$DEFAULT_PROTOCOLS"; return 0; fi
    if [[ "$input" =~ ^[bcdefgh]+$ ]]; then
        for ((i = 0; i < ${#input}; i++)); do
            ch="${input:i:1}"
            [[ "$out" == *"$(normalize_protocol "$ch")"* ]] && return 1
            out="${out:+$out,}$(normalize_protocol "$ch")"
        done
        echo "$out"; return 0
    fi
    local -a raw=()
    IFS=',' read -ra raw <<< "$input"
    local r norm
    for r in "${raw[@]}"; do
        norm=$(normalize_protocol "$r")
        is_supported_protocol "$norm" || return 1
        [[ ",$out," == *",$norm,"* ]] && return 1
        out="${out:+$out,}$norm"
    done
    echo "$out"
}

protocols_to_letters() {
    local out="" p i
    local -a arr=()
    IFS=',' read -ra arr <<< "$1"
    for p in "${arr[@]}"; do
        i=$(protocol_index "$p") || continue
        out="$out${PROTO_LETTERS[i]}"
    done
    [[ "$out" == "bcdefgh" ]] && out="a"
    echo "$out"
}

is_installed() { [[ -f "$CONFIG_FILE" ]]; }
service_active() {
    if is_alpine; then
        case "$1" in
            sing-box|argo|argo-ws|argo-subscribe) manual_running "$1" ;;
            sing-box-agent) manual_running agent ;;
            *) return 1 ;;
        esac
        return
    fi
    command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$1" 2>/dev/null
}

require_installed() {
    if ! is_installed; then
        echo "sing-box 还没有安装，请先选极速安装或自定义安装。"
        return 1
    fi
    return 0
}

# sb 快捷指令：把脚本自身复制到 $CONFIG_DIR/sb.sh，$SB_PATH 软链指向它（仿 fscarmen 的 sb，
# 区别是它每次联网拉最新版，我们没有公开下载地址，装的是本地副本，更新脚本后重跑 install 即刷新）。
# 以 bash <(wget ...) 方式运行时 $0 不是普通文件，复制不了就明确提示，不装坏的 sb。
install_sb_shortcut() {
    if [[ ! -f "$0" ]]; then
        warn "当前以管道/进程替换方式运行（\$0=$0），无法创建 sb 快捷指令；把脚本下载成文件后重跑 install 即可"
        return 0
    fi
    mkdir -p "$CONFIG_DIR/conf" "$CONFIG_DIR/sub" "$CONFIG_DIR/cert" "$CONFIG_DIR/log" "$(dirname "$SB_PATH")"
    if [[ "$(readlink -f "$0" 2>/dev/null || echo "$0")" != "$(readlink -f "$CONFIG_DIR/sb.sh" 2>/dev/null || echo "$CONFIG_DIR/sb.sh")" ]]; then
        cp "$0" "$CONFIG_DIR/sb.sh" || { warn "复制脚本到 $CONFIG_DIR/sb.sh 失败，sb 快捷指令未创建"; return 0; }
    fi
    chmod +x "$CONFIG_DIR/sb.sh"
    ln -sf "$CONFIG_DIR/sb.sh" "$SB_PATH" || { warn "创建 $SB_PATH 软链失败，sb 快捷指令未创建"; return 0; }
    log "创建快捷指令 [ sb ] 成功：sb 菜单 / sb -n 节点 / sb -d 改参数 / sb -r 增删协议 / sb -t 流量统计"
}

remove_sb_shortcut() {
    rm -f "$SB_PATH" "$CONFIG_DIR/sb.sh"
}


show_nodes() {
    refresh_temp_domain_live
    if [[ ! -f "$CONFIG_DIR/sub/subscription-info.txt" && ! -f "$CONFIG_DIR/sub/subscription.txt" ]]; then
        echo "sing-box 还没有安装（找不到 $CONFIG_DIR/sub/subscription-info.txt），请先安装。"
        return 1
    fi
    echo "=================================================="
    echo " 节点信息（$CONFIG_DIR/sub/subscription-info.txt）"
    echo "=================================================="
    [[ -f "$CONFIG_DIR/sub/subscription-info.txt" ]] && cat "$CONFIG_DIR/sub/subscription-info.txt"
    if [[ -f "$CONFIG_DIR/sub/subscription.b64" ]]; then
        echo ""
        echo "订阅 base64（贴给客户端导入）："
        cat "$CONFIG_DIR/sub/subscription.b64"; echo ""
    fi
    if [[ -f "$CONFIG_DIR/sub/sing-box.json" ]]; then
        echo ""
        echo "完整客户端配置：$CONFIG_DIR/sub/sing-box.json（外部模板 + 出站注入，含凭据，勿外传）"
    fi
    # 订阅链接（经 Argo）：按 last-args 与临时域名状态文件现算，域名变化后这里最准
    if [[ -f "$CONFIG_DIR/conf/last-args.conf" ]]; then
        local _save_migrate="$LOAD_MIGRATE"; LOAD_MIGRATE=0
        load_last_args_file "$CONFIG_DIR/conf/last-args.conf" 2>/dev/null || true
        LOAD_MIGRATE="$_save_migrate"
        echo ""
        if [[ "${ARGO:-false}" == "true" && "${SUBSCRIBE_ARGO:-true}" == "true" && -n "${SUBSCRIBE_TOKEN:-}" ]]; then
            local sub_domain=""
            if [[ -n "${ARGO_AUTH:-}" && "$ARGO_AUTH" == *"TunnelSecret"* ]]; then
                sub_domain="$ARGO_DOMAIN"
            else
                sub_domain=$(cat "$CONFIG_DIR/.argo-domain" 2>/dev/null || true)
            fi
            if [[ -n "$sub_domain" ]]; then
                echo "订阅链接（经 Argo 隧道，含全部凭据，勿外传）："
                echo "  订阅（单链接自动分格式：sing-box 客户端得 JSON，Throne 等得 base64）：https://$sub_domain/$SUBSCRIBE_TOKEN/sub"
                echo "  手动指定格式（兜底）：在上面链接后加 ?format=txt|sing-box（txt=明文，sing-box=完整 JSON 配置）"
                echo "  动态订阅：$([ "${DYNAMIC_SUB:-false}" == "true" ] && echo "开（用域名/IPv4/IPv6 访问订阅，直连节点地址换成该 Host，ws 不变）" || echo "关（--dynamic-sub true 或 sb -d 第 13 项开启）")"
            else
                echo "订阅链接：临时隧道域名还没拿到（守护会自动回填 client-info），稍后 sb -n 再看，或看隧道日志（Alpine: tail $CONFIG_DIR/log/argo.log）"
            fi
        elif [[ "${ARGO:-false}" == "true" ]]; then
            echo "订阅链接：已关闭（sb -d 第 10 项可开启）"
        else
            echo "订阅链接：无（Argo 未开启；sb -d 开启 Argo 后自动带上）"
        fi
    fi
    return 0
}

# 改参数/增删协议共用：沿用 last-args 凭证重新生成并重启
regenerate_and_restart() {
    check_root
    detect_os; detect_arch
    generate_config
    start_service
    setup_argo
    setup_stats_service
    install_sb_shortcut
    show_nodes || true
}

change_params() {
    require_installed || return 1
    [[ -f "$CONFIG_DIR/conf/last-args.conf" || -f "$CONFIG_DIR/conf/config.json" ]] || { echo "找不到现有安装（$CONFIG_DIR/conf/config.json），无法改参数；请重跑 install。"; return 1; }
    load_last_args
    [[ -z "${ARGO:-}" ]] && ARGO="true"   # 未表态默认开临时隧道，重新生成时落盘
    local argo_label="关"
    if [[ "${ARGO:-false}" == "true" && -n "${ARGO_AUTH:-}" ]]; then
        if [[ "$ARGO_AUTH" == *'"TunnelSecret"'* ]]; then argo_label="固定隧道 Json ${ARGO_DOMAIN:-}"; else argo_label="固定隧道 Token ${ARGO_DOMAIN:-}（订阅固定、ws 临时）"; fi
    fi
    [[ "${ARGO:-false}" == "true" && -z "${ARGO_AUTH:-}" ]] && argo_label="临时隧道（默认）"
    echo "=== 修改参数（当前生效值，改完重新生成，凭证不变）==="
    echo " 1. 端口            当前: $(ports_label)"
    echo " 2. SNI             当前: ${SNI:-www.microsoft.com}"
    local node_label="${NODE_NAME:-}"
    [[ -z "$node_label" ]] && node_label="sing-box（旧默认，重新生成时自动生成国旗+主机名）"
    echo " 3. 节点名          当前: $node_label"
    echo " 4. CDN 优选        当前: ${CDN:-关}${VLESS_HOST_DOMAIN:+（域名 $VLESS_HOST_DOMAIN）}"
    echo " 5. Argo 隧道       当前: $argo_label"
    echo " 6. Hy2 混淆        当前: ${HY2_OBFS:-gecko}"
    echo " 7. 服务器 IP       当前: ${SERVER_IP:-自动探测}（输入 - 恢复自动）"
    echo " 8. 生成订阅文件    当前: ${SUBSCRIBE:-true}"
    echo " 9. 客户端模板      当前: ${CLIENT_TEMPLATE:-默认（Maxrxf/client_template）}"
    echo " 10. 订阅 Argo 访问 当前: $([[ "${SUBSCRIBE_ARGO:-true}" == "true" ]] && echo 开 || echo 关)（随 Argo 隧道对外，可重置 token）"
    echo " 12. Hy2 Realm 打洞 当前: $([[ "${HY2_REALM:-false}" == "true" ]] && echo "开（$HY2_REALM_URL）" || echo 关)（无公网入口/NAT 机器用，与端口跳跃互斥）"
    echo " 11. 流量统计      当前: $([[ "${STATS:-true}" == "true" ]] && echo 开 || echo 关)（本地统计，sb -t 查看）"
    echo " 13. 动态订阅      当前: $([[ "${DYNAMIC_SUB:-false}" == "true" ]] && echo 开 || echo 关)（按 Host 渲染直连节点地址，适合多 IP/域名）"
    echo " 0. 返回"
    ask_input "请选择要改的编号: " "0" || return 0
    case "$INPUT_VAL" in
        0) return 0 ;;
        1) echo " 1. 恢复 CF443系默认（xtls/hy2 443、tuic/anytls 8443、ws 2096、naive 2083、snell 2053）"
           echo " 2. 手动指定端口列表（逗号分隔，与协议顺序对齐，空位=默认）"
           ask_input "选择 [1]: " "1" v_12 || return 0
           case "$INPUT_VAL" in
               1) PORTS="" ;;
               2) PORTS_CHECK_PROTOCOLS="${PROTOCOLS:-$DEFAULT_PROTOCOLS}"
                  echo "当前协议顺序：${PROTOCOLS:-$DEFAULT_PROTOCOLS}"
                  ask_input "端口列表 [${PORTS:-默认}]: " "${PORTS:-}" v_ports_list || return 0
                  PORTS="${INPUT_VAL// /}"; CLI_PORTS_SET=1; SAVED_PROTOCOLS="${PROTOCOLS:-$DEFAULT_PROTOCOLS}" ;;
           esac ;;
        2) ask_input "SNI [${SNI:-www.microsoft.com}]: " "${SNI:-www.microsoft.com}" v_nonempty || return 0
           SNI="$INPUT_VAL" ;;
        3) local node_def="${NODE_NAME:--}"
           ask_input "节点名主机名部分，国旗固定（输入 - 或 auto 恢复主机名）[$node_def]: " "$node_def" v_nonempty || return 0
           if [[ "$INPUT_VAL" == "-" || "$INPUT_VAL" == "auto" ]]; then
               NODE_NAME=""; NODE_NAME_MANUAL=0; NODE_NAME_FORCE_AUTO=1; NODE_NAME_LEGACY_DEFAULT=0
           else
               NODE_NAME="$INPUT_VAL"; NODE_NAME_MANUAL=1; NODE_NAME_FORCE_AUTO=0; NODE_NAME_LEGACY_DEFAULT=0
           fi ;;
        4) echo " 0. 关闭 CDN  1. 开启/更换优选"
           ask_input "选择: " "1" v_01 || return 0
           if [[ "$INPUT_VAL" == "0" ]]; then
               CDN=""; CDN_HOST=""
           else
               list_cdn
               ask_input "优选序号 1-${#CDN_DOMAIN[@]} 或域名/IP[:端口] [${CDN:-1}]: " "${CDN:-1}" v_nonempty || return 0
               CDN="$INPUT_VAL"
               ask_input "你的 Cloudflare 域名（必填）[${VLESS_HOST_DOMAIN:-}]: " "${VLESS_HOST_DOMAIN:-}" v_domain || return 0
               VLESS_HOST_DOMAIN="$INPUT_VAL"
           fi ;;
        5) argo_guide_select 0 || return 0 ;;
        6) ask_input "Hy2 混淆 gecko/salamander/none [${HY2_OBFS:-gecko}]: " "${HY2_OBFS:-gecko}" v_obfs || return 0
           HY2_OBFS="$INPUT_VAL" ;;
        7) ask_input "服务器 IP（- = 自动探测）[${SERVER_IP:-自动}]: " "${SERVER_IP:--}" v_nonempty || return 0
           if [[ "$INPUT_VAL" == "-" ]]; then SERVER_IP_OVERRIDE=""; SERVER_IP=""; else SERVER_IP_OVERRIDE="$INPUT_VAL"; SERVER_IP="$INPUT_VAL"; fi ;;
        8) ask_input "生成订阅 true/false [${SUBSCRIBE:-true}]: " "${SUBSCRIBE:-true}" v_nonempty || return 0
           case "$INPUT_VAL" in true|false) SUBSCRIBE="$INPUT_VAL" ;; *) echo "只能填 true 或 false"; return 1 ;; esac ;;
        9) echo " 1. 恢复默认模板（Maxrxf/client_template，拉取失败用缓存/内嵌兜底）"
           echo " 2. 自定义模板 URL（需含 <OUTBOUND_REPLACE>/<NODE_REPLACE> 占位符）"
           echo " 3. 本地模板文件（需含 <OUTBOUND_REPLACE>/<NODE_REPLACE> 占位符）"
           ask_input "选择 [1]: " "1" v_123 || return 0
           case "$INPUT_VAL" in
               1) CLIENT_TEMPLATE="" ;;
               2) ask_input "模板 URL [${CLIENT_TEMPLATE:-}]: " "${CLIENT_TEMPLATE:-}" v_nonempty || return 0
                  CLIENT_TEMPLATE="$INPUT_VAL" ;;
               3) ask_input "模板文件路径 [${CLIENT_TEMPLATE:-}]: " "${CLIENT_TEMPLATE:-}" v_nonempty || return 0
                  CLIENT_TEMPLATE="$INPUT_VAL" ;;
           esac ;;
        12) echo " 1. 开启 Realm（默认公共 realm.hy2.io） 2. 关闭 3. 自定义 realm server"
           ask_input "选择 [1]: " "1" v_123 || return 0
           case "$INPUT_VAL" in
               1) HY2_REALM="true"; HY2_HOPPING="" ;;
               2) HY2_REALM="false" ;;
               3) HY2_REALM="true"; HY2_HOPPING=""
                  ask_input "realm server URL [$HY2_REALM_URL]: " "$HY2_REALM_URL" v_nonempty || return 0
                  HY2_REALM_URL="$INPUT_VAL"
                  ask_input "realm token [$HY2_REALM_TOKEN]: " "$HY2_REALM_TOKEN" v_nonempty || return 0
                  HY2_REALM_TOKEN="$INPUT_VAL"
                  ask_input "realm_id（回车用 UUID）[${HY2_REALM_ID:-}]: " "${HY2_REALM_ID:-}" || return 0
                  HY2_REALM_ID="$INPUT_VAL" ;;
           esac ;;
        11) echo " 1. 开启流量统计 2. 关闭 3. 重置统计基线（不清配置，只清累计）"
           ask_input "选择 [1]: " "1" v_123 || return 0
           case "$INPUT_VAL" in
               1) STATS="true" ;;
               2) STATS="false" ;;
               3) show_stats reset; return 0 ;;
           esac ;;
        13) echo " 1. 开启动态订阅 2. 关闭"
           ask_input "选择 [1]: " "1" v_12 || return 0
           case "$INPUT_VAL" in
               1) DYNAMIC_SUB="true" ;;
               2) DYNAMIC_SUB="false" ;;
           esac ;;
        10) echo " 1. 开启订阅 Argo 访问 2. 关闭 3. 重置订阅 token（旧链接立即失效）"
           ask_input "选择 [1]: " "1" v_123 || return 0
           case "$INPUT_VAL" in
               1) SUBSCRIBE_ARGO="true" ;;
               2) SUBSCRIBE_ARGO="false" ;;
               3) SUBSCRIBE_ARGO="true"; SUBSCRIBE_TOKEN="" ;;
           esac ;;
        *) echo "无效编号"; return 1 ;;
    esac
    regenerate_and_restart
}

change_protocols() {
    require_installed || return 1
    [[ -f "$CONFIG_DIR/conf/last-args.conf" || -f "$CONFIG_DIR/conf/config.json" ]] || { echo "找不到现有安装（$CONFIG_DIR/conf/config.json），无法增删协议；请重跑 install。"; return 1; }
    load_last_args
    echo "=== 增加 / 删除协议 ==="
    echo "当前协议：${PROTOCOLS:-$DEFAULT_PROTOCOLS}（字母 $(protocols_to_letters "${PROTOCOLS:-$DEFAULT_PROTOCOLS}")）"
    local i
    for i in "${!PROTO_NAMES[@]}"; do echo "  ${PROTO_LETTERS[i]}. ${PROTO_NAMES[i]}"; done
    echo "  a. 全部"
    ask_input "输入新的字母组合（如 bcd，回车保持不变）: " "$(protocols_to_letters "${PROTOCOLS:-$DEFAULT_PROTOCOLS}")" v_letters || return 0
    local new_protocols
    new_protocols=$(letters_to_protocols "$INPUT_VAL")
    [[ -z "${ARGO:-}" ]] && ARGO="true"   # 未表态默认开临时隧道
    if [[ ",$new_protocols," == *",vless-ws-tls,"* && -z "${CDN:-}" && "${ARGO:-false}" != "true" ]]; then
        ask_input "vless-ws-tls 需要 CDN 或 Argo 才能用，开启 Argo 临时隧道吗 [Y/n]: " "y" v_yn || return 0
        if [[ "$INPUT_VAL" =~ ^[Yy]$ ]]; then
            ARGO="true"; ARGO_DOMAIN=""; ARGO_AUTH=""
        elif [[ "$new_protocols" == "vless-ws-tls" ]]; then
            echo "只选 vless-ws-tls 又不开 CDN/Argo 没法生成，已取消。"
            return 1
        else
            echo "注意：vless-ws-tls 将被跳过（不开 CDN/Argo 时不生成）。"
        fi
    fi
    PROTOCOLS="$new_protocols"
    if [[ -n "${PORT_MAP:-}" ]]; then
        warn "协议子集变了，原 --port-map 对齐失效，已清除（NAT 映射请重跑 port-map 工具）"
        PORT_MAP=""
    fi
    # 端口列表不清：prepare_effective_ports 按协议名重映射，已装协议端口保持不变
    regenerate_and_restart
}

toggle_service() {
    local svc="$1" label="$2"
    check_root
    detect_os >/dev/null 2>&1 || true
    if [[ "$svc" == "argo" ]]; then
        # sb -a 只启停隧道（argo + Token 模式 ws 临时隧道 argo-ws）；agent 还兼统计/本地订阅，不停，
        # 启动隧道时确保 agent 在跑
        if is_alpine; then
            local names=() n
            for n in argo argo-ws; do
                service_configured "$n" && names+=("$n")
            done
            if [[ ${#names[@]} -eq 0 ]]; then
                echo "Argo 还没有配置，请先用 sb -d 开启 Argo（或重跑 install，默认开临时隧道）。"
                return 1
            fi
            local any_active="false"
            for n in "${names[@]}"; do manual_running "$n" && any_active="true"; done
            if [[ "$any_active" == "true" ]]; then
                for n in "${names[@]}"; do manual_stop "$n" "$n" >/dev/null 2>&1 || true; done
                echo "Argo 已停止（sb-agent 保持运行，统计/本地订阅不受影响）"
            else
                service_configured agent && manual_start agent "sb-agent 守护进程"
                for n in "${names[@]}"; do manual_start "$n" "$n"; done
                echo "Argo 已启动"
            fi
            return 0
        fi
        local units=() u
        for u in argo argo-ws; do
            [[ -f "/etc/systemd/system/$u.service" ]] && units+=("$u")
        done
        if [[ ${#units[@]} -eq 0 ]]; then
            echo "Argo 还没有配置，请先用 sb -d 开启 Argo。"
            return 1
        fi
        local any_active="false"
        for u in "${units[@]}"; do service_active "$u" && any_active="true"; done
        if [[ "$any_active" == "true" ]]; then
            for u in "${units[@]}"; do systemctl disable --now "$u" 2>/dev/null || systemctl stop "$u" 2>/dev/null || true; done
            echo "Argo 已停止（sb-agent 保持运行，统计/本地订阅不受影响）"
        else
            [[ -f /etc/systemd/system/sing-box-agent.service ]] && { systemctl enable --now sing-box-agent 2>/dev/null || systemctl start sing-box-agent 2>/dev/null || true; }
            for u in "${units[@]}"; do systemctl enable --now "$u" 2>/dev/null || systemctl start "$u" 2>/dev/null || true; done
            echo "Argo 已启动"
        fi
        return 0
    fi
    if is_alpine; then
        if manual_running sing-box; then
            manual_stop sing-box "$label"
        else
            service_configured sing-box || register_service sing-box "sing-box" "$BIN_PATH run -c $CONFIG_FILE"
            if manual_start sing-box "$label"; then
                echo "$label 已启动（日志 $CONFIG_DIR/log/sing-box.log）"
            else
                echo "$label 启动失败，看日志：tail -n 50 $CONFIG_DIR/log/sing-box.log"
                return 1
            fi
        fi
        return 0
    fi
    if service_active "$svc"; then
        systemctl disable --now "$svc" 2>/dev/null || systemctl stop "$svc" 2>/dev/null || true
        echo "$label 已停止"
    else
        systemctl enable --now "$svc" 2>/dev/null || systemctl start "$svc" 2>/dev/null || true
        if service_active "$svc"; then echo "$label 已启动"; else echo "$label 启动失败，看日志：journalctl -u $svc -n 50"; return 1; fi
    fi
    return 0
}

# 极速安装（仿 fscarmen -l）：零提问，全选 + CF443系端口 + Argo（默认临时隧道）让 WS 能用；
# 不带 CDN（没域名优选链接是死的），重装时沿用 last-args 凭证；
# 已配固定隧道或明确关过 Argo 的机器沿用原设置，不被临时隧道覆盖/擅自重开。
fast_install() {
    [[ -f "$CONFIG_DIR/conf/last-args.conf" ]] && load_last_args
    echo "极速安装：全选 7 协议 + CF443系端口 + Argo（默认临时隧道，WS 靠它连通），其余全用默认值。"
    PROTOCOLS="$DEFAULT_PROTOCOLS"
    PORTS=""; PORT_MAP=""
    CDN=""; CDN_HOST=""
    if [[ "${ARGO:-}" == "false" ]]; then
        echo "参数记忆里 Argo 是关的，极速安装沿用关闭（ws 将被跳过；想开用 sb -d 或重跑 install --argo true）。"
    elif [[ -n "${ARGO_AUTH:-}" ]]; then
        ARGO="true"
        echo "沿用已配置的 Argo 固定隧道（${ARGO_DOMAIN:-}），不换临时隧道。"
    else
        ARGO="true"; ARGO_DOMAIN=""; ARGO_AUTH=""
    fi
    SUBSCRIBE="true"; SUBSCRIBE_ARGO="true"; DYNAMIC_SUB="false"; STATS="true"; HY2_REALM="false"
    NODE_NAME=""; NODE_NAME_MANUAL=0; NODE_NAME_FORCE_AUTO=1; NODE_NAME_LEGACY_DEFAULT=0
    do_install
}

# 自定义安装：分步向导，只问必要项，高级项（Hy2 带宽/跳跃、CDN 端口等）走命令行参数
custom_install() {
    [[ -f "$CONFIG_DIR/conf/last-args.conf" ]] && load_last_args
    local step=0
    echo "=== 自定义安装（回车用默认值，输入错误可重试）==="

    step=$((step + 1)); echo ""; echo "[步骤 $step] 选择协议（字母多选，如 bcd；a=全选）"
    local i
    for i in "${!PROTO_NAMES[@]}"; do echo "  ${PROTO_LETTERS[i]}. ${PROTO_NAMES[i]}"; done
    local def_letters; def_letters=$(protocols_to_letters "${PROTOCOLS:-$DEFAULT_PROTOCOLS}")
    ask_input "请选择 [${def_letters}]: " "$def_letters" v_letters || return 0
    PROTOCOLS=$(letters_to_protocols "$INPUT_VAL")
    local has_ws="false"
    [[ ",$PROTOCOLS," == *",vless-ws-tls,"* ]] && has_ws="true"

    step=$((step + 1)); echo ""; echo "[步骤 $step] 端口"
    echo "  1. CF443系默认（xtls/hy2 443、tuic/anytls 8443、ws 2096、naive 2083、snell 2053）"
    echo "  2. 手动指定（逗号分隔，与协议顺序对齐，空位=默认）"
    local def_choice=1 cur_ports=""
    if [[ -n "${PORTS:-}" ]]; then
        def_choice=2
        if [[ -n "${SAVED_PROTOCOLS:-}" && "$SAVED_PROTOCOLS" != "$PROTOCOLS" ]]; then
            cur_ports=$(remap_ports_for "$SAVED_PROTOCOLS" "$PORTS" "$PROTOCOLS")
        else
            cur_ports="$PORTS"
        fi
    fi
    ask_input "请选择 [$def_choice]: " "$def_choice" v_12 || return 0
    case "$INPUT_VAL" in
        1) PORTS="" ;;
        2) PORTS_CHECK_PROTOCOLS="$PROTOCOLS"
           echo "协议顺序：$PROTOCOLS"
           ask_input "端口列表（如 443,443,8443，空位=默认）${cur_ports:+ [$cur_ports]}: " "$cur_ports" v_ports_list || return 0
           PORTS="${INPUT_VAL// /}"; CLI_PORTS_SET=1; SAVED_PROTOCOLS="$PROTOCOLS" ;;
    esac

    step=$((step + 1)); echo ""; echo "[步骤 $step] Argo 隧道（ws 回源 + 订阅对外访问；有域名建议固定隧道）"
    while true; do
        if [[ "$has_ws" == "true" ]]; then
            argo_guide_select 1 || return 0
        else
            echo "（未选 vless-ws-tls，Argo 只给订阅对外访问用）"
            argo_guide_select 0 || return 0
        fi
        if [[ "${ARGO_GUIDE_CDN:-0}" == "1" ]]; then
            ARGO="false"
            ask_input "你的 Cloudflare 域名（必填，橙色云朵 + SSL Full）: " "${VLESS_HOST_DOMAIN:-}" v_domain || return 0
            VLESS_HOST_DOMAIN="$INPUT_VAL"
            list_cdn
            ask_input "优选序号 1-${#CDN_DOMAIN[@]} 或域名/IP[:端口] [${CDN:-1}]: " "${CDN:-1}" v_nonempty || return 0
            CDN="$INPUT_VAL"; break
        fi
        CDN=""
        if [[ "${ARGO:-false}" != "true" && "$PROTOCOLS" == "vless-ws-tls" ]]; then
            echo "只选了 vless-ws-tls，关闭 Argo 没法装，请重新选。"
            continue
        fi
        break
    done

    step=$((step + 1)); echo ""; echo "[步骤 $step] NAT/LXC 端口映射（普通 VPS 回车跳过）"
    local def_nat="n"; [[ -n "${PORT_MAP:-}" ]] && def_nat="y"
    ask_input "宿主机是端口映射的吗 [y/N]: " "$def_nat" v_yn || return 0
    if [[ "$INPUT_VAL" =~ ^[Yy]$ ]]; then
        ask_input "外网映射起始端口: " "" v_port || return 0
        local ext_base="$INPUT_VAL" seq=0 proto external maps=()
        local -a sel=()
        local -A seen_port=()
        IFS=',' read -ra sel <<< "$PROTOCOLS"
        # 按内网端口去重分配：共用内网端口共用外网端口，ws 走 Argo 不占位
        for proto in "${sel[@]}"; do
            if [[ "$proto" == "vless-ws-tls" ]]; then
                maps+=("")
            elif [[ "${seen_port[$(protocol_cf_port "$proto")]+set}" == "set" ]]; then
                maps+=("${seen_port[$(protocol_cf_port "$proto")]}")
            else
                external=$((ext_base + seq)); seq=$((seq + 1))
                seen_port[$(protocol_cf_port "$proto")]="$external"
                maps+=("$external")
            fi
        done
        PORT_MAP=$(IFS=','; echo "${maps[*]}")
        echo "映射列表：$PORT_MAP（与协议顺序对齐，共用内网端口共用外网端口、ws 不占位；逐项微调可用 port-map 工具）"
    else
        PORT_MAP=""
    fi

    if [[ ",$PROTOCOLS," == *",hysteria2,"* ]]; then
        step=$((step + 1)); echo ""; echo "[步骤 $step] Hy2 Realm 打洞（无公网入口/NAT 机器用，有公网入口回车跳过）"
        local def_realm="n"; [[ "${HY2_REALM:-false}" == "true" ]] && def_realm="y"
        ask_input "启用 Realm 吗 [y/N]: " "$def_realm" v_yn || return 0
        if [[ "$INPUT_VAL" =~ ^[Yy]$ ]]; then
            HY2_REALM="true"; HY2_HOPPING=""
            ask_input "realm server URL [$HY2_REALM_URL]: " "$HY2_REALM_URL" v_nonempty || return 0
            HY2_REALM_URL="$INPUT_VAL"
            ask_input "realm token [$HY2_REALM_TOKEN]: " "$HY2_REALM_TOKEN" v_nonempty || return 0
            HY2_REALM_TOKEN="$INPUT_VAL"
        else
            HY2_REALM="false"
        fi
    fi

    step=$((step + 1)); echo ""; echo "[步骤 $step] 节点名与 SNI"
    local node_def="${NODE_NAME:-}"
    if [[ -z "$node_def" ]]; then
        auto_node_name
        node_def="$AUTO_NODE_NAME"
    fi
    ask_input "节点名主机名部分，国旗固定（回车用主机名）[$node_def]: " "$node_def" v_nonempty || return 0
    NODE_NAME="$INPUT_VAL"; NODE_NAME_MANUAL=1; NODE_NAME_FORCE_AUTO=0; NODE_NAME_LEGACY_DEFAULT=0
    ask_input "SNI [${SNI:-www.microsoft.com}]: " "${SNI:-www.microsoft.com}" v_nonempty || return 0
    SNI="$INPUT_VAL"

    echo ""; echo "=== 汇总确认 ==="
    echo "协议：$PROTOCOLS"
    echo "端口：$(ports_label)"
    validate_protocols "$PROTOCOLS"
    ports_arr=()
    [[ -n "${PORTS:-}" ]] && IFS=',' read -ra ports_arr <<< "$PORTS"
    prepare_effective_ports
    local -a sel2=() map_arr2=()
    IFS=',' read -ra sel2 <<< "$PROTOCOLS"
    [[ -n "${PORT_MAP:-}" ]] && IFS=',' read -ra map_arr2 <<< "$PORT_MAP"
    local j=0 p2 lp
    for p2 in "${sel2[@]}"; do
        lp=$(resolve_listen_port "$p2" "$j")
        if [[ -n "${map_arr2[$j]:-}" ]]; then
            echo "  $p2 内网 $lp -> 外网 ${map_arr2[$j]}"
        else
            echo "  $p2 端口 $lp"
        fi
        j=$((j + 1))
    done
    [[ "${ARGO:-false}" == "true" && -z "${ARGO_AUTH:-}" ]] && echo "Argo：临时隧道（默认开启）"
    if [[ "${ARGO:-false}" == "true" && -n "${ARGO_AUTH:-}" ]]; then
        if [[ "$ARGO_AUTH" == *'"TunnelSecret"'* ]]; then echo "Argo：固定隧道 Json ${ARGO_DOMAIN:-}（ws+订阅共用固定域名）"; else echo "Argo：固定隧道 Token ${ARGO_DOMAIN:-}（订阅固定、ws 临时；面板 ingress 需指 127.0.0.1:$AGENT_PORT）"; fi
    fi
    [[ "${ARGO:-false}" != "true" ]] && echo "Argo：关（ws 与订阅无隧道，sb -d 可开启）"
    [[ -n "${CDN:-}" ]] && echo "CDN 优选：$CDN（域名 $VLESS_HOST_DOMAIN，需 Origin Rule 回源到 WS 端口）"
    if [[ "${ARGO:-false}" == "true" && "${SUBSCRIBE_ARGO:-true}" == "true" ]]; then
        echo "订阅：经 Argo 隧道对外（独立 token 链接，装完在节点信息里看）"
    else
        echo "订阅：无外部链接（Argo 未开或订阅 Argo 已关，本地文件仍生成）"
    fi
    [[ "${HY2_REALM:-false}" == "true" ]] && echo "Hy2 Realm：开（$HY2_REALM_URL，与端口跳跃互斥）"
    echo "节点名：$NODE_NAME，SNI：$SNI"
    ask_input "确认安装吗 [Y/n]: " "y" v_yn || return 0
    [[ "$INPUT_VAL" =~ ^[Yy]$ ]] || { echo "已取消，未做任何改动。"; return 0; }
    do_install
}
setup_wizard() { custom_install; }

main_menu() {
    local choice os_pretty sb_ver sb_state argo_state
    while true; do
        [[ -t 1 ]] && clear
        os_pretty=$(grep -oP '^PRETTY_NAME="\K[^"]+' /etc/os-release 2>/dev/null || uname -s)
        sb_ver=$(get_installed_version || true)
        if ! is_installed; then sb_state="未安装"
        elif service_active sing-box; then sb_state="运行中"
        else sb_state="已安装，未运行"; fi
        if service_active argo || service_active argo-ws; then argo_state="运行中"
        elif [[ -f /etc/systemd/system/argo.service ]] || service_configured argo || service_configured argo-ws; then argo_state="已配置，未运行"
        else argo_state="未配置"; fi
        local virt; virt=$(systemd-detect-virt 2>/dev/null || echo "未知")
        echo "======================================================================================================================"
        echo ""
        echo " 版本: $SCRIPT_VERSION（基于 fscarmen/sing-box $FSCARMEN_BASE 修改，只保留七协议）"
        echo " 系统信息:"
        echo "\t 操作系统: $os_pretty"
        echo "\t 内核: $(uname -r)"
        echo "\t 处理器架构: $(uname -m)"
        echo "\t 虚拟化: $virt"
        echo "\t Sing-box: $sb_state${sb_ver:+（v$sb_ver）}"
        echo "\t Argo: $argo_state"
        echo ""
        echo "======================================================================================================================"
        echo ""
        hint " 1. 极速安装（全选七协议 + CF443系端口 + Argo 临时隧道）(sb -l) "
        hint " 2. 自定义安装（分步向导） "
        hint " 3. 查看节点信息 (sb -n) "
        hint " 4. 修改参数 (sb -d) "
        hint " 5. 增加 / 删除协议 (sb -r) "
        hint " 6. 停止 / 启动 Sing-box (sb -s) "
        hint " 7. 停止 / 启动 Argo (sb -a) "
        hint " 8. 更新 Sing-box（尝试最新版含预发布，失败回退稳定版）(sb -v) "
        hint " 9. 流量统计 (sb -t) "
        hint " 10. 卸载 (sb -u) "
        hint " 0. 退出 "
        if ! reading "\n 请选择: " choice; then echo ""; return 0; fi
        case "$choice" in
            1) fast_install || true ;;
            2) custom_install || true ;;
            3) show_nodes || true ;;
            4) change_params || true ;;
            5) change_protocols || true ;;
            6) if require_installed; then toggle_service sing-box "Sing-box" || true; fi ;;
            7) toggle_service argo "Argo" || true ;;
            8) do_update || true ;;
            9) show_stats || true ;;
            10) do_uninstall || true ;;
            0) return 0 ;;
            *) echo "请输入正确数字 [0-10]" ;;
        esac
        echo ""
        if [[ -t 0 ]]; then read -r -p "按回车返回菜单..." _ || return 0; fi
    done
}

# ================= 14. 子命令实现 =================
do_install() {
    check_root
    [[ -z "${ARGO:-}" ]] && ARGO="true"   # Argo 未表态默认开临时隧道；明确关过/固定隧道沿用
    detect_os; detect_arch; install_deps
    local version; version=$(get_latest_stable_version)
    info "安装 sing-box 最新稳定版 v$version"
    install_singbox "$version" || { err "sing-box v$version 安装失败，已中止（现有配置未改动）"; exit 1; }
    setup_systemd
    optimize_system
    # 开 Argo 时 VLESS-WS 入站要改成本机纯 WS，所以有 --argo 就强制重建配置（旧配置先备份）
    if [[ ! -f "$CONFIG_FILE" || "${FORCE_CONFIG:-0}" == "1" || "${ARGO:-false}" == "true" || "$NODE_NAME_LEGACY_DEFAULT" == "1" || "$NODE_NAME_MANUAL" == "1" || "$NODE_NAME_FORCE_AUTO" == "1" ]] \
        || { [[ "${STATS:-true}" == "true" ]] && ! grep -q '"clash_api"' "$CONFIG_FILE" 2>/dev/null; }; then
        generate_config
    else
        info "已保留现有配置 $CONFIG_FILE（想重建可用 generate-config）"
        "$BIN_PATH" check -c "$CONFIG_FILE"
        ensure_subscribe_token
        resolve_agent_mode
        detect_argo_type "${PROTOCOLS:-$DEFAULT_PROTOCOLS}"
    fi
    start_service
    setup_argo
    setup_stats_service
    install_sb_shortcut
    log "完成！客户端信息：$CONFIG_DIR/sub/subscription-info.txt（之后用 sb 进菜单，sb -n 看节点与订阅链接）"
    if [[ "${ARGO:-}" == "true" && -z "${ARGO_AUTH:-}" ]]; then
        echo "Argo 临时隧道已默认开启（ws 与订阅靠它对外，域名重启会变、自动刷新）；不想开：重跑 install --argo false，或 sb -a 停、sb -d 关。"
    elif [[ "${ARGO:-}" != "true" ]]; then
        echo "Argo 已关闭（沿用你的设置）；想开：sb -d 选 Argo，或重跑 install --argo true。"
    fi
    if is_alpine; then alpine_autostart_note; fi
    show_nodes || true
}

do_update() {
    check_root
    detect_os; detect_arch
    local stable latest installed
    stable=$(get_latest_stable_version)
    latest=$(get_latest_any_version)
    [[ -n "$latest" ]] || latest="$stable"
    installed=$(get_installed_version || true)
    if [[ -n "$installed" && "$installed" == "$latest" ]]; then
        log "sing-box 已是最新版 v$installed，无需更新"
    elif [[ -n "$installed" && "$(printf '%s\n%s\n' "$installed" "$latest" | sort -V | tail -1)" == "$installed" ]]; then
        log "当前 sing-box v$installed 不低于最新版 v$latest，无需更新"
    else
        # 先备份旧二进制：新版装坏且回退也失败时能恢复，不把机器留在坏二进制状态
        local bak=""
        if [[ -x "$BIN_PATH" ]]; then
            bak=$(mktemp)
            cp "$BIN_PATH" "$bak" 2>/dev/null || bak=""
        fi
        local kind="稳定版"
        [[ "$latest" == *-* ]] && kind="预发布版"
        info "尝试更新 sing-box 到最新${kind} v$latest（当前 ${installed:-未安装}，最新稳定版 v$stable）"
        if install_singbox "$latest"; then
            log "sing-box 已更新到 v$(get_installed_version)"
        elif [[ "$latest" != "$stable" ]]; then
            warn "更新到 v$latest 失败（下载/安装/验证任一步），自动回退最新稳定版 v$stable"
            if install_singbox "$stable"; then
                log "已回退到 sing-box 稳定版 v$(get_installed_version)"
            else
                if [[ -n "$bak" && -s "$bak" ]]; then
                    install -m 755 "$bak" "$BIN_PATH" && warn "回退稳定版也失败，已恢复更新前的二进制 v${installed:-未知}"
                fi
                [[ -n "$bak" ]] && rm -f "$bak"
                err "sing-box 更新失败且回退失败，请检查网络后重跑 sb -v"
                return 1
            fi
        else
            if [[ -n "$bak" && -s "$bak" ]]; then
                install -m 755 "$bak" "$BIN_PATH" && warn "已恢复更新前的二进制 v${installed:-未知}"
            fi
            [[ -n "$bak" ]] && rm -f "$bak"
            err "sing-box 更新到 v$latest 失败，请检查网络后重跑 sb -v"
            return 1
        fi
        [[ -n "$bak" ]] && rm -f "$bak"
    fi
    systemctl daemon-reload 2>/dev/null || true
    start_service
    if [[ -f "$CONFIG_DIR/conf/last-args.conf" ]]; then
        load_last_args
        ensure_subscribe_token
        resolve_agent_mode
        detect_argo_type "${PROTOCOLS:-$DEFAULT_PROTOCOLS}"
        setup_argo
        setup_stats_service
        if [[ "${STATS:-true}" == "true" ]] && ! grep -q '"clash_api"' "$CONFIG_FILE" 2>/dev/null; then
            warn "当前配置还没有流量统计段，重跑一次 generate-config 即可开启（凭证不变）"
        fi
    fi
    install_sb_shortcut
}

do_uninstall() {
    check_root
    detect_os
    local ans
    read -rp "确认卸载 sing-box？将完全清除配置、凭证和参数 [y/N] " ans
    [[ "$ans" =~ ^[Yy]$ ]] || { info "已取消"; exit 0; }
    clear_hy2_hopping_redirect
    if is_alpine; then
        # Alpine 手动进程：先全部停掉，再清 run 脚本/pid/日志
        local n
        for n in argo-ws-temp-watch argo-sub-temp-watch argo argo-ws argo-subscribe subscribe stats agent sing-box; do
            manual_stop "$n" "$n" >/dev/null 2>&1 || true
            openrc_remove "$n"
        done
    fi
    systemctl stop sing-box 2>/dev/null || true
    systemctl disable sing-box 2>/dev/null || true
    systemctl stop argo 2>/dev/null || true
    systemctl disable argo 2>/dev/null || true
    systemctl stop argo-temp-watch 2>/dev/null || true
    systemctl disable argo-temp-watch 2>/dev/null || true
    local u
    for u in argo-ws-temp-watch argo-sub-temp-watch argo-ws argo-subscribe sing-box-subscribe sing-box-stats sing-box-agent; do
        systemctl stop "$u" 2>/dev/null || true
        systemctl disable "$u" 2>/dev/null || true
    done
    case "$PKG" in deb) apt-get remove -y sing-box 2>/dev/null || true;; rpm) dnf remove -y sing-box 2>/dev/null || yum remove -y sing-box 2>/dev/null || true;; *) rm -f "$BIN_PATH";; esac
    rm -f /etc/systemd/system/sing-box.service /etc/systemd/system/argo.service /etc/systemd/system/argo-temp-watch.service \
        /etc/systemd/system/argo-ws-temp-watch.service /etc/systemd/system/argo-sub-temp-watch.service \
        /etc/systemd/system/argo-ws.service /etc/systemd/system/argo-subscribe.service /etc/systemd/system/sing-box-subscribe.service \
        /etc/systemd/system/sing-box-stats.service /etc/systemd/system/sing-box-agent.service
    rm -f "$CONFIG_DIR/argo-temp-watch.sh" "$CONFIG_DIR/.argo-domain" "$CONFIG_DIR/run-argo.sh" \
        "$CONFIG_DIR/argo-ws-temp-watch.sh" "$CONFIG_DIR/argo-sub-temp-watch.sh" \
        "$CONFIG_DIR/.argo-temp-domain" "$CONFIG_DIR/.argo-subscribe-temp-domain" "$CONFIG_DIR/run-argo-subscribe.sh" \
        "$CONFIG_DIR/subscribe-server.py" "$CONFIG_DIR/run-subscribe.sh" "$CONFIG_DIR/.subscribe-token" \
        "$CONFIG_DIR/stats-sampler.py" "$CONFIG_DIR/run-stats.sh" "$CONFIG_DIR/.stats-secret" "$CONFIG_DIR/.stats-state.json" \
        "$CONFIG_DIR/run-sing-box.sh" "$CONFIG_DIR/run-argo-ws-temp-watch.sh" "$CONFIG_DIR/run-argo-sub-temp-watch.sh" \
        "$CONFIG_DIR/sing-box.pid" "$CONFIG_DIR/argo.pid" "$CONFIG_DIR/argo-ws.pid" "$CONFIG_DIR/argo-subscribe.pid" \
        "$CONFIG_DIR/subscribe.pid" "$CONFIG_DIR/stats.pid" \
        "$CONFIG_DIR/argo-ws-temp-watch.pid" "$CONFIG_DIR/argo-sub-temp-watch.pid" \
        "$CONFIG_DIR/log/sing-box.log" "$CONFIG_DIR/log/argo.log" "$CONFIG_DIR/log/argo-ws.log" "$CONFIG_DIR/log/argo-subscribe.log" \
        "$CONFIG_DIR/log/subscribe.log" "$CONFIG_DIR/log/stats.log" \
        "$CONFIG_DIR/log/argo-ws-temp-watch.log" "$CONFIG_DIR/log/argo-sub-temp-watch.log" \
        "$CONFIG_DIR/sb-agent" "$CONFIG_DIR/log/agent.log" "$CONFIG_DIR/run-agent.sh" "$CONFIG_DIR/agent.pid"
    # 按自启说明建的 local.d 脚本（带我们的标记）一并清掉
    if [[ -f /etc/local.d/sing-box.start ]] && grep -q "sing-box-manual-autostart" /etc/local.d/sing-box.start 2>/dev/null; then
        rm -f /etc/local.d/sing-box.start
    fi
    remove_sb_shortcut
    systemctl daemon-reload 2>/dev/null || true
    rm -rf /etc/systemd/system/sing-box.service.d
    # 按安装状态记录恢复：只动脚本新增项，零误伤。
    # 无记录（v6.18 前旧安装）保守处理：不删 sysctl/防火墙，避免误伤用户原有配置。
    local state_f; state_f=$(INSTALL_STATE_FILE)
    if [[ -f "$state_f" ]]; then
        local kind a b c d i opt_val
        while IFS='|' read -r kind a b c d; do
            case "$kind" in
                sysctl)
                    # a=key b=原本存在 c=原值；原本同值保留，原本不同值删脚本行留原行，原本不存在删脚本行
                    opt_val=""
                    for i in "${!SYSCTL_OPT_KEYS[@]}"; do
                        [[ "${SYSCTL_OPT_KEYS[$i]}" == "$a" ]] && opt_val="${SYSCTL_OPT_VALS[$i]}"
                    done
                    if [[ "$b" == "1" && "$c" == "$opt_val" ]]; then
                        : # 原本就是该值，不动
                    elif [[ -n "$opt_val" && -f "$SYSCTL_CONF" ]]; then
                        sed -i "/^[[:space:]]*${a//./\\.}=${opt_val}$/d" "$SYSCTL_CONF"
                    fi
                    ;;
                fw)
                    # a=backend b=proto c=port d=原本已放行；原本没有才删
                    [[ "$d" == "1" ]] && continue
                    case "$a" in
                        iptables|ip6tables) "$a" -D INPUT -p "$b" --dport "$c" -j ACCEPT 2>/dev/null || true ;;
                        ufw) ufw delete allow "$c/$b" >/dev/null 2>&1 || true ;;
                        firewalld) firewall-cmd --permanent --remove-port="$c/$b" >/dev/null 2>&1 || true ;;
                    esac
                    ;;
            esac
        done < "$state_f"
        sysctl -p >/dev/null 2>&1 || true
        firewall-cmd --reload >/dev/null 2>&1 || true
    else
        warn "无安装状态记录（旧版本安装）：为避免误伤，未删除 sysctl 优化项与防火墙放行，请手动核对 /etc/sysctl.conf 与防火墙规则"
    fi
    # 完全清除：配置、凭证、参数、证书、cloudflared、sb-agent、脚本副本全删
    rm -rf "$CONFIG_DIR"
    log "已卸载并完全清除 $CONFIG_DIR，sysctl 与防火墙放行已恢复（重装为全新凭证和参数）"
}

do_status() {
    "$BIN_PATH" version 2>/dev/null || echo "sing-box 二进制无法执行：$BIN_PATH"
    detect_os >/dev/null 2>&1 || true
    if is_alpine; then
        if manual_running sing-box; then
            echo "sing-box 运行中（pid $(manual_pid sing-box)，日志 $CONFIG_DIR/log/sing-box.log）"
        else
            echo "sing-box 未运行（sb -s 启动，或 rc-service sing-box start）"
        fi
        local n
        for n in argo argo-ws agent; do
            if manual_running "$n"; then echo "$n 运行中（pid $(manual_pid "$n")）"; fi
        done
        return 0
    fi
    systemctl status sing-box --no-pager -l 2>/dev/null || echo "systemd 未运行 sing-box"
}

# ================= 15. 入口 =================
main() {
    ensure_layout
    parse_args "$@"
    case "$CMD" in
        menu) main_menu ;;
        fast) fast_install ;;
        nodes) show_nodes ;;
        stats) show_stats "${STATS_ACTION:-}" ;;
        change) change_params ;;
        protocols) change_protocols ;;
        toggle-singbox) require_installed && toggle_service sing-box "Sing-box" ;;
        toggle-argo) toggle_service argo "Argo" ;;
        install) do_install ;;
        update) do_update ;;
        uninstall) do_uninstall ;;
        status) do_status ;;
        port-map) port_map_wizard ;;
        setup) setup_wizard ;;
        generate-config) check_root; detect_os; detect_arch; generate_config; start_service; setup_argo; setup_stats_service ;;
        *) err "未知指令：$CMD，用法：无参数=菜单 | -l 极速 | setup 自定义 | install | generate-config | port-map | update | uninstall | status | -t 流量统计"; exit 1 ;;
    esac
}

main "$@"
