# 真机验证清单（systemd 轨 / Token 固定隧道 / Realm 打洞）

适用：安装脚本 v7.45（sb-agent v2.0.41）。沙盒/CI 测不到的三条路径
（真 systemd、真 Cloudflare 面板与隧道、真 NAT 打洞）在此逐项真机验；
能自动化的生成侧断言已在 `verify_test.go`，真机前先跑一遍：

```sh
cd sb-agent && go test -tags nethttpomithttp2 -gcflags=-l -run '^TestVerify' -count=1 -v .
```

| 清单项 | 沙盒自动化（已覆盖生成侧） | 真机仍须验 |
| --- | --- | --- |
| S1 unit 生成 | `TestVerifySystemdUnits` | 落盘、daemon-reload、enable |
| S3 WARP cache.db | `TestVerifyWarpCacheUnderReadWritePaths` | strict 下真写 cache.db |
| S4 卸载 | `TestVerifyUninstallCoversUnits`（清单不漏名） | 停服务/删 unit/清目录 |
| T2/T4 Token 落盘 | `TestVerifyTokenFixedTunnel` | 面板 ingress、隧道连通 |
| T3 订阅固定域名 | `TestVerifyTokenSubscriptionFixedDomain` | 公网 curl、客户端导入 |
| R1/R2 Realm | `TestVerifyRealmHoppingMutualExclusion`、`TestVerifyRealmConfigGeneration` | NAT 打洞真连通 |

约定：

- 全程 root 执行；`<固定域名>` 换成自己的隧道域名。
- **不把 Token、订阅链接、节点凭据贴进聊天/工单/截图**；查文件只看
  权限与形态（`stat`、`grep -c`），不 `cat .argo-token`、不回显订阅正文。
- 每项记：通过/失败 + 证据命令输出（脱敏）+ 失败时日志尾巴
  （`journalctl -u <unit> -n 50 --no-pager`）。
- 顺序：先 S、T、R，最后才做 S4 卸载（破坏性，清全部凭据）。

---

## S. systemd 轨（非 Alpine；Alpine 走 OpenRC 不在本清单）

### S1 unit 生成与落盘

- 前置：systemd 机器（Debian/Ubuntu 等），已 install 或 generate-config
  成功；Argo 开启时应有四个 unit，只开直连+统计时至少 sing-box 与
  sing-box-agent。
- 步骤：

  ```sh
  ls -l /etc/systemd/system/sing-box.service /etc/systemd/system/sing-box-agent.service \
        /etc/systemd/system/argo.service /etc/systemd/system/argo-ws.service
  grep -E '^(ExecStart|WorkingDirectory|Restart|WantedBy|ProtectSystem|ReadWritePaths|EnvironmentFile)=' \
    /etc/systemd/system/sing-box.service /etc/systemd/system/sing-box-agent.service \
    /etc/systemd/system/argo.service /etc/systemd/system/argo-ws.service
  systemd-analyze verify /etc/systemd/system/sing-box.service \
    /etc/systemd/system/sing-box-agent.service 2>&1 | head -20
  ```

- 预期：unit 文件 644；sing-box/agent 带 `ProtectSystem=strict` 与
  `ReadWritePaths=/etc/sing-box`；agent 的 ExecStart 含
  `--dispatch-port 18080 --ws-origin 127.0.0.1:18081`；argo（Token
  模式）带 `EnvironmentFile=/etc/sing-box/.argo-token`，argo-ws 不带；
  cloudflared 两 unit 的 ExecStart 含 `--no-autoupdate`，且不含
  `--token` 与 Token 值；`systemd-analyze verify` 无报错（缺二进制的
  提示除外，先确认 sing-box/cloudflared/sb-agent 已落盘）。
- 失败判读：unit 缺失→generate-config 未走到服务注册，看安装输出的
  修复指引重跑；ReadWritePaths 缺失→旧版 unit 残留，重跑
  generate-config 刷新定义；ExecStart 含 Token→立即停 argo 并轮换
  Token（凭据已进进程命令行可见面）。

### S2 启停 / is-active / 开机自启

- 前置：S1 通过。
- 步骤：

  ```sh
  systemctl is-enabled sing-box sing-box-agent argo argo-ws
  systemctl is-active sing-box sing-box-agent argo argo-ws
  systemctl restart sing-box && sleep 2 && systemctl is-active sing-box
  sb -s   # 切换：运行中则停（同时 disable），先看清当前状态再按
  systemctl is-active sing-box; sb -s; systemctl is-active sing-box
  sb -a   # 同理切换 Argo（argo+argo-ws 一起），验后切回运行
  systemctl is-active argo argo-ws sing-box-agent
  curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18080/
  ```

- 预期：is-enabled 全 `enabled`，is-active 全 `active`；restart 后
  仍 active；sb -s/sb -a 切换后状态与提示一致且自启同步
  （停=disabled、启=enabled），agent 在 sb -a 停 Argo 时保持运行；
  本机 curl 18080 根路径回 `404`（分流口在听、非订阅路径 404，
  不是连接拒绝）。
- 失败判读：restart 成功但 is-active 非 active→秒崩，看
  `journalctl -u sing-box -n 50`（端口占用/配置错误最常见）；
  is-enabled 为 disabled→enable 失败，手动 `systemctl enable <unit>`
  后复查并记录安装输出为何没报；curl 连接拒绝→agent 未运行或
  dispatch 端口被占，查 `journalctl -u sing-box-agent -n 50` 与
  `ss -tlnp | grep 18080`。

### S3 WARP cache.db 与 ReadWritePaths

- 前置：S1/S2 通过；机器能出网拉远程规则集（jsdelivr）；WARP 此前
  未开或已开均可。
- 步骤：

  ```sh
  sb -d        # 第 15 项开启 WARP（已开则跳过），选 0 应用
  grep -A2 '"cache_file"' /etc/sing-box/conf/config.json
  grep '^ReadWritePaths=' /etc/systemd/system/sing-box.service
  systemctl restart sing-box && sleep 5 && systemctl is-active sing-box
  ls -l /etc/sing-box/conf/cache.db
  journalctl -u sing-box -n 50 --no-pager | grep -iE 'cache|read-only|permission|rule-set' 
  # 客户端连任一直连节点，访问应走 WARP 的站点（如 Netflix/ChatGPT 域名）确认可用
  ```

- 预期：config 含 `cache_file` 且 path 为
  `/etc/sing-box/conf/cache.db`；unit 的 ReadWritePaths 覆盖
  `/etc/sing-box`；重启后 cache.db 存在且 mtime 更新；journal 无
  read-only/permission 类报错；分流站点经客户端可达。
- 失败判读：cache.db 不生成且 journal 有 read-only→ReadWritePaths
  未生效（旧 unit/手动改过），重跑 generate-config 后 restart；
  cache.db 不生成但无权限报错、journal 有规则集下载失败→出网/
  jsdelivr 问题，与 systemd 无关，换网络重试；sing-box 起不来→先看
  journal 首个 FATAL，不要先怀疑 cache。

### S4 卸载（最后做，破坏性）

- 前置：S/T/R 全部验完；已知卸载清 `/etc/sing-box` 全部凭据、
  订阅链接失效、重装全新凭据；先记录 `.install-state` 里 sysctl/
  防火墙恢复项（卸载后该文件随目录删除）：

  ```sh
  cat /etc/sing-box/.install-state
  ```

- 步骤：

  ```sh
  sb -u        # 看影响提示后输 y
  ls /etc/systemd/system/ | grep -E '^(sing-box|argo)' || echo "unit 已清"
  systemctl is-active sing-box sing-box-agent argo argo-ws
  test ! -e /etc/sing-box && echo "configDir 已清"
  command -v sb || echo "sb 快捷方式已清"
  pgrep -a -f 'sing-box|cloudflared' || echo "无残留进程"
  ```

- 预期：卸载输出报完全清除（无残留清单）；unit 文件全删、
  is-active 为 inactive/unknown；`/etc/sing-box` 不存在；sb
  快捷方式删除；无指向本安装的残留进程；sysctl/防火墙按记录恢复
  （抽查一两项与卸载前记录对照）。
- 失败判读：输出列残留项→逐项按修复指引手动处理后记录，不要
  直接 rm 了事（进程仍活时删目录会留孤儿）；停服务失败中止→配置
  未删是预期保护，手动 `systemctl stop <unit>` 确认进程死后重跑
  sb -u；重装后旧订阅链接仍能用→旧进程/旧隧道未清干净，回查
  pgrep 与 unit 残留。

---

## T. Token 固定隧道

### T1 Cloudflare 面板 ingress（脚本外前置）

- 前置：域名托管 Cloudflare；已在 Zero Trust 面板建隧道并拿到
  Token（120–250 字符）；固定域名 DNS 为指向该隧道的代理
  （橙云）记录。
- 步骤：面板 Tunnels → 该隧道 → Public Hostname：子域/域名填
  `<固定域名>`，Service 类型 `HTTP`，URL 填 `127.0.0.1:18080`
  （只填 host:port，不带路径）；确认该域名未挂 Cloudflare Access
  策略（或已给订阅路径 bypass）；保存后等 DNS 生效。
- 预期：面板显示该 hostname 路由到 `http://127.0.0.1:18080`；
  `dig +short <固定域名>` 返回 Cloudflare 代理地址（非源站 IP）。
- 失败判读：ingress 指到 18081/2096 等其他口→订阅与 ws 分流全错，
  改回 18080（18081 是 ws 源站、只听回环，不对外）；挂了 Access→
  T3 curl 会 302 跳登录页，是面板策略不是 agent 故障；DNS 灰云
  直连源站→固定域名暴露源站且隧道不通，改橙云。

### T2 Token 模式启用与 .argo-token 权限

- 前置：T1 完成；机器已装好（临时隧道模式亦可切换）。
- 步骤：

  ```sh
  sb -d        # 第 5 项 Argo → 选 2 固定隧道 Token → 填固定域名与 Token → 选 0 应用
  stat -c '%a %U %n' /etc/sing-box/.argo-token
  grep '^EnvironmentFile=' /etc/systemd/system/argo.service
  grep -c -- '--token' /etc/systemd/system/argo.service /etc/systemd/system/argo-ws.service
  systemctl is-active argo argo-ws sing-box-agent sing-box
  journalctl -u argo -n 30 --no-pager | tail -5
  ```

- 预期：应用输出明示「Token 模式，订阅走固定域名、面板 ingress
  指 127.0.0.1:18080、ws 独立临时隧道」；`.argo-token` 权限
  `600` 属主 root；argo unit 有 EnvironmentFile 行；两 unit
  `--token` 计数为 0；四个服务 active；argo journal 无
  unauthorized/连接失败反复重试。
- 失败判读：Token 被拒（长度/字符集）→复制不完整或粘了 Json，
  Json 走 sb -d 第 5 项选 1；argo 起不来且 journal 报 token
  无效→面板 Token 已轮换/隧道已删，重新复制后 sb -d 第 5 项
  更新；权限非 600→记录并手动 `chmod 600`，同时查是否有人
  手动改过（生成侧恒 600，见 `TestVerifyTokenFixedTunnel`）。

### T3 订阅走固定域名

- 前置：T2 通过；本机或外部机器能访问公网。
- 步骤：

  ```sh
  sb -n        # 只在本机看订阅链接，不外贴；确认域名是固定域名
  # 用上一步链接在本机验状态码与分格式（正文不回显到记录里）：
  curl -s -o /dev/null -w '%{http_code}\n' 'https://<固定域名>/<订阅token>/sub'
  curl -s -A 'sing-box' 'https://<固定域名>/<订阅token>/sub' | head -c 1; echo
  curl -s 'https://<固定域名>/<订阅token>/sub?format=txt' | head -c 1; echo
  curl -s -o /dev/null -w '%{http_code}\n' 'https://<固定域名>/<订阅token>/'
  # 客户端（sing-box/Throne）导入固定订阅链接，确认节点齐全、ws 节点域名为 trycloudflare 临时域名
  ```

- 预期：订阅 200；sing-box UA 首字符 `{`（JSON），format=txt
  首字符为 base64 字母（非 `{`）；`/<token>/` 回 404；客户端
  导入成功，直连节点地址为服务器 IP/映射口，ws 节点 SNI/Host
  为临时域名（连接地址默认 CDN 优选域名）。
- 失败判读：502/530→隧道连通但源站不通：查 agent 是否 active、
  面板 ingress 是否 18080（T1）；404 且路径无误→订阅 token 已
  重置或订阅 Argo 被关，sb -n 对照当前链接；302→Access 策略
  （T1）；订阅能下但 ws 节点域名是固定域名→模式没切对（Json
  模式才是 ws+订阅共用固定域名），回 T2 确认选的是 Token。

### T4 ws 临时隧道与域名刷新

- 前置：T3 通过；已选 vless-ws-tls 协议。
- 步骤：

  ```sh
  systemctl is-active argo-ws
  grep -E '^ExecStart=' /etc/systemd/system/argo-ws.service
  sb -n        # 记录当前 ws 临时域名（trycloudflare）
  systemctl restart argo-ws && sleep 20
  sb -n        # ws 域名应已刷新（可能恰好同名则再重启一次确认 watcher 工作）
  # 重新拉 T3 的固定订阅，确认 ws 节点域名随之更新；客户端连 ws 节点测通
  ```

- 预期：argo-ws ExecStart 含 `--url http://127.0.0.1:18080` 与
  `--metrics 127.0.0.1:18083`、不带 EnvironmentFile；重启后
  sb -n 与固定订阅里的 ws 域名自动刷新，固定订阅链接本身不变；
  ws 节点客户端连通。
- 失败判读：域名长时间不刷新→watcher/metrics 问题，查
  `journalctl -u sing-box-agent -n 50` 与 argo-ws journal 是否
  拿到新域名；新域名 NXDOMAIN→临时隧道已知偶发，守护自愈会
  重启换域名，等冷却后复查，持续失败 sb -a 重启 Argo；ws 连
  不通但订阅正常→查 sing-box ws 入站与 agent 分流（18081
  监听），不要改面板 ingress。

---

## R. Realm 打洞（Hy2）

### R1 启用与 hopping 互斥

- 前置：已选 hysteria2；先确认当前是否开了端口跳跃
  （`grep -c server_ports /etc/sing-box/sub/sing-box.json`，非 0
  即开着；hopping 只能经 `--hy2-hopping` 参数设置，sb -d 无此项）。
- 步骤：

  ```sh
  sb -d        # 第 12 项开启 Realm（默认公共 https://realm.hy2.io），选 0 应用
  # 互斥验法（二选一）：菜单开 Realm 时原 hopping 应被清掉；
  # 或命令行同时给 --hy2-realm true 与 --hy2-hopping 20000:30000 重跑 generate-config，应直接报错
  grep -o '"realm"' /etc/sing-box/conf/config.json | head -1
  grep -c 'server_ports' /etc/sing-box/sub/sing-box.json
  ```

- 预期：应用输出明示 Realm 已开启、经 realm.hy2.io 会合、
  realm_id 为独立随机值（不等于节点 UUID）；config 含 realm
  块；server_ports 计数 0；命令行双开被拒并报「不能同时使用」
  （生成侧拦截，见 `TestVerifyRealmHoppingMutualExclusion`）。
- 失败判读：开 Realm 后 hopping 还在→没选 0 应用或旧 config
  未重生成；realm_id 等于 UUID→存量等值应被强制轮换，记录
  版本与日志；自定义 realm server 时 URL 非 https/Token 带
  空白会被校验拒绝，按报错改。

### R2 配置产物核对

- 前置：R1 通过。
- 步骤：

  ```sh
  grep -A6 '"realm"' /etc/sing-box/conf/config.json
  grep -A6 '"realm"' /etc/sing-box/sub/sing-box.json
  sb -n --full   # 看 Realm 提示行（本机看，不外贴 realm_id/token 全文到记录）
  ```

- 预期：服务端入站与客户端 sing-box.json 出站的 realm 块一致
  （server_url=https://realm.hy2.io、token、realm_id、
  stun_servers 列表）；客户端 hy2 出站无 server/server_ports；
  提示明示普通 hysteria2:// 分享链接不带 realm、须用
  sing-box.json 出站或 Mihomo realm-opts。
- 失败判读：两边 realm_id 不一致→订阅产物未刷新，重跑
  generate-config；拿普通 hy2 链接在 NAT 环境连不上是预期
  （链接是直连地址），不要判 Realm 故障，换 sing-box.json
  导入再测 R3。

### R3 NAT 环境真打洞

- 前置：服务器无公网 UDP 入口（NAT 后/无端口映射），出站 UDP
  放行；客户端在另一网络（手机流量等），用支持 realm 的
  客户端导入 sing-box.json（或 Mihomo realm-opts 与服务端
  一致）；服务端 sing-box active。
- 步骤：

  ```sh
  curl -s -o /dev/null -w '%{http_code}\n' https://realm.hy2.io/
  systemctl is-active sing-box
  journalctl -u sing-box -n 50 --no-pager | grep -iE 'realm|hysteria|stun'
  # 客户端只启用 hy2(realm) 节点测连通与延迟；再切回直连节点对照
  # 服务端重启 sing-box 后客户端重连一次，确认 realm_id 不变、仍能打洞
  systemctl restart sing-box
  ```

- 预期：realm.hy2.io 有 HTTP 响应（状态码非 000 即可，证明
  出站可达会合服务）；客户端 hy2 节点连通（NAT 后无映射仍
  可达）；重启后 realm_id 不变、重连成功。
- 失败判读：curl 回 000→出站网络/DNS 问题，先修出网；会合
  可达但打洞失败→多半 NAT 类型（对称 NAT）或出站 UDP 被
  运营商/防火墙拦，换网络（客户端换流量/宽带）交叉验证，
  并查 STUN 可达性；客户端报 realm 参数错→两边
  server_url/token/realm_id/stun 不一致，回 R2 对照；
  有公网入口的机器不建议开 Realm（多一跳会合依赖），验完
  按需 sb -d 第 12 项关闭并恢复直连/hopping。

---

## 记录表

| 项 | 结果（过/败） | 证据（脱敏命令输出） | 备注/失败判读结论 |
| --- | --- | --- | --- |
| S1 unit 生成 |  |  |  |
| S2 启停/is-active |  |  |  |
| S3 WARP cache.db |  |  |  |
| S4 卸载 |  |  |  |
| T1 面板 ingress |  |  |  |
| T2 Token/.argo-token |  |  |  |
| T3 订阅固定域名 |  |  |  |
| T4 ws 临时隧道 |  |  |  |
| R1 启用/互斥 |  |  |  |
| R2 配置产物 |  |  |  |
| R3 NAT 打洞 |  |  |  |
