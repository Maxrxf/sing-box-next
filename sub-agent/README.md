# sub-agent

sub-agent 是服务器探针与节点控制面板的第一期开发分支实现。探针为必开本体，sing-box 代理为可选模块；同一台机器只安装一个变体：

- `probe`：纯探针版，只做只读采集、注册和 HTTPS POST 上报；
- `node`：节点版，探针加 sing-box 管理。第一期先打通探针、注册、上报和面板骨架，期望配置应用与面板订阅在后续分期接入。

面板部署在 Cloudflare Workers，使用 D1 保存节点、设置、凭证哈希和每节点最新状态，使用 Static Assets 提供静态前端。测试阶段不依赖 Durable Object，控制台手动部署只需要绑定 D1。面板域名在部署 Worker 时绑定，代码不硬编码域名；安装命令以部署后的实际面板域名为准。

## 第一期边界

第一期包含：

- Zig Agent 探针采集（零第三方依赖、同步阻塞、单线程，自管非阻塞 connect + 双栈竞速连接层、最小 HTTP/1.1 + `std.crypto.tls` 上报，Zig 版本锁定 0.17.1）；
- `probe` / `node` 双变体构建；
- 面板优先添加节点、代理开关、协议参数占位设置和安装命令；
- 一次性注册码换长期节点 token；
- HTTPS POST 周期上报、批量样本、最新状态；
- 节点列表聚合接口；
- 按 Workers Free 免费额度计算的自适应上报间隔；
- 查看节点时临时加速到 3 秒；
- 命令通道：面板下发一次性探测任务（TCP/HTTP/DNS/ICMP，地址族可选），Agent 本机硬限额拦截私网/回环/链路本地目标，执行结果随上报回执，命令 ID 去重防重复执行；
- 服务监控：面板定义周期探测（TCP/HTTP/DNS/ICMP、间隔、失败阈值、执行节点、维护窗口），定义随上报响应下发，Agent 本地调度执行，结果回传面板计算状态与可用率；
- 电源控制：面板可下发重启/关机命令（5 分钟过期、journal 去重防重复执行、回执先行上报后延迟执行、重启后 boot_id 校验确认）；关机默认关闭，必须在机器本机用 `sb capabilities --shutdown on` 开启，面板只能查看开关状态、不能远程开启。

暂不包含历史图表、告警通知、电源控制、面板订阅、固定隧道自动开通和正式 Release 发布。现有 `main` 分支的 sing-box 安装器与 release workflow 不受 dev 分支影响。

## 上报配额

Workers Free 按账号级 100,000 请求/天计算。面板全局设置可调整周期上报预算比例，默认 30%，范围 10%–90%，步进 5%：

```text
上报预算 = 100000 × 预算比例
基础间隔 = clamp(ceil(86400 × 已注册节点数 / 上报预算), 3, 60) 秒
```

默认 30% 时，1 台为 3 秒、5 台为 15 秒、10 台为 29 秒、20 台为 58 秒。21 台以上会顶到 60 秒上限并超过所设预算，面板会明确警告。Agent 本地采样后批量合并上报；查看节点时只把该节点临时加速到 3 秒。前端只轮询一个聚合 API，页面隐藏时暂停。

## 目录

```text
sub-agent/
  agent/    Zig Agent，probe/node 双变体
  panel/    Cloudflare Workers 面板、D1 migration、Static Assets 前端
  install.sh 第一期 dev 安装 bootstrap
```

## 本地开发

Agent 本地测试与构建：

```bash
cd sub-agent/agent
zig build test-probe test-node
zig build --release=small
```

正式 dev 资产由 CI 以 musl 静态链接构建 amd64/arm64 双架构。

Panel 单元测试不需要安装构建依赖：

```bash
cd sub-agent/panel
npm test
```

本地运行 Worker 需要 Wrangler 和本地 D1。先复制 `panel/wrangler.toml` 中的占位配置并按本机环境调整，不要把真实凭证写入仓库。本地开发如需绕过 Cloudflare Access，只能在本地 `.dev.vars` 中同时设置：

```text
ENVIRONMENT=development
ADMIN_DEV_BYPASS=true
```

生产配置保持 `ENVIRONMENT=production`、`ADMIN_DEV_BYPASS=false`。Admin API 在生产环境必须配置 Cloudflare Access 的 team domain 与 AUD，并校验 `Cf-Access-Jwt-Assertion`；未配置时 Admin 路径直接返回 503，不会裸奔。

初始化本地 D1 并启动：

```bash
cd sub-agent/panel
npx wrangler d1 migrations apply sub-agent-panel --local
npx wrangler dev
```

## Workers 部署

测试阶段也可以完全在 Cloudflare 控制台手动部署：下载 `panel/dashboard/worker.js` 并粘贴到 Worker，再按 `panel/dashboard/README.md` 创建 D1、执行 `schema.sql`、添加 `DB` 绑定和 `ADMIN_TOKEN`。前端已经内嵌在单个 `worker.js` 里，不需要单独上传静态文件。

命令行最简部署只需要一条命令。脚本会自动登录 Cloudflare、创建或查找 D1、写入 database_id、执行远程 migration、生成管理员令牌并部署到 `workers.dev`：

```bash
./sub-agent/deploy-panel.sh
```

首次打开面板时粘贴 `sub-agent/panel/.admin-token` 中的令牌。自定义域名不是前置条件，以后在 Cloudflare Workers 设置里绑定即可；正式注册节点前再确定稳定域名。

Cloudflare Access 是可选的加强方式，不是第一期部署前置条件。配置 Access 后，面板同时接受 Access JWT 和管理员令牌；`/api/v1/enroll` 与 `/api/v1/report` 始终分别使用一次性注册码和节点 Bearer token，不放进 Access 登录策略。

第一期 dev 二进制尚未作为正式 Release 资产发布。安装 bootstrap 需要可下载的对应变体二进制地址和可选 SHA256；正式发布前不要把 dev 安装命令当作生产安装入口。注册码 15 分钟过期、只能使用一次，面板和 D1 只保存哈希；节点 token 同样只保存哈希。

## API 摘要

```text
POST  /api/v1/enroll
POST  /api/v1/report
GET   /api/admin/nodes
POST  /api/admin/nodes
PATCH /api/admin/nodes/:id
POST  /api/admin/nodes/:id/view
GET   /api/admin/settings
PATCH /api/admin/settings
```

注册请求包含 `code`、`variant` 和可选 `static`，响应包含 `node_id`、`token` 和 `next_interval_seconds`。上报请求使用 Bearer token，包含单调递增的 `seq`、批量 `samples`、`events` 和可选 `static`；响应包含 `next_interval_seconds` 与第一期为空的 `commands`。

## 真机验证清单

第一期真机验收至少覆盖：

- Alpine/OpenRC 机器能注册并稳定上报；
- IPv4-only、IPv6-only、双栈机器都能注册和上报；
- CPU、内存、网络口径与 nezha 并行数据可解释地一致；
- 面板断线、D1 异常或 Worker 不可用时，现有 sing-box 代理不受影响；
- 注册码过期、重复使用、变体不匹配都被拒绝；
- 错误节点 token 被拒绝，乱序上报不覆盖最新状态；
- 修改预算比例后，Agent 在下一次上报响应中拿到新间隔；
- 查看节点时加速到 3 秒，停止查看后恢复基础间隔；
- Admin 路径未通过 Cloudflare Access 时不可用，生产环境不能启用 dev bypass；
- 面板建节点到数据可见小于 2 分钟；
- 记录 Agent 二进制体积、RSS 增量和上报处理 CPU，核对第一期预算。

## node 地基（v0.7.0-dev）

连接层与证书编码为后续 node 期望配置打地基，均为适配成熟开源实现、不引入依赖：非阻塞 connect 与双栈竞速适配 luodaoyi/komari-zig-agent（MIT），只保留 Linux 路径；HTTP 仍走标准库 TLS（`std.crypto.tls` + 系统 CA 包，SNI/主机名校验常开），因 Zig 0.17.1 的 `std.http.Client` 无法注入自管连接，HTTP/1.1 为最小自实现（POST JSON/GET、Content-Length/chunked、最多 5 次重定向）。自签名 x509 编码器适配 baskingspot/crypto（Apache-2.0），只保留 P-256 叶子/CA 两种形状，签名用标准库 ECDSA，输出 CERTIFICATE + PKCS#8 PRIVATE KEY PEM。两处适配均在源码文件头保留许可证声明并注明改动。
