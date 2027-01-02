# Cloudflare 控制台手动部署（测试阶段）

不需要在本机安装 Wrangler。前端、Worker API 和配额逻辑已经合并进 `worker.js` 一个文件。

1. 在 Cloudflare 控制台创建 D1 数据库，名称用 `sub-agent-panel`。
2. 打开该 D1 的 Console，把 `schema.sql` 全部粘贴进去，先按 Ctrl+A 全选再执行；结果应显示 `Executed 6/6`。如果只显示 `Executed 1/1`，说明控制台只执行了光标所在的一条语句，需要全选后重试，或按文件顺序逐条执行。
3. 创建一个 Worker，打开代码编辑器，把 `worker.js` 全部粘贴进去并部署。
4. 在 Worker 的 Settings → Bindings 里添加：
   - D1 database：变量名 `DB`，选择刚创建的 `sub-agent-panel`。
   - Durable Object：变量名 `NODE_STATE`，类名 `NodeState`。
5. 在 Settings → Variables and Secrets 里添加：
   - Secret：`ADMIN_TOKEN`，自己设置一个足够长的随机令牌。
   - Variable：`ENVIRONMENT` = `production`。
   - Variable：`ADMIN_DEV_BYPASS` = `false`。
6. 打开 Worker 的 `workers.dev` 地址，首次进入时粘贴 `ADMIN_TOKEN`。

自定义域名以后再绑定。正式注册节点前确定稳定域名即可。

代码更新后重新运行 `node build-dashboard.mjs`，再把新的 `worker.js` 覆盖粘贴到 Worker。`schema.sql` 只在首次建库或有新 migration 时执行。
