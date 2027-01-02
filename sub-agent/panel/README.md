# sub-agent Panel

Cloudflare Workers 面板第一期实现：plain JavaScript、无前端构建依赖。

- Worker API：注册、上报、Admin 节点与设置；
- D1：节点、设置、注册码哈希、节点 token 哈希；
- Durable Object：每节点最新状态、序号、查看加速状态；
- Static Assets：节点列表、创建节点、安装命令、预算比例设置。

本地测试：

```bash
npm test
```

本地开发和部署步骤见 `../README.md`。生产环境必须配置 Cloudflare Access；本地绕过只允许在 `.dev.vars` 中同时设置 `ENVIRONMENT=development` 与 `ADMIN_DEV_BYPASS=true`。
