# sb-agent

sing-box 安装脚本的 Go 守护进程：单进程替代原 python 订阅服务、流量统计采样、
临时域名 watcher。bash 脚本负责安装/生成配置，agent 负责常驻。

- 订阅 HTTP：127.0.0.1:18082 与分流端口 18080 均服务 /<token>/sub 单入口
  （UA 自动分格式，?format=txt|sing-box 覆盖；token 读 .subscribe-token）。
- 分流：18080 为隧道源站，ws path 反代 127.0.0.1:18081（含 WS 升级），
  订阅路径内部处理，其余 404。临时模式 ws 与订阅共用临时域名；Token 模式
  订阅走固定域名（面板 ingress 指 18080）、ws 另起临时隧道指 18080。
- watcher：轮询 cloudflared metrics /quicktunnel，ws 临时域名变化刷新
  sub/subscription.txt / subscription-info.txt / sing-box.json 并重算 b64。
- stats：读 clash_api /connections 聚合，状态 .stats-state.json（格式与旧版一致）；
  --once / --reset 供 sb -t 调用。

构建（静态二进制）：
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o sb-agent .
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags='-s -w' -o sb-agent-arm64 .

脚本获取二进制顺序：--agent-bin/SB_AGENT_BIN > 脚本同目录 sb-agent-linux-<arch>、
sb-agent > /etc/sing-box/sb-agent > PATH > --agent-url 下载（支持 {arch} 占位符）。
无二进制时脚本报错并给获取方式（无回退）。
- 隧道自愈：每 60 秒查 .argo-domain 临时域名解析（系统解析器 + DoH 1.1.1.1
  复核），连续 2 次失败重启 cloudflared 换域名（脚本以
  --argo-restart-cmd 逗号分隔 argv 传入重启命令，Token 模式重启 ws 临时隧道 argo-ws）；
  冷却 5 分钟、连续 3 次停手，固定隧道与 metrics 无响应（手动停）不自愈。
