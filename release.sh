#!/usr/bin/env bash
# release.sh —— 打 tag 前校验（本地不构建、不推送）。
# 二进制由 GitHub Actions 工作流构建发布：.github/workflows/release.yml
# 在 tag v* 推送时触发，核对 tag 与源码 scriptVersion 一致后
# vet/test、双架构静态构建、生成 VERSION/SHA256SUMS 并上传
# Release assets（sb-agent-linux-amd64/arm64、VERSION、SHA256SUMS）。
# 本脚本只做打 tag 前的本地校验与发布说明：
#   1. 解析源码版本（cli.go scriptVersion / main.go version）
#   2. 核对仓库 VERSION 与引导脚本头版本号已同步
#   3. 本地 go vet/test（有工具链时）
#   4. 打印打 tag 命令
# 用法：bash release.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
SRC="$ROOT/sb-agent"
BOOT="$ROOT/sing-box-install-optimized.sh"

script_ver=$(sed -n 's/^const scriptVersion = "\(v[0-9][0-9.]*\)".*/\1/p' "$SRC/cli.go" | head -1)
agent_ver=$(sed -n 's/^const version = "sb-agent \(v[0-9][0-9.]*\)".*/\1/p' "$SRC/main.go" | head -1)
if [[ -z "$script_ver" || -z "$agent_ver" ]]; then
    echo "[ERROR] 版本解析失败（scriptVersion='$script_ver' agent='$agent_ver'），检查 sb-agent/cli.go 与 main.go 的版本常量。" >&2
    exit 1
fi
echo "[INFO] 脚本版 $script_ver / sb-agent $agent_ver"

# VERSION 与引导脚本头须已同步（工作流生成的是 Release asset 版，
# 仓库内 VERSION 供人读与核对，不一致说明忘了同步）
want="$script_ver sb-agent $agent_ver"
got=$(cat "$ROOT/VERSION" 2>/dev/null || true)
if [[ "$got" != "$want" ]]; then
    echo "[ERROR] VERSION 不符：期望 '$want'，实际 '$got'，先同步再打 tag。" >&2
    exit 1
fi
if ! head -3 "$BOOT" | grep -q "安装脚本 $script_ver"; then
    echo "[ERROR] 引导脚本头版本号与 $script_ver 不符，先同步再打 tag。" >&2
    exit 1
fi

GO="${GO:-}"
if [[ -z "$GO" ]]; then
    if command -v go >/dev/null 2>&1; then
        GO=go
    elif [[ -x "$ROOT/.gotool/go/bin/go" ]]; then
        GO="$ROOT/.gotool/go/bin/go"
    fi
fi
if [[ -n "$GO" ]]; then
    (cd "$SRC" && CGO_ENABLED=0 "$GO" vet -tags nethttpomithttp2 -gcflags=-l . \
        && CGO_ENABLED=0 "$GO" test -tags nethttpomithttp2 -gcflags=-l .)
else
    echo "[WARN] 无 go 工具链，跳过本地 vet/test（工作流会跑）。"
fi

echo "[INFO] 校验通过。发布："
echo "  git tag $script_ver && git push origin $script_ver"
echo "  工作流 .github/workflows/release.yml 自动构建并上传 Release assets："
echo "  sb-agent-linux-amd64 sb-agent-linux-arm64 VERSION SHA256SUMS"
echo "  默认下载: https://github.com/Maxrxf/sing-box-next/releases/latest/download/sb-agent-linux-{arch}"
