#!/usr/bin/env bash
# release.sh —— sb-agent 双架构发布构建（不部署、不推送）。
# 版本以源码为唯一事实源自动同步：
#   脚本版 <- sb-agent/cli.go  scriptVersion
#   agent版 <- sb-agent/main.go version ("sb-agent vX.Y.Z")
# 同步目标：仓库根 VERSION、引导脚本头版本号、SHA256SUMS。
# 构建：CGO_ENABLED=0 静态编译，-tags nethttpomithttp2，-gcflags=-l
# （禁内联，与现有 -ldflags '-s -w' 并存），amd64+arm64。vet/test
# 用同一 tags+gcflags 对齐发布配置。
# 用法：bash release.sh [--dry-run]
#   --dry-run 只打印将执行的版本同步与构建命令，不写文件不构建。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
SRC="$ROOT/sb-agent"
BOOT="$ROOT/sing-box-install-optimized.sh"
DRY_RUN=0
[[ "${1:-}" == "--dry-run" ]] && DRY_RUN=1

# ---- 版本解析（源码为事实源，解析不到即失败，不猜）----
script_ver=$(sed -n 's/^const scriptVersion = "\(v[0-9][0-9.]*\)".*/\1/p' "$SRC/cli.go" | head -1)
agent_ver=$(sed -n 's/^const version = "sb-agent \(v[0-9][0-9.]*\)".*/\1/p' "$SRC/main.go" | head -1)
if [[ -z "$script_ver" || -z "$agent_ver" ]]; then
    echo "[ERROR] 版本解析失败（scriptVersion='$script_ver' agent='$agent_ver'），检查 sb-agent/cli.go 与 main.go 的版本常量。" >&2
    exit 1
fi
echo "[INFO] 脚本版 $script_ver / sb-agent $agent_ver"

# ---- go 工具链 ----
GO="${GO:-}"
if [[ -z "$GO" ]]; then
    if command -v go >/dev/null 2>&1; then
        GO=go
    elif [[ -x "$ROOT/.gotool/go/bin/go" ]]; then
        GO="$ROOT/.gotool/go/bin/go"
    else
        echo "[ERROR] 找不到 go 工具链（PATH 无 go 且 $ROOT/.gotool/go/bin/go 不存在），装好 Go 或 GO=/path/to/go 指定。" >&2
        exit 1
    fi
fi

# ---- 构建前检查：vet/test（与发布构建同 tags/gcflags）----
if [[ "$DRY_RUN" == 0 ]]; then
    (cd "$SRC" && CGO_ENABLED=0 "$GO" vet -tags nethttpomithttp2 -gcflags=-l . \
        && CGO_ENABLED=0 "$GO" test -tags nethttpomithttp2 -gcflags=-l .)
else
    echo "[dry-run] (cd sb-agent && CGO_ENABLED=0 go vet -tags nethttpomithttp2 -gcflags=-l . && CGO_ENABLED=0 go test -tags nethttpomithttp2 -gcflags=-l .)"
fi

# ---- 双架构静态构建 ----
# 产物放仓库根（与 SHA256SUMS/引导脚本下载布局一致），并同步一份到
# sb-agent/（本地候选查找路径）。
for arch in amd64 arm64; do
    out="$ROOT/sb-agent-linux-$arch"
    echo "[INFO] 构建 linux/$arch -> $out"
    if [[ "$DRY_RUN" == 1 ]]; then
        echo "[dry-run] CGO_ENABLED=0 GOOS=linux GOARCH=$arch $GO build -trimpath -tags nethttpomithttp2 -gcflags=-l -ldflags '-s -w' -o $out ."
    else
        (cd "$SRC" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" "$GO" build \
            -trimpath -tags nethttpomithttp2 -gcflags=-l -ldflags "-s -w" -o "$out" .)
        chmod 755 "$out"
        cp -f "$out" "$SRC/sb-agent-linux-$arch"
    fi
done

# ---- 本机架构产物冒烟：--version 须含 agent 版 ----
host_arch=$(uname -m)
case "$host_arch" in
    x86_64|amd64) host_arch=amd64 ;;
    aarch64|arm64) host_arch=arm64 ;;
    *) host_arch="" ;;
esac
if [[ "$DRY_RUN" == 0 && -n "$host_arch" ]]; then
    got=$("$ROOT/sb-agent-linux-$host_arch" --version)
    echo "[INFO] 冒烟 --version：$got"
    case "$got" in
        *"sb-agent $agent_ver"*) ;;
        *) echo "[ERROR] 产物版本不符：期望 sb-agent $agent_ver，实际 $got" >&2; exit 1 ;;
    esac
fi

# ---- 版本同步：VERSION + 引导脚本头 ----
if [[ "$DRY_RUN" == 1 ]]; then
    echo "[dry-run] 写 $ROOT/VERSION：$script_ver sb-agent $agent_ver"
    echo "[dry-run] 同步引导脚本头版本号 -> $script_ver"
    echo "[dry-run] 生成 $ROOT/SHA256SUMS（sb-agent-linux-amd64 / sb-agent-linux-arm64）"
else
    printf '%s sb-agent %s\n' "$script_ver" "$agent_ver" > "$ROOT/VERSION"
    # 只改引导脚本头第一行版本号，不动其他内容
    sed -i.bak "1,3s/安装脚本 v[0-9][0-9.]*/安装脚本 $script_ver/" "$BOOT"
    rm -f "$BOOT.bak"
    # ---- SHA256SUMS（与 fetchAgentSHA/引导脚本解析格式一致）----
    (cd "$ROOT" && sha256sum sb-agent-linux-amd64 sb-agent-linux-arm64 > SHA256SUMS)
    (cd "$ROOT" && sha256sum -c SHA256SUMS)
fi

echo "[INFO] 完成：$script_ver sb-agent $agent_ver（未部署、未推送，确认后手动提交仓库）"
