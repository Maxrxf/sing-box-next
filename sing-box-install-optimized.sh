#!/usr/bin/env bash
# sing-box 安装脚本 v7.15 —— 七个协议
# 菜单/向导/参数/下载/防火墙/sysctl/服务/卸载全在 sb-agent（Go）；本脚本只
#   探测架构、找到或下载 agent、exec 传参。sb 快捷指令直接指向 agent 二进制。
#   一行安装：bash <(curl -fsSL https://raw.githubusercontent.com/Maxrxf/sing-box-next/main/sing-box-install-optimized.sh) -l
# 协议（字母 a=全选）：b xtls-reality c hysteria2 d tuic e vless-ws-tls
#   f anytls-reality g naive h snell，7 个协议共用一个 UUID 凭证。
# 用法：无参数主菜单 | -l 极速安装 | setup 自定义向导 | install [参数] |
#   generate-config | port-map | update | uninstall | status | --cdn-list
#   安装后 sb 菜单 / sb -n 节点 / sb -d 改参数 / sb -r 增删协议 / sb -s 启停
#   sing-box / sb -a 启停 Argo / sb -t 流量统计 / sb -v 更新 / sb -u 卸载
# 许可证：GPL-3.0
set -eu

CONFIG_DIR="${CONFIG_DIR:-/etc/sing-box}"
AGENT_URL="${SB_AGENT_URL:-}"
[[ -z "$AGENT_URL" ]] && AGENT_URL="https://raw.githubusercontent.com/Maxrxf/sing-box-next/main/sb-agent-linux-{arch}"

# 探测架构（agent 二进制只有 amd64/arm64；armv7/armv6 需 --agent-bin 自备）
case "$(uname -m)" in
    x86_64|amd64)  ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    armv7l)        ARCH="armv7" ;;
    armv6l)        ARCH="armv6" ;;
    *) echo "[ERROR] 不支持的架构：$(uname -m)" >&2; exit 1 ;;
esac

# 解析 --agent-bin / --agent-url（其余参数原样传给 agent）
AGENT_BIN="${SB_AGENT_BIN:-}"
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
    case "${args[i]}" in
        --agent-bin) AGENT_BIN="${args[i+1]:-}" ;;
        --agent-url) if [[ "${args[i+1]:-}" == "-" ]]; then AGENT_URL=""; else AGENT_URL="${args[i+1]:-}"; fi ;;
    esac
done

# 找 agent：--agent-bin > 脚本同目录 > $CONFIG_DIR/sb-agent > PATH
script_dir=""
[[ -f "$0" ]] && script_dir=$(cd "$(dirname "$0")" 2>/dev/null && pwd || true)
candidates=()
[[ -n "$AGENT_BIN" ]] && candidates+=("$AGENT_BIN")
[[ -n "$script_dir" ]] && candidates+=("$script_dir/sb-agent-linux-$ARCH" "$script_dir/sb-agent/sb-agent" "$script_dir/sb-agent")
candidates+=("$CONFIG_DIR/sb-agent")
path_agent=$(command -v sb-agent 2>/dev/null || true)
[[ -n "$path_agent" ]] && candidates+=("$path_agent")

for cand in "${candidates[@]}"; do
    if [[ -x "$cand" ]] && "$cand" --version >/dev/null 2>&1; then
        exec "$cand" "$@"
    fi
done

hint="把 sb-agent-linux-$ARCH 放到脚本同目录，或 --agent-bin <路径> 指定。"
# armv7/armv6 无官方 agent 二进制：本地没找到就直接提示，不下载不存在的资产
case "$ARCH" in
    armv7|armv6)
        echo "[ERROR] $ARCH 无官方 sb-agent 二进制，请自备后 --agent-bin <路径> 指定（源码在仓库 sb-agent/，CGO_ENABLED=0 GOARCH=arm GOARM=7 自行编译）。" >&2
        exit 1 ;;
esac
# 没找到：按 AGENT_URL 下载到 $CONFIG_DIR/sb-agent（GitHub 直连失败试镜像）
if [[ -z "$AGENT_URL" ]]; then
    echo "[ERROR] 未找到 sb-agent 二进制且已禁用下载（--agent-url -）。$hint" >&2
    exit 1
fi
url="${AGENT_URL//\{arch\}/$ARCH}"
mkdir -p "$CONFIG_DIR" 2>/dev/null || true
dest="$CONFIG_DIR/sb-agent"
tmp="${dest}.tmp.$$"
mirror="${SB_GH_MIRROR-https://gh-proxy.com/}"
case "$mirror" in ""|none|off|-) mirror="" ;; esac
urls=("$url")
case "$url" in
    https://github.com/*|https://raw.githubusercontent.com/*)
        [[ -n "$mirror" ]] && urls+=("${mirror%/}/$url") ;;
esac
# 取同目录 SHA256SUMS 验哈希（镜像只作传输）；取不到明确警告后降级 --version 校验
expected_sha=""
sums_url="${url%/*}/SHA256SUMS"
sums_urls=("$sums_url")
case "$sums_url" in
    https://github.com/*|https://raw.githubusercontent.com/*)
        [[ -n "$mirror" ]] && sums_urls+=("${mirror%/}/$sums_url") ;;
esac
for su in "${sums_urls[@]}"; do
    sums_body=""
    if command -v curl >/dev/null 2>&1; then
        sums_body=$(curl -fsSL --connect-timeout 10 --max-time 30 "$su" 2>/dev/null || true)
    elif command -v wget >/dev/null 2>&1; then
        sums_body=$(wget -qO- "$su" 2>/dev/null || true)
    fi
    if [[ -n "$sums_body" ]]; then
        expected_sha=$(printf '%s\n' "$sums_body" | awk -v n="sb-agent-linux-$ARCH" '$2==n || $2=="*"n {print $1; exit}')
        [[ -n "$expected_sha" ]] && break
    fi
done
[[ -z "$expected_sha" ]] && echo "[WARN] 未取得 SHA256SUMS 校验和，本次仅做 --version 校验，下载内容未经哈希验证。" >&2
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}';
    elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}';
    elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 "$1" | awk '{print $NF}';
    else echo ""; fi
}
echo "[INFO] 下载 sb-agent（$ARCH）..." >&2
for u in "${urls[@]}"; do
    rm -f "$tmp"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 15 --max-time 300 -o "$tmp" "$u" || continue
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$tmp" "$u" || continue
    else
        echo "[ERROR] 需要 curl 或 wget 下载 sb-agent，请先安装其一。" >&2
        exit 1
    fi
    if [[ -n "$expected_sha" ]]; then
        actual_sha=$(sha256_of "$tmp")
        if [[ -z "$actual_sha" ]]; then
            echo "[WARN] 本机无 sha256sum/shasum/openssl，无法验哈希，降级 --version 校验。" >&2
        elif [[ "$actual_sha" != "$expected_sha" ]]; then
            echo "[WARN] sb-agent SHA256 校验不通过，已丢弃该来源：$u" >&2
            continue
        fi
    fi
    chmod 755 "$tmp" 2>/dev/null || true
    if "$tmp" --version >/dev/null 2>&1; then
        mv -f "$tmp" "$dest"
        exec "$dest" "$@"
    fi
    echo "[WARN] sb-agent 下载校验失败：$u" >&2
done
rm -f "$tmp"
echo "[ERROR] sb-agent 下载失败（$url）。$hint，或 --agent-url <URL> 换下载地址。" >&2
exit 1
