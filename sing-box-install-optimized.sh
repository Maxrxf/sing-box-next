#!/usr/bin/env bash
# sing-box 安装脚本 v7.44 —— 七个协议
# 菜单/向导/参数/下载/防火墙/sysctl/服务/卸载全在 sb-agent（Go）；本脚本只
#   探测架构、找到或下载 agent、exec 传参。sb 快捷指令直接指向 agent 二进制。
#   一行安装：bash <(curl -fsSL https://raw.githubusercontent.com/Maxrxf/sing-box-next/main/sing-box-install-optimized.sh) -l
# 协议（字母 a=全选）：b xtls-reality c hysteria2 d anytls-reality e tuic
#   f naive g snell h vless-ws-tls，7 个协议共用一个 UUID 凭证。
# 用法：无参数主菜单 | -l 极速安装 | setup 自定义向导 | install [参数] |
#   generate-config | port-map | update | uninstall | status | --cdn-list
#   安装后 sb 菜单 / sb -n 节点 / sb -d 改参数 / sb -r 增删协议 / sb -s 启停
#   sing-box / sb -a 启停 Argo / sb -t 流量统计 / sb -v 更新 / sb -u 卸载
# 许可证：GPL-3.0
set -eu

CONFIG_DIR="${CONFIG_DIR:-/etc/sing-box}"
# CONFIG_DIR 规范化黑名单（mkdir/卸载 rm -rf 前把关）：须绝对路径、
# 至少两级、非系统目录、无 . / .. 分量。
case "$CONFIG_DIR" in
    /*) ;;
    *) echo "[ERROR] CONFIG_DIR=$CONFIG_DIR 须为绝对路径的专用目录（如 /etc/sing-box），拒绝相对路径。" >&2; exit 1 ;;
esac
# 空格/引号/$/%/反引号/反斜杠拒绝：路径要拼进服务定义与守护 argv，
# 带这些字符无法可靠引用（与 agent system.go configDirSafe 双份逻辑，改规则两边同步）。
case "$CONFIG_DIR" in
    *\ *|*"'"*|*'"'*|*'$'*|*%*|*'`'*|*'\'*)
        echo "[ERROR] CONFIG_DIR=$CONFIG_DIR 含空格/引号等特殊字符，拒绝使用；请用 /etc/sing-box 这类专用目录。" >&2; exit 1 ;;
esac
CONFIG_DIR="${CONFIG_DIR%/}"
case "$CONFIG_DIR" in
    ""|/|/bin|/boot|/dev|/etc|/home|/lib|/lib64|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/usr/local|/var|/var/lib|/var/log)
        echo "[ERROR] CONFIG_DIR=$CONFIG_DIR 过浅或是系统目录，拒绝使用（卸载会整目录删除）；请用 /etc/sing-box 这类专用目录。" >&2; exit 1 ;;
    */./*|*/.|*/../*|*/..|*//*)
        echo "[ERROR] CONFIG_DIR=$CONFIG_DIR 含 . / .. / 空分量，拒绝使用；请用规范化的绝对路径（如 /etc/sing-box）。" >&2; exit 1 ;;
    /*/*) ;;
    *) echo "[ERROR] CONFIG_DIR=$CONFIG_DIR 过浅（至少两级），拒绝使用；请用 /etc/sing-box 这类专用目录。" >&2; exit 1 ;;
esac
AGENT_URL="${SB_AGENT_URL:-}"
[[ -z "$AGENT_URL" ]] && AGENT_URL="https://github.com/Maxrxf/sing-box-next/releases/latest/download/sb-agent-linux-{arch}"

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

# 下载源 https-only（与 agent update.go validateHTTPSURL 双份逻辑，
# 改规则两边同步；http 拒绝并报错，本地候选命中时也先把关，避免把
# http 地址透传给 agent 后续自动更新）。
if [[ -n "$AGENT_URL" ]]; then
    case "$AGENT_URL" in
        https://*\ *|https://*"'"*|https://*'"'*)
            echo "[ERROR] sb-agent 下载地址含空格/引号，拒绝：$AGENT_URL" >&2; exit 1 ;;
        https://?*/*) ;;
        *) echo "[ERROR] sb-agent 下载地址须为 https://（拒绝明文下载）：$AGENT_URL" >&2; exit 1 ;;
    esac
    # userinfo/fragment 拒绝（与 validateHTTPSURL 对齐）：authority
    # 段（https:// 与第一个 / 之间）含 @ 即带凭证，不回显原 URL
    authority="${AGENT_URL#https://}"; authority="${authority%%/*}"
    case "$authority" in
        *@*) echo "[ERROR] sb-agent 下载地址不得带 userinfo 凭证，拒绝（请去掉 https://user:pass@ 前缀）。" >&2; exit 1 ;;
    esac
    case "$AGENT_URL" in
        *'#'*) echo "[ERROR] sb-agent 下载地址不得带 fragment（#...），拒绝：$AGENT_URL" >&2; exit 1 ;;
    esac
fi
mirror="${SB_GH_MIRROR-https://gh-proxy.com/}"
case "$mirror" in ""|none|off|-) mirror="" ;; esac
if [[ -n "$mirror" ]]; then
    case "$mirror" in
        https://?*) ;;
        *) echo "[WARN] SB_GH_MIRROR=$mirror 非 https，已忽略镜像只走直连（镜像须 https:// 前缀或 none/off 禁用）。" >&2; mirror="" ;;
    esac
    # userinfo/fragment 同样拒绝（与 validateHTTPSURL 对齐，镜像
    # 非法按既有语义警告忽略只走直连，不回显带凭证的原值）
    if [[ -n "$mirror" ]]; then
        authority="${mirror#https://}"; authority="${authority%%/*}"
        case "$authority" in
            *@*) echo "[WARN] SB_GH_MIRROR 带 userinfo 凭证，已忽略镜像只走直连。" >&2; mirror="" ;;
        esac
        case "$mirror" in
            *'#'*) echo "[WARN] SB_GH_MIRROR 带 fragment（#...），已忽略镜像只走直连。" >&2; mirror="" ;;
        esac
    fi
fi

# 找 agent：--agent-bin > 脚本同目录 > $CONFIG_DIR/sb-agent > PATH
script_dir=""
[[ -f "$0" ]] && script_dir=$(cd "$(dirname "$0")" 2>/dev/null && pwd || true)
candidates=()
candidates_explicit=()
if [[ -n "$AGENT_BIN" ]]; then candidates+=("$AGENT_BIN"); candidates_explicit+=(1); fi
if [[ -n "$script_dir" ]]; then
    candidates+=("$script_dir/sb-agent-linux-$ARCH" "$script_dir/sb-agent/sb-agent" "$script_dir/sb-agent")
    candidates_explicit+=(0 0 0)
fi
candidates+=("$CONFIG_DIR/sb-agent"); candidates_explicit+=(0)
path_agent=$(command -v sb-agent 2>/dev/null || true)
if [[ -n "$path_agent" ]]; then candidates+=("$path_agent"); candidates_explicit+=(0); fi

# agent_ver_of 与 agent system.go agentVersionOf 双份逻辑（探版），改格式两边同步
agent_ver_of() {
    "$1" --version 2>/dev/null | sed -n 's/.*sb-agent v\([0-9][0-9.]*\).*/\1/p' | head -1
}
# stat_field GNU格式 BSD格式 文件 [失败默认值]：GNU/BSD stat 双写收一处
stat_field() {
    stat -c "$1" "$3" 2>/dev/null || stat -f "$2" "$3" 2>/dev/null || echo "${4:-}"
}
# ver_lt A B：A<B 返回 0（点分数字逐段比；与 agent system.go
# versionCompare 双份逻辑，改规则两边同步）
ver_lt() {
    awk -v a="$1" -v b="$2" 'BEGIN {
        na = split(a, x, "."); nb = split(b, y, ".")
        for (i = 1; i <= na || i <= nb; i++) {
            if (x[i] + 0 != y[i] + 0) exit !(x[i] + 0 < y[i] + 0)
        }
        exit 1
    }'
}
# 现有 dest 版本（降级防护基准）：dest 过隐式信任（uid=0、组/其他
# 不可写）才执行探版。
dest_ver=""
dest_bin="$CONFIG_DIR/sb-agent"
if [[ -f "$dest_bin" && -x "$dest_bin" ]]; then
    dperm=$(stat_field %a %Lp "$dest_bin")
    downer=$(stat_field %u %u "$dest_bin")
    if [[ "$downer" == "0" && -n "$dperm" ]] && (( (8#$dperm & 0022) == 0 )); then
        dest_ver=$(agent_ver_of "$dest_bin")
    fi
fi

for ((ci = 0; ci < ${#candidates[@]}; ci++)); do
    cand="${candidates[ci]}"
    explicit="${candidates_explicit[ci]}"
    [[ -f "$cand" && -x "$cand" ]] || continue
    # 本机候选/PATH 二进制执行前校验：拒绝 world-writable（防他人可写
    # 文件被 root 执行）；隐式候选（脚本同目录/PATH/configDir）另须
    # 属主 uid=0 且组/其他不可写，只拒 world-writable 不够——非 root
    # 放的 755 文件同样会被 root 执行并持久化。--agent-bin 显式指定
    # 除外（用户自担）。--version 输出须含 sb-agent 标识与版本号。
    perm=$(stat_field %a %Lp "$cand")
    if [[ -n "$perm" ]] && (( (8#$perm & 0002) != 0 )); then
        echo "[WARN] 跳过 world-writable 的 sb-agent 候选 $cand（权限 $perm），请 chmod 755 并确认来源。" >&2
        continue
    fi
    if [[ "$explicit" == "0" ]]; then
        owner=$(stat_field %u %u "$cand")
        if [[ "$owner" != "0" ]] || { [[ -n "$perm" ]] && (( (8#$perm & 0022) != 0 )); }; then
            echo "[WARN] 跳过非 root 属主/组可写的 sb-agent 候选 $cand（uid ${owner:-未知}，权限 ${perm:-未知}）：隐式候选须 chown root 且 chmod 755，或 --agent-bin 显式指定。" >&2
            continue
        fi
    fi
    cand_ver=$(agent_ver_of "$cand")
    [[ -n "$cand_ver" ]] || continue
    # 降级防护：旧脚本同目录/PATH 的旧 agent 不得顶替 configDir 里
    # 已装的新版（显式 --agent-bin 除外）。
    if [[ "$explicit" == "0" && -n "$dest_ver" && "$cand" != "$dest_bin" ]] && ver_lt "$cand_ver" "$dest_ver"; then
        echo "[WARN] 跳过旧版 sb-agent 候选 $cand（v$cand_ver，现有 v$dest_ver 更高，不降级）。" >&2
        continue
    fi
    exec "$cand" "$@"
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
mkdir -p "$CONFIG_DIR" || { echo "[ERROR] 创建 $CONFIG_DIR 失败，请确认权限（root）后重跑。" >&2; exit 1; }
chmod 700 "$CONFIG_DIR" 2>/dev/null || true
dest="$CONFIG_DIR/sb-agent"
tmp=$(mktemp "$CONFIG_DIR/.sb-agent.tmp.XXXXXX") || { echo "[ERROR] 在 $CONFIG_DIR 创建临时文件失败。" >&2; exit 1; }
trap 'rm -f "$tmp"' EXIT
# mirror_url URL：GitHub 系地址且镜像可用时输出镜像拼接 URL，
# 否则无输出（与 agent update.go mirrorURLs 双份逻辑，改规则两边同步）
mirror_url() {
    case "$1" in
        https://github.com/*|https://raw.githubusercontent.com/*)
            if [[ -n "$mirror" ]]; then printf '%s/%s\n' "${mirror%/}" "$1"; fi ;;
    esac
}
urls=("$url")
m=$(mirror_url "$url"); [[ -n "$m" ]] && urls+=("$m")
# 取同目录 SHA256SUMS 验哈希（镜像只作传输；条目名=URL 文件名，
# 与 agent update.go agentSHAEntry/fetchAgentSHA 双份逻辑，改规则
# 两边同步）；取不到 fail-closed 拒绝
expected_sha=""
url_path="${url%%[?#]*}"
sums_entry="${url_path##*/}"
if [[ -z "$sums_entry" ]]; then
    echo "[ERROR] sb-agent 下载地址缺文件名（须形如 https://host/目录/sb-agent-linux-{arch}）：$url" >&2
    exit 1
fi
sums_url="${url_path%/*}/SHA256SUMS"
sums_urls=("$sums_url")
m=$(mirror_url "$sums_url"); [[ -n "$m" ]] && sums_urls+=("$m")
# 下载器探测一次（curl 优先）；无下载器时 fetch_stdout 无输出，
# 走既有 SHA fail-closed 报错（与原逐处探测语义一致）
downloader=""
if command -v curl >/dev/null 2>&1; then downloader="curl"
elif command -v wget >/dev/null 2>&1; then downloader="wget"; fi
# fetch_stdout URL：小文件拉到 stdout（SHA256SUMS 用，上限 64K）
fetch_stdout() {
    if [[ "$downloader" == "curl" ]]; then
        curl -fsSL --proto '=https' --proto-redir '=https' --max-filesize 65536 --connect-timeout 10 --max-time 30 "$1" 2>/dev/null || true
    elif [[ "$downloader" == "wget" ]]; then
        wget -qO- --https-only --timeout=15 --tries=2 "$1" 2>/dev/null || true
    fi
}
# fetch_file URL 目标：大文件落盘（agent 二进制用，上限 64M，
# wget 无 --max-filesize 靠下载后查大小）；无下载器报错退出
fetch_file() {
    if [[ "$downloader" == "curl" ]]; then
        curl -fsSL --proto '=https' --proto-redir '=https' --max-filesize 67108864 --retry 3 --retry-delay 2 --connect-timeout 15 --max-time 300 -o "$2" "$1"
    elif [[ "$downloader" == "wget" ]]; then
        wget -q --https-only --timeout=30 --tries=3 -O "$2" "$1"
    else
        echo "[ERROR] 需要 curl 或 wget 下载 sb-agent，请先安装其一。" >&2
        exit 1
    fi
}
for su in "${sums_urls[@]}"; do
    sums_body=$(fetch_stdout "$su")
    if [[ -n "$sums_body" ]]; then
        expected_sha=$(printf '%s\n' "$sums_body" | awk -v n="$sums_entry" '$2==n || $2=="*"n {print $1; exit}')
        [[ -n "$expected_sha" ]] && break
    fi
done
# fail-closed：取不到 SHA256SUMS 校验和即拒绝下载/执行，不降级。
if [[ -z "$expected_sha" ]]; then
    echo "[ERROR] 未取得 SHA256SUMS 校验和（$sums_url 条目 $sums_entry），拒绝下载未验证的 sb-agent（fail-closed）。" >&2
    echo "[ERROR] 修复：检查网络/GitHub 可达性（直连失败会自动试镜像，SB_GH_MIRROR 可换镜像）后重跑；或手动下载 sb-agent-linux-$ARCH 核对 SHA256 后 --agent-bin 指定。$hint" >&2
    exit 1
fi
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}';
    elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}';
    elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 "$1" | awk '{print $NF}';
    else echo ""; fi
}
echo "[INFO] 下载 sb-agent（$ARCH）..." >&2
for u in "${urls[@]}"; do
    : > "$tmp"
    fetch_file "$u" "$tmp" || continue
    # 大小上限 64MB（wget 无 --max-filesize，下载后统一查）
    size=$(stat_field %s %z "$tmp" 0)
    if [[ "$size" -gt 67108864 ]]; then
        echo "[WARN] sb-agent 下载超过 64MB 上限，已丢弃该来源：$u" >&2
        continue
    fi
    actual_sha=$(sha256_of "$tmp")
    if [[ -z "$actual_sha" ]]; then
        echo "[ERROR] 本机无 sha256sum/shasum/openssl，无法验哈希，拒绝执行未验证的 sb-agent（fail-closed）。请安装 coreutils/openssl 后重跑。" >&2
        exit 1
    elif [[ "$actual_sha" != "$expected_sha" ]]; then
        echo "[WARN] sb-agent SHA256 校验不通过，已丢弃该来源：$u" >&2
        continue
    fi
    chmod 755 "$tmp" || continue
    if "$tmp" --version 2>/dev/null | grep -q "sb-agent"; then
        mv -f "$tmp" "$dest"
        trap - EXIT
        exec "$dest" "$@"
    fi
    echo "[WARN] sb-agent 下载校验失败：$u" >&2
done
rm -f "$tmp"
trap - EXIT
echo "[ERROR] sb-agent 下载失败（$url）。$hint，或 --agent-url <URL> 换下载地址。" >&2
exit 1
