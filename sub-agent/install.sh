#!/bin/sh
set -eu

PANEL=""
VARIANT=""
CODE=""
BINARY_URL="${SUB_AGENT_BINARY_URL:-}"
SHA256="${SUB_AGENT_SHA256:-}"
INSTALL_DIR="${SUB_AGENT_INSTALL_DIR:-/etc/sub-agent}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --panel) PANEL="$2"; shift 2 ;;
    --variant) VARIANT="$2"; shift 2 ;;
    --code) CODE="$2"; shift 2 ;;
    --binary-url) BINARY_URL="$2"; shift 2 ;;
    --sha256) SHA256="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

[ -n "$PANEL" ] && [ -n "$CODE" ] || { echo "--panel and --code are required" >&2; exit 2; }
case "$VARIANT" in
  probe|node) ;;
  *) echo "--variant must be probe or node" >&2; exit 2 ;;
esac
[ "$(id -u)" = "0" ] || { echo "run as root" >&2; exit 1; }
[ -n "$BINARY_URL" ] || {
  echo "SUB_AGENT_BINARY_URL is not set; phase-one dev builds are not published as formal Release assets yet" >&2
  exit 1
}

mkdir -p "$INSTALL_DIR"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT INT TERM

if command -v curl >/dev/null 2>&1; then
  curl -fsSL "$BINARY_URL" -o "$TMP"
elif command -v wget >/dev/null 2>&1; then
  wget -qO "$TMP" "$BINARY_URL"
else
  echo "curl or wget is required" >&2
  exit 1
fi

if [ -n "$SHA256" ]; then
  ACTUAL="$(sha256sum "$TMP" | awk '{print $1}')"
  [ "$ACTUAL" = "$SHA256" ] || { echo "sha256 mismatch" >&2; exit 1; }
fi

install -m 0755 "$TMP" "$INSTALL_DIR/$VARIANT"
ln -sfn "$INSTALL_DIR/$VARIANT" /usr/local/bin/sb
"$INSTALL_DIR/$VARIANT" enroll --panel "$PANEL" --code "$CODE" --state-dir "$INSTALL_DIR"

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  cat >"/etc/systemd/system/sub-agent-$VARIANT.service" <<EOF
[Unit]
Description=sub-agent $VARIANT
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$INSTALL_DIR/$VARIANT daemon --state-dir $INSTALL_DIR
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now "sub-agent-$VARIANT.service"
elif command -v rc-service >/dev/null 2>&1; then
  cat >"/etc/init.d/sub-agent-$VARIANT" <<EOF
#!/sbin/openrc-run
name="sub-agent-$VARIANT"
command="$INSTALL_DIR/$VARIANT"
command_args="daemon --state-dir $INSTALL_DIR"
command_background=true
pidfile="/run/sub-agent-$VARIANT.pid"
output_log="$INSTALL_DIR/agent.log"
error_log="$INSTALL_DIR/agent.log"
depend() { need net; }
EOF
  chmod 0755 "/etc/init.d/sub-agent-$VARIANT"
  rc-update add "sub-agent-$VARIANT" default >/dev/null 2>&1 || true
  rc-service "sub-agent-$VARIANT" restart
else
  echo "installed and enrolled; no supported service manager found, start manually:" >&2
  echo "$INSTALL_DIR/$VARIANT daemon --state-dir $INSTALL_DIR" >&2
fi
