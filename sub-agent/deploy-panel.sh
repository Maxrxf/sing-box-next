#!/bin/sh
set -eu
cd "$(dirname "$0")/panel"

command -v npx >/dev/null 2>&1 || { echo "需要 Node.js/npx" >&2; exit 1; }
npx wrangler whoami >/dev/null 2>&1 || npx wrangler login

if grep -q 'REPLACE_WITH_D1_DATABASE_ID' wrangler.toml; then
  echo "创建或查找 D1 数据库 sub-agent-panel..."
  npx wrangler d1 create sub-agent-panel >/dev/null 2>&1 || true
  DB_ID="$(npx wrangler d1 list --json | python3 -c 'import json,sys; rows=json.load(sys.stdin); print(next(r["uuid"] for r in rows if r["name"]=="sub-agent-panel"))')"
  python3 - "$DB_ID" <<'PY'
import pathlib, sys
p = pathlib.Path("wrangler.toml")
p.write_text(p.read_text().replace("REPLACE_WITH_D1_DATABASE_ID", sys.argv[1]))
PY
fi

npx wrangler d1 migrations apply sub-agent-panel --remote

if [ ! -s .admin-token ]; then
  umask 077
  python3 -c 'import secrets; print(secrets.token_hex(32))' > .admin-token
fi
printf '%s' "$(cat .admin-token)" | npx wrangler secret put ADMIN_TOKEN >/dev/null
npx wrangler deploy

echo
echo "面板管理员令牌保存在 sub-agent/panel/.admin-token，首次打开面板时粘贴一次。"
echo "自定义域名以后在 Cloudflare Workers 设置里绑定即可，不影响先用 workers.dev 验证。"
