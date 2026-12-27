#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
target=${1:-$(rustc -vV | sed -n 's/^host: //p')}
cli=${CPR_PLUGIN_CLI:-cpr-plugin}
(cd frontend && npm ci --ignore-scripts --no-fund --no-audit && npm run build)
(cd backend && cargo fmt --check && cargo test --locked && cargo build --release --locked --target "$target")
"$cli" package --manifest plugin.json --target "$target" \
  --binary "backend/target/$target/release/codex-proxy-content-guard" \
  --resource-map web=frontend/dist --output-dir dist
(cd dist && shasum -a 256 -c *-"$target".tar.gz.sha256)
