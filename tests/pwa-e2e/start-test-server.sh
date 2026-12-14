#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TMP_DIR="$(mktemp -d /tmp/capiba-pwa-e2e-XXXXXX)"

cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

export CAPIBA_ENV="${CAPIBA_ENV:-development}"
export CAPIBA_BIND="${CAPIBA_E2E_BIND:-127.0.0.1:18080}"
export CAPIBA_DB_PATH="$TMP_DIR/capiba.db"
export CAPIBA_IDENTITY_DB_PATH="$TMP_DIR/identity.db"
export CAPIBA_CUSTODY_PATH="$TMP_DIR/custody.redb"
export CAPIBA_STATIC_DATA_DIR="$TMP_DIR/static"
export CAPIBA_LAKEHOUSE_DIR="$TMP_DIR/lakehouse"
export CAPIBA_WEB_DIR="$ROOT_DIR/web"
export CAPIBA_SALT="${CAPIBA_SALT:-capiba-e2e-salt-0123456789abcdef}"
export CAPIBA_IDENTITY_PEPPER="${CAPIBA_IDENTITY_PEPPER:-capiba-e2e-pepper-0123456789abcdef}"
export CAPIBA_SIGNING_SEED="${CAPIBA_SIGNING_SEED:-capiba-e2e-signing-seed-0123456789abcdef}"
export CAPIBA_CUSTODY_MAC_KEY="${CAPIBA_CUSTODY_MAC_KEY:-capiba-e2e-custody-mac-key-0123456789abcdef}"
export CAPIBA_NULLIFIER_SECRET="${CAPIBA_NULLIFIER_SECRET:-capiba-e2e-nullifier-secret-0123456789abcdef}"
export CAPIBA_IDENTITY_AT_REST_KEY="${CAPIBA_IDENTITY_AT_REST_KEY:-capiba-e2e-identity-at-rest-0123456789abcdef}"
export RUST_LOG="${RUST_LOG:-info}"

mkdir -p "$CAPIBA_STATIC_DATA_DIR"

API_BIN="${CAPIBA_API_BIN:-$ROOT_DIR/target/debug/capiba-api}"
ETL_BIN="${CAPIBA_ETL_BIN:-$ROOT_DIR/target/debug/capiba-etl}"

if [ -x "$ETL_BIN" ]; then
  "$ETL_BIN" --db-path "$CAPIBA_DB_PATH" --static-dir "$CAPIBA_STATIC_DATA_DIR" --lakehouse-dir "$TMP_DIR/lakehouse" --offline >/dev/null 2>&1 || true
fi

if [ -x "$API_BIN" ]; then
  exec "$API_BIN"
else
  exec cargo run --manifest-path "$ROOT_DIR/Cargo.toml" -p capiba-api
fi
