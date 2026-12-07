#!/usr/bin/env bash
set -euo pipefail

# Synthetic zero-PII E2E smoke test shared across k3s, Helm tests, and VPS-BR cutover.
# Usage:
#   ./deploy/scripts/smoke-e2e.sh [BASE_URL]
#   CAPIBA_SKIP_VAULT_WRITE=true ./deploy/scripts/smoke-e2e.sh https://pre-prod.capiba.org

RAW_BASE="${1:-${CAPIBA_BASE_URL:-http://127.0.0.1:8080}}"
if [[ "$RAW_BASE" != http://* ]] && [[ "$RAW_BASE" != https://* ]]; then
  RAW_BASE="http://${RAW_BASE}"
fi
BASE_URL="${RAW_BASE%/}"
SKIP_VAULT_WRITE="${CAPIBA_SKIP_VAULT_WRITE:-false}"
MAX_TIME="${CAPIBA_SMOKE_TIMEOUT_SECS:-10}"

if ! command -v curl >/dev/null 2>&1; then
  echo "[smoke-e2e] ERRO: 'curl' obrigatório não encontrado no PATH." >&2
  exit 1
fi

log() {
  printf '[smoke-e2e] %s\n' "$*"
}

log "Validando probes e contratos HTTP em ${BASE_URL}..."

curl -fsS --max-time "$MAX_TIME" "${BASE_URL}/livez" >/dev/null
curl -fsS --max-time "$MAX_TIME" "${BASE_URL}/readyz" >/dev/null

HEALTH="$(curl -fsS --max-time "$MAX_TIME" "${BASE_URL}/api/health")"
echo "${HEALTH}" | grep -q '"status":"ok"'
echo "${HEALTH}" | grep -q '"ledger_valid":true'
echo "${HEALTH}" | grep -q 'ed25519+ml-dsa-65'

VERIFY="$(curl -fsS --max-time "$MAX_TIME" "${BASE_URL}/api/ledger/verify")"
echo "${VERIFY}" | grep -q '"valid":true'

PUBKEY="$(curl -fsS --max-time "$MAX_TIME" "${BASE_URL}/api/crypto/public-key")"
echo "${PUBKEY}" | grep -q 'ed25519+ml-dsa-65'

curl -fsS --max-time "$MAX_TIME" "${BASE_URL}/api/states/overview" >/dev/null
curl -fsS --max-time "$MAX_TIME" "${BASE_URL}/api/municipalities?uf=PE&limit=5" >/dev/null

METRICS="$(curl -fsS --max-time "$MAX_TIME" "${BASE_URL}/metrics")"
echo "${METRICS}" | grep -q 'capiba_http_requests_total'

HEADERS="$(curl -fsSI --max-time "$MAX_TIME" "${BASE_URL}/api/health" | tr -d '\r')"
echo "${HEADERS}" | grep -iq '^content-security-policy:'
echo "${HEADERS}" | grep -iq '^x-content-type-options: nosniff'
echo "${HEADERS}" | grep -iq '^x-frame-options: DENY'

curl -fsS --max-time "$MAX_TIME" "${BASE_URL}/app.js" >/dev/null
curl -fsS --max-time "$MAX_TIME" "${BASE_URL}/sw.js" | grep -qE 'capiba-shell-v[0-9]+'
curl -fsS --max-time "$MAX_TIME" "${BASE_URL}/offline-queue.js" >/dev/null
curl -fsS --max-time "$MAX_TIME" "${BASE_URL}/js/state.js" >/dev/null

if [[ "${SKIP_VAULT_WRITE}" == "true" ]]; then
  log "Roundtrip efêmero /api/vault/seal omitido (CAPIBA_SKIP_VAULT_WRITE=true)."
elif ! command -v node >/dev/null 2>&1; then
  log "Roundtrip /api/vault/seal omitido ('node' indisponível para assinatura Ed25519)."
else
  SEAL_PAYLOAD="$(node -e '
    const crypto = require("node:crypto");
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
    const spki = publicKey.export({ format: "der", type: "spki" });
    const rawPubHex = spki.subarray(-32).toString("hex");
    const evidenceSha256 = crypto
      .createHash("sha256")
      .update(`capiba-synthetic-smoke-${Date.now()}-${process.pid}`)
      .digest("hex");
    const nonce = `smoke-${crypto.randomBytes(12).toString("hex")}`;
    const category = "smoke_synthetic";
    const msg = `capiba:vault:v1|${evidenceSha256}||${category}|${nonce}`;
    const sigHex = crypto.sign(null, Buffer.from(msg, "utf8"), privateKey).toString("hex");
    process.stdout.write(JSON.stringify({
      evidence_sha256: evidenceSha256,
      territory_id: null,
      category,
      sealing_pubkey_hex: rawPubHex,
      sealing_signature_hex: sigHex,
      nonce
    }));
  ')"
  SEAL_RESP="$(curl -fsS --max-time "$MAX_TIME" -X POST \
    -H "Content-Type: application/json" \
    -d "${SEAL_PAYLOAD}" \
    "${BASE_URL}/api/vault/seal")"
  SEAL_ID="$(printf '%s' "${SEAL_RESP}" | node -e 'const fs = require("node:fs"); const d = JSON.parse(fs.readFileSync(0, "utf8")); if (!d.seal_id) process.exit(1); process.stdout.write(String(d.seal_id));')"
  VERIFY_VAULT="$(curl -fsS --max-time "$MAX_TIME" "${BASE_URL}/api/vault/verify/${SEAL_ID}")"
  echo "${VERIFY_VAULT}" | grep -q '"valid":true'
  echo "${VERIFY_VAULT}" | grep -q '"pqc_signature_valid":true'
  log "Roundtrip cofre temporal zero-PII OK (seal_id=${SEAL_ID})."
fi

log "SUCESSO: todos os contratos smoke-e2e passaram em ${BASE_URL}."
