#!/usr/bin/env bash
set -euo pipefail

DB_PATH="${CAPIBA_DB_PATH:-/app/data/capiba_brasil.db}"
IDENTITY_DB_PATH="${CAPIBA_IDENTITY_DB_PATH:-$(dirname "$DB_PATH")/capiba_identity.db}"
STATIC_DIR="${CAPIBA_STATIC_DATA_DIR:-/app/data/static}"
LITESTREAM_CONFIG="${CAPIBA_LITESTREAM_CONFIG:-/etc/capiba/litestream.yml}"
REPLICA_URL="${CAPIBA_LITESTREAM_REPLICA_URL:-}"
S3_BUCKET="${CAPIBA_LITESTREAM_S3_BUCKET:-}"
S3_ENDPOINT="${CAPIBA_LITESTREAM_S3_ENDPOINT:-}"
NODE_ROLE="$(echo "${CAPIBA_NODE_ROLE:-primary}" | tr '[:upper:]' '[:lower:]')"

# Ensure data, static, backup, and anchor parent directories exist when mounting fresh volumes
mkdir -p "$(dirname "$DB_PATH")" "$(dirname "$IDENTITY_DB_PATH")" "$STATIC_DIR"
if [[ -n "${CAPIBA_MERKLE_ANCHOR_PATH:-}" ]]; then
    mkdir -p "$(dirname "$CAPIBA_MERKLE_ANCHOR_PATH")"
fi
if [[ -n "${CAPIBA_CUSTODY_PATH:-}" ]]; then
    mkdir -p "$(dirname "$CAPIBA_CUSTODY_PATH")"
fi
if [[ -n "${CAPIBA_BACKUP_DIR:-}" ]]; then
    mkdir -p "$CAPIBA_BACKUP_DIR"
fi

# Cloud Run sets PORT when CAPIBA_BIND is not explicitly provided
if [[ -z "${CAPIBA_BIND:-}" && -n "${PORT:-}" ]]; then
    export CAPIBA_BIND="0.0.0.0:${PORT}"
fi

# Support direct `--apply-corpus-bundle ...` invocation on the container entrypoint
if [[ $# -gt 0 && "$1" == "--apply-corpus-bundle" ]]; then
    exec capiba-etl "$@"
fi

# Default command is capiba-api when no explicit arguments are supplied
if [[ $# -eq 0 ]]; then
    set -- capiba-api
fi

role_uses_identity_db() {
    case "$NODE_ROLE" in
        primary|idp) return 0 ;;
        *) return 1 ;;
    esac
}

ensure_static_geojson() {
    if [[ -d "$STATIC_DIR" ]] && find "$STATIC_DIR" -maxdepth 2 -type f -name '*.geojson' -print -quit 2>/dev/null | grep -q .; then
        return 0
    fi

    local bundle_url="${CAPIBA_STATIC_GEOJSON_URL:-}"
    if [[ -z "$bundle_url" && -n "$S3_BUCKET" && -n "$S3_ENDPOINT" ]]; then
        local s3_prefix="${CAPIBA_LITESTREAM_S3_PREFIX:-capiba}"
        bundle_url="${S3_ENDPOINT%/}/${S3_BUCKET}/${s3_prefix}/static-geojson.zip"
    fi

    [[ -n "$bundle_url" ]] || return 0

    if ! command -v curl >/dev/null 2>&1 || ! command -v unzip >/dev/null 2>&1; then
        echo "[capiba-entrypoint] AVISO: curl/unzip indisponível para restaurar static-geojson.zip." >&2
        return 0
    fi

    local tmp_zip
    tmp_zip="$(dirname "$DB_PATH")/.static-geojson.zip.tmp"
    echo "[capiba-entrypoint] $STATIC_DIR sem arquivos .geojson; tentando baixar $bundle_url..." >&2
    if curl -fsSL --max-time 60 "$bundle_url" -o "$tmp_zip"; then
        mkdir -p "$STATIC_DIR"
        if unzip -oq "$tmp_zip" -d "$STATIC_DIR"; then
            echo "[capiba-entrypoint] Bundle static-geojson.zip restaurado em $STATIC_DIR." >&2
        else
            echo "[capiba-entrypoint] AVISO: falha ao extrair $tmp_zip em $STATIC_DIR." >&2
        fi
    else
        echo "[capiba-entrypoint] AVISO: bundle opcional static-geojson.zip indisponível em $bundle_url; seguindo boot." >&2
    fi
    rm -f "$tmp_zip"
}

maybe_apply_corpus_bundle() {
    local bundle_dir="${CAPIBA_CORPUS_BUNDLE_DIR:-}"
    [[ -n "$bundle_dir" && -d "$bundle_dir" ]] || return 0
    if [[ ! -f "$DB_PATH" ]] && command -v capiba-etl >/dev/null 2>&1; then
        echo "[capiba-entrypoint] Aplicando corpus-bundle local de $bundle_dir..." >&2
        capiba-etl --apply-corpus-bundle "$bundle_dir" --db-path "$DB_PATH" --static-dir "$STATIC_DIR" || \
            echo "[capiba-entrypoint] AVISO: falha ao aplicar corpus-bundle de $bundle_dir." >&2
    fi
}

# Only wrap capiba-api with Litestream; one-off CLI commands (e.g., capiba-etl)
# run directly without starting a competing WAL replicator.
if [[ "$1" == "capiba-api" && -n "$S3_BUCKET" && -n "$S3_ENDPOINT" ]]; then
    if command -v litestream >/dev/null 2>&1; then
        if [[ "$LITESTREAM_CONFIG" == "/etc/capiba/litestream.yml" ]]; then
            if [[ -n "${CAPIBA_LITESTREAM_AGE_RECIPIENT:-}" ]]; then
                if [[ -z "${CAPIBA_LITESTREAM_AGE_IDENTITY:-}" ]]; then
                    echo "[capiba-entrypoint] ERRO: CAPIBA_LITESTREAM_AGE_RECIPIENT definido sem CAPIBA_LITESTREAM_AGE_IDENTITY (fail-closed)." >&2
                    exit 1
                fi
                LITESTREAM_CONFIG="/etc/capiba/litestream-s3-nacional-age.yml"
            else
                LITESTREAM_CONFIG="/etc/capiba/litestream-s3-nacional.yml"
            fi
        fi
        export CAPIBA_DB_PATH="$DB_PATH"
        export CAPIBA_IDENTITY_DB_PATH="$IDENTITY_DB_PATH"
        export CAPIBA_LITESTREAM_S3_BUCKET="$S3_BUCKET"
        export CAPIBA_LITESTREAM_S3_ENDPOINT="$S3_ENDPOINT"
        export CAPIBA_LITESTREAM_S3_REGION="${CAPIBA_LITESTREAM_S3_REGION:-br-se1}"
        export CAPIBA_LITESTREAM_S3_PREFIX="${CAPIBA_LITESTREAM_S3_PREFIX:-capiba}"

        echo "[capiba-entrypoint] Restaurando bancos via Litestream S3 nacional (se ausentes localmente)..." >&2
        litestream restore \
            -config "$LITESTREAM_CONFIG" \
            -if-db-not-exists \
            -if-replica-exists \
            "$DB_PATH"
        if role_uses_identity_db; then
            litestream restore \
                -config "$LITESTREAM_CONFIG" \
                -if-db-not-exists \
                -if-replica-exists \
                "$IDENTITY_DB_PATH"
        fi

        maybe_apply_corpus_bundle
        ensure_static_geojson

        if [[ "$NODE_ROLE" == "read_replica" || "${CAPIBA_LITESTREAM_REPLICATE:-true}" == "false" ]]; then
            echo "[capiba-entrypoint] Nó '$NODE_ROLE' em modo restore-only; iniciando capiba-api sem replicação WAL de escrita." >&2
            exec "$@"
        fi

        echo "[capiba-entrypoint] Iniciando capiba-api sob replicação contínua Litestream S3 nacional..." >&2
        exec litestream replicate -config "$LITESTREAM_CONFIG" -exec "capiba-api"
    else
        echo "[capiba-entrypoint] AVISO: CAPIBA_LITESTREAM_S3_BUCKET/ENDPOINT definidos, mas binário 'litestream' indisponível; executando capiba-api diretamente." >&2
    fi
elif [[ "$1" == "capiba-api" && -n "$REPLICA_URL" ]]; then
    if command -v litestream >/dev/null 2>&1; then
        export CAPIBA_DB_PATH="$DB_PATH"
        export CAPIBA_IDENTITY_DB_PATH="$IDENTITY_DB_PATH"
        export CAPIBA_LITESTREAM_REPLICA_URL="$REPLICA_URL"

        echo "[capiba-entrypoint] Restaurando banco via Litestream (se ausente localmente)..." >&2
        litestream restore \
            -config "$LITESTREAM_CONFIG" \
            -if-db-not-exists \
            -if-replica-exists \
            "$DB_PATH"
        if role_uses_identity_db && [[ -n "${CAPIBA_LITESTREAM_IDENTITY_REPLICA_URL:-}" ]]; then
            litestream restore \
                -config "$LITESTREAM_CONFIG" \
                -if-db-not-exists \
                -if-replica-exists \
                "$IDENTITY_DB_PATH"
        fi

        maybe_apply_corpus_bundle
        ensure_static_geojson

        if [[ "$NODE_ROLE" == "read_replica" || "${CAPIBA_LITESTREAM_REPLICATE:-true}" == "false" ]]; then
            echo "[capiba-entrypoint] Nó '$NODE_ROLE' em modo restore-only; iniciando capiba-api sem replicação WAL de escrita." >&2
            exec "$@"
        fi

        echo "[capiba-entrypoint] Iniciando capiba-api sob replicação contínua Litestream..." >&2
        exec litestream replicate -config "$LITESTREAM_CONFIG" -exec "capiba-api"
    else
        echo "[capiba-entrypoint] AVISO: CAPIBA_LITESTREAM_REPLICA_URL definido, mas binário 'litestream' indisponível; executando capiba-api diretamente." >&2
    fi
fi

if [[ "$1" == "capiba-api" ]]; then
    maybe_apply_corpus_bundle
    ensure_static_geojson
fi

# Direct exec preserves PID 1 signal delivery (SIGTERM/SIGINT -> graceful WAL checkpoint)
exec "$@"
