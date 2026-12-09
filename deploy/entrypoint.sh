#!/usr/bin/env bash
set -euo pipefail

DB_PATH="${CAPIBA_DB_PATH:-/app/data/capiba_brasil.db}"
IDENTITY_DB_PATH="${CAPIBA_IDENTITY_DB_PATH:-$(dirname "$DB_PATH")/capiba_identity.db}"
CUSTODY_PATH="${CAPIBA_CUSTODY_PATH:-$(dirname "$DB_PATH")/capiba_custody.redb}"
MERKLE_ANCHOR_PATH="${CAPIBA_MERKLE_ANCHOR_PATH:-$(dirname "$DB_PATH")/merkle_anchors.jsonl}"
STATIC_DIR="${CAPIBA_STATIC_DATA_DIR:-/app/data/static}"
LITESTREAM_CONFIG="${CAPIBA_LITESTREAM_CONFIG:-/etc/capiba/litestream.yml}"
REPLICA_URL="${CAPIBA_LITESTREAM_REPLICA_URL:-}"
S3_BUCKET="${CAPIBA_LITESTREAM_S3_BUCKET:-}"
S3_ENDPOINT="${CAPIBA_LITESTREAM_S3_ENDPOINT:-}"
NODE_ROLE="$(echo "${CAPIBA_NODE_ROLE:-primary}" | tr '[:upper:]' '[:lower:]')"
OLTP_BACKEND="$(echo "${CAPIBA_OLTP_BACKEND:-sqlite}" | tr '[:upper:]' '[:lower:]')"
REPLICA_SYNC_INTERVAL_SECS="${CAPIBA_REPLICA_SYNC_INTERVAL_SECS:-30}"
WORM_SYNC_INTERVAL_SECS="${CAPIBA_WORM_SYNC_INTERVAL_SECS:-300}"
WORM_S3_URI="${CAPIBA_WORM_S3_URI:-}"
if [[ -z "$WORM_S3_URI" && -n "$S3_BUCKET" ]]; then
    WORM_S3_URI="s3://${S3_BUCKET}/${CAPIBA_LITESTREAM_S3_PREFIX:-capiba}/worm"
fi

# Ensure data, static, backup, custody, and anchor parent directories exist when mounting fresh volumes
mkdir -p \
    "$(dirname "$DB_PATH")" \
    "$(dirname "$IDENTITY_DB_PATH")" \
    "$(dirname "$CUSTODY_PATH")" \
    "$(dirname "$MERKLE_ANCHOR_PATH")" \
    "$STATIC_DIR"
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

# Filters out CAPIBA_IDENTITY_DB_PATH block when the node role does not own an identity DB
# (or when using litestream.yml without CAPIBA_LITESTREAM_IDENTITY_REPLICA_URL).
resolve_litestream_config() {
    local src_cfg="$1"
    local include_identity="false"
    if role_uses_identity_db; then
        if [[ "$src_cfg" == *"/litestream-s3-nacional"* ]] || [[ -n "${CAPIBA_LITESTREAM_IDENTITY_REPLICA_URL:-}" ]]; then
            include_identity="true"
        fi
    fi
    if [[ "$include_identity" == "true" ]]; then
        printf '%s' "$src_cfg"
        return 0
    fi
    local resolved="/tmp/capiba-litestream-resolved.yml"
    awk '
        /^[[:space:]]*-[[:space:]]*path:[[:space:]]*\$\{CAPIBA_IDENTITY_DB_PATH\}/ { skip=1; next }
        skip && /^[[:space:]]*-[[:space:]]*path:/ { skip=0 }
        !skip { print }
    ' "$src_cfg" > "$resolved"
    printf '%s' "$resolved"
}

s3_aws_args() {
    if [[ -n "$S3_ENDPOINT" ]]; then
        printf '%s\n' "--endpoint-url" "$S3_ENDPOINT"
    fi
}

upload_worm_artifact() {
    local src_file="$1"
    local artifact_name="$2"
    local encrypt_age="${3:-false}"
    [[ -f "$src_file" ]] || return 0

    local staged="/tmp/.worm-${artifact_name}.stage"
    cp -f "$src_file" "$staged" 2>/dev/null || return 0

    local upload_name="$artifact_name"
    local payload="$staged"
    if [[ "$encrypt_age" == "true" && -n "${CAPIBA_LITESTREAM_AGE_RECIPIENT:-}" ]] && command -v age >/dev/null 2>&1; then
        local enc="/tmp/.worm-${artifact_name}.age"
        if age -r "$CAPIBA_LITESTREAM_AGE_RECIPIENT" -o "$enc" "$staged" 2>/dev/null; then
            payload="$enc"
            upload_name="${artifact_name}.age"
        fi
    fi

    if [[ -n "${CAPIBA_BACKUP_DIR:-}" ]]; then
        cp -f "$payload" "${CAPIBA_BACKUP_DIR}/${upload_name}.tmp" && \
            mv -f "${CAPIBA_BACKUP_DIR}/${upload_name}.tmp" "${CAPIBA_BACKUP_DIR}/${upload_name}"
    fi

    if [[ -n "$WORM_S3_URI" ]] && command -v aws >/dev/null 2>&1; then
        local target="${WORM_S3_URI%/}/${upload_name}"
        local lock_args=()
        if [[ "${CAPIBA_WORM_OBJECT_LOCK:-true}" == "true" ]]; then
            local retain_until
            retain_until="$(date -u -d "+${CAPIBA_WORM_RETENTION_DAYS:-365} days" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || true)"
            if [[ -n "$retain_until" ]]; then
                lock_args=(--object-lock-mode "${CAPIBA_WORM_OBJECT_LOCK_MODE:-GOVERNANCE}" --object-lock-retain-until-date "$retain_until")
            fi
        fi
        # shellcheck disable=SC2046
        aws s3 cp $(s3_aws_args) "$payload" "$target" "${lock_args[@]}" >/dev/null 2>&1 || \
            aws s3 cp $(s3_aws_args) "$payload" "$target" >/dev/null 2>&1 || true
    fi

    rm -f "$staged" "/tmp/.worm-${artifact_name}.age"
}

restore_worm_artifact() {
    local dst_file="$1"
    local artifact_name="$2"
    local force_overwrite="${3:-false}"
    if [[ "$force_overwrite" != "true" && -f "$dst_file" ]]; then
        return 0
    fi
    [[ -n "$WORM_S3_URI" ]] && command -v aws >/dev/null 2>&1 || return 0

    local tmp_plain="/tmp/.worm-restore-${artifact_name}"
    local tmp_age="/tmp/.worm-restore-${artifact_name}.age"
    # shellcheck disable=SC2046
    if [[ -n "${CAPIBA_LITESTREAM_AGE_IDENTITY:-}" ]] && command -v age >/dev/null 2>&1 && \
       aws s3 cp $(s3_aws_args) "${WORM_S3_URI%/}/${artifact_name}.age" "$tmp_age" >/dev/null 2>&1; then
        local id_file="/tmp/.worm-age-id.$$"
        printf '%s\n' "$CAPIBA_LITESTREAM_AGE_IDENTITY" > "$id_file"
        chmod 600 "$id_file"
        if age -d -i "$id_file" -o "$tmp_plain" "$tmp_age" 2>/dev/null; then
            mv -f "$tmp_plain" "$dst_file"
        fi
        rm -f "$id_file" "$tmp_age" "$tmp_plain"
        return 0
    fi

    # shellcheck disable=SC2046
    if aws s3 cp $(s3_aws_args) "${WORM_S3_URI%/}/${artifact_name}" "$tmp_plain" >/dev/null 2>&1; then
        mv -f "$tmp_plain" "$dst_file"
    fi
    rm -f "$tmp_plain" "$tmp_age"
}

restore_worm_artifacts() {
    local force_overwrite="${1:-false}"
    restore_worm_artifact "$CUSTODY_PATH" "capiba_custody.redb" "$force_overwrite"
    restore_worm_artifact "$MERKLE_ANCHOR_PATH" "merkle_anchors.jsonl" "$force_overwrite"
    if role_uses_identity_db; then
        restore_worm_artifact "$IDENTITY_DB_PATH" "capiba_identity.db" "$force_overwrite"
    fi
}

sync_worm_artifacts_once() {
    upload_worm_artifact "$CUSTODY_PATH" "capiba_custody.redb" "true"
    upload_worm_artifact "$MERKLE_ANCHOR_PATH" "merkle_anchors.jsonl" "false"
    if role_uses_identity_db; then
        upload_worm_artifact "$IDENTITY_DB_PATH" "capiba_identity.db" "true"
    fi
}

start_worm_sync_loop() {
    [[ -n "$WORM_S3_URI" || -n "${CAPIBA_BACKUP_DIR:-}" ]] || return 0
    (
        while true; do
            sleep "$WORM_SYNC_INTERVAL_SECS" &
            wait $! || break
            sync_worm_artifacts_once
        done
    ) &
    WORM_SYNC_PID=$!
}

start_read_replica_sync_loop() {
    local runtime_cfg="$1"
    export CAPIBA_REPLICA_SYNC_ACTIVE=true
    (
        while true; do
            sleep "$REPLICA_SYNC_INTERVAL_SECS" &
            wait $! || break
            if [[ "$OLTP_BACKEND" != "postgres" ]] && command -v litestream >/dev/null 2>&1; then
                local tmp_db="${DB_PATH}.replica.tmp"
                rm -f "$tmp_db"
                if litestream restore -config "$runtime_cfg" -if-replica-exists -o "$tmp_db" "$DB_PATH" >/dev/null 2>&1 && [[ -s "$tmp_db" ]]; then
                    mv -f "$tmp_db" "$DB_PATH"
                else
                    rm -f "$tmp_db"
                fi
            fi
            restore_worm_artifacts "true"
        done
    ) &
    REPLICA_SYNC_PID=$!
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

run_with_background_loops() {
    local child_pid=""
    cleanup_loops() {
        if [[ -n "${REPLICA_SYNC_PID:-}" ]]; then
            kill "$REPLICA_SYNC_PID" >/dev/null 2>&1 || true
        fi
        if [[ -n "${WORM_SYNC_PID:-}" ]]; then
            kill "$WORM_SYNC_PID" >/dev/null 2>&1 || true
        fi
        if [[ -n "$child_pid" ]]; then
            kill -TERM "$child_pid" >/dev/null 2>&1 || true
            wait "$child_pid" || true
        fi
    }
    trap cleanup_loops TERM INT
    "$@" &
    child_pid=$!
    wait "$child_pid"
    local rc=$?
    cleanup_loops
    exit "$rc"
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
        export CAPIBA_CUSTODY_PATH="$CUSTODY_PATH"
        export CAPIBA_MERKLE_ANCHOR_PATH="$MERKLE_ANCHOR_PATH"
        export CAPIBA_LITESTREAM_S3_BUCKET="$S3_BUCKET"
        export CAPIBA_LITESTREAM_S3_ENDPOINT="$S3_ENDPOINT"
        export CAPIBA_LITESTREAM_S3_REGION="${CAPIBA_LITESTREAM_S3_REGION:-br-se1}"
        export CAPIBA_LITESTREAM_S3_PREFIX="${CAPIBA_LITESTREAM_S3_PREFIX:-capiba}"

        RUNTIME_LITESTREAM_CONFIG="$(resolve_litestream_config "$LITESTREAM_CONFIG")"

        echo "[capiba-entrypoint] Restaurando bancos e artefatos WORM via Litestream S3 nacional (se ausentes localmente)..." >&2
        litestream restore \
            -config "$RUNTIME_LITESTREAM_CONFIG" \
            -if-db-not-exists \
            -if-replica-exists \
            "$DB_PATH"
        if role_uses_identity_db; then
            litestream restore \
                -config "$RUNTIME_LITESTREAM_CONFIG" \
                -if-db-not-exists \
                -if-replica-exists \
                "$IDENTITY_DB_PATH"
        fi
        restore_worm_artifacts "false"

        maybe_apply_corpus_bundle
        ensure_static_geojson

        if [[ "$NODE_ROLE" == "read_replica" ]]; then
            echo "[capiba-entrypoint] Nó 'read_replica' em sincronização contínua não-congelante (${REPLICA_SYNC_INTERVAL_SECS}s) + capiba-api..." >&2
            start_read_replica_sync_loop "$RUNTIME_LITESTREAM_CONFIG"
            run_with_background_loops "$@"
        fi

        if [[ "${CAPIBA_LITESTREAM_REPLICATE:-true}" == "false" ]]; then
            echo "[capiba-entrypoint] CAPIBA_LITESTREAM_REPLICATE=false; iniciando capiba-api com sync WORM." >&2
            start_worm_sync_loop
            run_with_background_loops "$@"
        fi

        echo "[capiba-entrypoint] Iniciando capiba-api sob replicação contínua Litestream S3 nacional + WORM..." >&2
        start_worm_sync_loop
        run_with_background_loops litestream replicate -config "$RUNTIME_LITESTREAM_CONFIG" -exec "capiba-api"
    else
        echo "[capiba-entrypoint] AVISO: CAPIBA_LITESTREAM_S3_BUCKET/ENDPOINT definidos, mas binário 'litestream' indisponível; executando capiba-api diretamente." >&2
    fi
elif [[ "$1" == "capiba-api" && -n "$REPLICA_URL" ]]; then
    if command -v litestream >/dev/null 2>&1; then
        export CAPIBA_DB_PATH="$DB_PATH"
        export CAPIBA_IDENTITY_DB_PATH="$IDENTITY_DB_PATH"
        export CAPIBA_CUSTODY_PATH="$CUSTODY_PATH"
        export CAPIBA_MERKLE_ANCHOR_PATH="$MERKLE_ANCHOR_PATH"
        export CAPIBA_LITESTREAM_REPLICA_URL="$REPLICA_URL"

        RUNTIME_LITESTREAM_CONFIG="$(resolve_litestream_config "$LITESTREAM_CONFIG")"

        echo "[capiba-entrypoint] Restaurando banco e artefatos WORM via Litestream (se ausentes localmente)..." >&2
        litestream restore \
            -config "$RUNTIME_LITESTREAM_CONFIG" \
            -if-db-not-exists \
            -if-replica-exists \
            "$DB_PATH"
        if role_uses_identity_db && [[ -n "${CAPIBA_LITESTREAM_IDENTITY_REPLICA_URL:-}" ]]; then
            litestream restore \
                -config "$RUNTIME_LITESTREAM_CONFIG" \
                -if-db-not-exists \
                -if-replica-exists \
                "$IDENTITY_DB_PATH"
        fi
        restore_worm_artifacts "false"

        maybe_apply_corpus_bundle
        ensure_static_geojson

        if [[ "$NODE_ROLE" == "read_replica" ]]; then
            echo "[capiba-entrypoint] Nó 'read_replica' em sincronização contínua não-congelante (${REPLICA_SYNC_INTERVAL_SECS}s) + capiba-api..." >&2
            start_read_replica_sync_loop "$RUNTIME_LITESTREAM_CONFIG"
            run_with_background_loops "$@"
        fi

        if [[ "${CAPIBA_LITESTREAM_REPLICATE:-true}" == "false" ]]; then
            echo "[capiba-entrypoint] CAPIBA_LITESTREAM_REPLICATE=false; iniciando capiba-api com sync WORM." >&2
            start_worm_sync_loop
            run_with_background_loops "$@"
        fi

        echo "[capiba-entrypoint] Iniciando capiba-api sob replicação contínua Litestream + WORM..." >&2
        start_worm_sync_loop
        run_with_background_loops litestream replicate -config "$RUNTIME_LITESTREAM_CONFIG" -exec "capiba-api"
    else
        echo "[capiba-entrypoint] AVISO: CAPIBA_LITESTREAM_REPLICA_URL definido, mas binário 'litestream' indisponível; executando capiba-api diretamente." >&2
    fi
fi

if [[ "$1" == "capiba-api" ]]; then
    restore_worm_artifacts "false"
    maybe_apply_corpus_bundle
    ensure_static_geojson
    if [[ "$NODE_ROLE" == "read_replica" && "$OLTP_BACKEND" != "postgres" ]]; then
        echo "[capiba-entrypoint] Nó 'read_replica' SQLite sem Litestream remoto: mantendo sync WORM contínuo (${REPLICA_SYNC_INTERVAL_SECS}s)..." >&2
        start_read_replica_sync_loop "$LITESTREAM_CONFIG"
        run_with_background_loops "$@"
    fi
    if [[ "$NODE_ROLE" != "read_replica" && ( -n "$WORM_S3_URI" || -n "${CAPIBA_BACKUP_DIR:-}" ) ]]; then
        start_worm_sync_loop
        run_with_background_loops "$@"
    fi
fi

# Direct exec preserves PID 1 signal delivery (SIGTERM/SIGINT -> graceful WAL checkpoint)
exec "$@"
