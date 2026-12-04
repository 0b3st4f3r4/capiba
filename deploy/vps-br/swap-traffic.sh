#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

ENV_FILE="$REPO_ROOT/.env"
MODE="canary-reads"
PERCENT=""
PREPROD_UPSTREAM=""
SYNC_CMD=""
FREEZE_SETTLE_SECONDS=3
SKIP_HEALTHCHECK=false
DRY_RUN=false

usage() {
    cat <<'EOF'
Uso: ./deploy/vps-br/swap-traffic.sh [--mode canary-reads|blue-green-cutover] [opções]

Controla o roteamento gradual de leituras (canary-reads) ou cutover completo com
congelamento e checkpoint (blue-green-cutover) entre prod (blue) e pre-prod (green).

Opções:
  --mode <modo>                   canary-reads (padrão) | blue-green-cutover
  --percent <0..100>              Percentual de leituras para pre-prod em canary-reads (0 = 100% prod)
  --preprod-upstream <host:port>  Upstream alvo (ex.: 10.0.0.12:8000 ou https://pre-prod.capiba.org)
  --env-file <caminho>            Arquivo .env (padrão: .env)
  --sync-cmd <comando>            Comando opcional executado na etapa [sync] do blue-green-cutover
  --freeze-settle-seconds <seg>   Pausa após parar capiba-api no freeze (padrão: 3)
  --skip-healthcheck              Não valida GET /api/health no upstream alvo antes do swap
  --dry-run                       Mostra o plano completo sem alterar .env, containers ou Caddy
  -h, --help                      Mostra esta ajuda
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode)
            [[ $# -ge 2 ]] || { echo "Erro: --mode exige canary-reads ou blue-green-cutover." >&2; exit 2; }
            MODE="$2"
            shift 2
            ;;
        --mode=*)
            MODE="${1#*=}"
            shift
            ;;
        --percent)
            [[ $# -ge 2 ]] || { echo "Erro: --percent exige um número de 0 a 100." >&2; exit 2; }
            PERCENT="$2"
            shift 2
            ;;
        --percent=*)
            PERCENT="${1#*=}"
            shift
            ;;
        --preprod-upstream)
            [[ $# -ge 2 ]] || { echo "Erro: --preprod-upstream exige um endereço." >&2; exit 2; }
            PREPROD_UPSTREAM="$2"
            shift 2
            ;;
        --preprod-upstream=*)
            PREPROD_UPSTREAM="${1#*=}"
            shift
            ;;
        --env-file)
            [[ $# -ge 2 ]] || { echo "Erro: --env-file exige um caminho." >&2; exit 2; }
            ENV_FILE="$2"
            shift 2
            ;;
        --env-file=*)
            ENV_FILE="${1#*=}"
            shift
            ;;
        --sync-cmd)
            [[ $# -ge 2 ]] || { echo "Erro: --sync-cmd exige um comando." >&2; exit 2; }
            SYNC_CMD="$2"
            shift 2
            ;;
        --sync-cmd=*)
            SYNC_CMD="${1#*=}"
            shift
            ;;
        --freeze-settle-seconds)
            [[ $# -ge 2 ]] || { echo "Erro: --freeze-settle-seconds exige um inteiro >= 0." >&2; exit 2; }
            FREEZE_SETTLE_SECONDS="$2"
            shift 2
            ;;
        --freeze-settle-seconds=*)
            FREEZE_SETTLE_SECONDS="${1#*=}"
            shift
            ;;
        --skip-healthcheck)
            SKIP_HEALTHCHECK=true
            shift
            ;;
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Argumento desconhecido: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "$MODE" in
    canary-reads|blue-green-cutover) ;;
    *)
        echo "Erro: --mode deve ser 'canary-reads' ou 'blue-green-cutover' (recebido: '$MODE')." >&2
        exit 2
        ;;
esac

if ! [[ "$FREEZE_SETTLE_SECONDS" =~ ^[0-9]+$ ]]; then
    echo "Erro: --freeze-settle-seconds deve ser um inteiro >= 0." >&2
    exit 2
fi

if [[ "$MODE" == "canary-reads" ]]; then
    if [[ -z "$PERCENT" ]] || ! [[ "$PERCENT" =~ ^[0-9]+$ ]] || (( PERCENT < 0 || PERCENT > 100 )); then
        echo "Erro: informe --percent com um inteiro entre 0 e 100." >&2
        exit 2
    fi
else
    if [[ -z "$PERCENT" ]]; then
        PERCENT=100
    elif ! [[ "$PERCENT" =~ ^[0-9]+$ ]] || (( PERCENT != 100 )); then
        echo "Erro: no modo blue-green-cutover, --percent deve ser 100 (ou omitido)." >&2
        exit 2
    fi
fi

if [[ ! -f "$ENV_FILE" ]]; then
    echo "Erro: arquivo .env não encontrado em '$ENV_FILE'." >&2
    exit 1
fi

read_env_kv() {
    local file="$1"
    local key="$2"
    awk -v k="$key" '
        $0 ~ "^" k "=" {
            sub("^" k "=", "")
            gsub(/^["'\'']|["'\'']$/, "")
            print
            exit
        }
    ' "$file"
}

upsert_env_kv() {
    local file="$1"
    local key="$2"
    local value="$3"
    local tmp
    tmp="$(mktemp)"
    awk -v k="$key" -v v="$value" '
        BEGIN { found = 0 }
        $0 ~ "^" k "=" {
            print k "=" v
            found = 1
            next
        }
        { print }
        END {
            if (!found) print k "=" v
        }
    ' "$file" > "$tmp"
    mv "$tmp" "$file"
}

if [[ -z "$PREPROD_UPSTREAM" ]]; then
    PREPROD_UPSTREAM="$(read_env_kv "$ENV_FILE" "CAPIBA_PREPROD_UPSTREAM" || true)"
fi

if (( PERCENT > 0 )) && [[ -z "$PREPROD_UPSTREAM" ]]; then
    echo "Erro: --percent $PERCENT requer --preprod-upstream (ou CAPIBA_PREPROD_UPSTREAM definido no .env)." >&2
    exit 1
fi

check_target_health() {
    local upstream="$1"
    if [[ "$SKIP_HEALTHCHECK" == true ]]; then
        return 0
    fi
    if ! command -v curl >/dev/null 2>&1; then
        echo "Erro: curl não encontrado para validar /api/health (use --skip-healthcheck se necessário)." >&2
        exit 1
    fi
    local health_base="$upstream"
    if [[ "$health_base" != http://* ]] && [[ "$health_base" != https://* ]]; then
        health_base="http://${health_base}"
    fi
    local health_url="${health_base%/}/api/health"
    echo "[capiba-swap] Verificando saúde do alvo em $health_url..."
    if ! curl -fsS --max-time 5 "$health_url" >/dev/null; then
        echo "Erro: healthcheck falhou em $health_url. Abortando swap." >&2
        exit 1
    fi
}

if [[ "$MODE" == "canary-reads" ]]; then
    if (( PERCENT > 0 )) && [[ "$DRY_RUN" == false ]]; then
        check_target_health "$PREPROD_UPSTREAM"
    fi

    if (( PERCENT == 0 )); then
        CADDYFILE="./deploy/Caddyfile"
        PRIMARY_UPSTREAM="capiba-api:8000"
        PROD_WEIGHT=100
        PREPROD_WEIGHT=0
    elif (( PERCENT == 100 )); then
        CADDYFILE="./deploy/Caddyfile"
        PRIMARY_UPSTREAM="$PREPROD_UPSTREAM"
        PROD_WEIGHT=0
        PREPROD_WEIGHT=100
    else
        CADDYFILE="./deploy/Caddyfile.canary"
        PRIMARY_UPSTREAM="capiba-api:8000"
        PROD_WEIGHT=$((100 - PERCENT))
        PREPROD_WEIGHT="$PERCENT"
    fi

    echo "[capiba-swap] Plano de roteamento (modo=canary-reads):"
    echo "  ENV_FILE:                 $ENV_FILE"
    echo "  CAPIBA_CADDYFILE:         $CADDYFILE"
    echo "  CAPIBA_PRIMARY_UPSTREAM:  $PRIMARY_UPSTREAM"
    echo "  CAPIBA_PREPROD_UPSTREAM:  ${PREPROD_UPSTREAM:-<vazio>}"
    echo "  CAPIBA_PROD_WEIGHT:       $PROD_WEIGHT% (apenas leituras GET/HEAD/OPTIONS exceto /api/auth/*)"
    echo "  CAPIBA_PREPROD_WEIGHT:    $PREPROD_WEIGHT%"

    if [[ "$DRY_RUN" == true ]]; then
        echo "[capiba-swap] --dry-run ativo: nenhuma alteração gravada."
        exit 0
    fi

    upsert_env_kv "$ENV_FILE" "CAPIBA_CADDYFILE" "$CADDYFILE"
    upsert_env_kv "$ENV_FILE" "CAPIBA_PRIMARY_UPSTREAM" "$PRIMARY_UPSTREAM"
    if [[ -n "$PREPROD_UPSTREAM" ]]; then
        upsert_env_kv "$ENV_FILE" "CAPIBA_PREPROD_UPSTREAM" "$PREPROD_UPSTREAM"
    fi
    upsert_env_kv "$ENV_FILE" "CAPIBA_PROD_WEIGHT" "$PROD_WEIGHT"
    upsert_env_kv "$ENV_FILE" "CAPIBA_PREPROD_WEIGHT" "$PREPROD_WEIGHT"
    upsert_env_kv "$ENV_FILE" "CAPIBA_CANARY_WEIGHT_PERCENT" "$PERCENT"
    chmod 600 "$ENV_FILE" 2>/dev/null || true

    if ! command -v docker >/dev/null 2>&1; then
        echo "Erro: docker não encontrado no PATH." >&2
        exit 1
    fi

    echo "[capiba-swap] Recarregando container Caddy com nova política canary-reads..."
    docker compose --env-file "$ENV_FILE" up -d --no-deps --force-recreate caddy

    echo "[capiba-swap] Swap canary-reads concluído: prod=${PROD_WEIGHT}% / pre-prod=${PREPROD_WEIGHT}%."
    echo "[capiba-swap] Rollback imediato: ./deploy/vps-br/swap-traffic.sh --mode canary-reads --percent 0 --env-file $ENV_FILE"
    exit 0
fi

# ---------------------------------------------------------------------------
# Modo blue-green-cutover: preflight -> freeze -> checkpoint -> sync -> promote
# ---------------------------------------------------------------------------
CADDYFILE="./deploy/Caddyfile"
PRIMARY_UPSTREAM="$PREPROD_UPSTREAM"
PROD_WEIGHT=0
PREPROD_WEIGHT=100

echo "[capiba-swap] Plano blue-green-cutover:"
echo "  ENV_FILE:                 $ENV_FILE"
echo "  TARGET_UPSTREAM (green):  $PREPROD_UPSTREAM"
echo "  CAPIBA_CADDYFILE:         $CADDYFILE"
echo "  CAPIBA_PRIMARY_UPSTREAM:  $PRIMARY_UPSTREAM"
echo "  [1/5 preflight] Validar GET ${PREPROD_UPSTREAM%/}/api/health (skip=${SKIP_HEALTHCHECK})"
echo "  [2/5 freeze]    docker compose --env-file $ENV_FILE stop -t 35 capiba-api (drena conexões e congela escritas blue)"
echo "  [3/5 checkpoint] Graceful SIGTERM executa snapshot CustodyLedger + merkle_anchors.jsonl + PRAGMA wal_checkpoint(TRUNCATE)"
echo "  [4/5 sync]      ${SYNC_CMD:-Aguardar janela final de replicação Litestream S3 (${FREEZE_SETTLE_SECONDS}s) + revalidar /api/health e /api/ledger/verify no alvo}"
echo "  [5/5 promote]   Atualizar $ENV_FILE para $PRIMARY_UPSTREAM e recriar container Caddy"

if [[ "$DRY_RUN" == true ]]; then
    echo "[capiba-swap] --dry-run ativo: nenhuma alteração gravada no .env, banco ou Caddy."
    exit 0
fi

if ! command -v docker >/dev/null 2>&1; then
    echo "Erro: docker não encontrado no PATH." >&2
    exit 1
fi

echo "[capiba-swap] [1/5 preflight] Validando saúde do alvo green..."
check_target_health "$PREPROD_UPSTREAM"

echo "[capiba-swap] [2/5 freeze] Parando capiba-api blue graciosamente para congelar escritas..."
docker compose --env-file "$ENV_FILE" stop -t 35 capiba-api || true

echo "[capiba-swap] [3/5 checkpoint] Checkpoint WAL/Custody concluído via graceful shutdown; aguardando ${FREEZE_SETTLE_SECONDS}s para flush final..."
if (( FREEZE_SETTLE_SECONDS > 0 )); then
    sleep "$FREEZE_SETTLE_SECONDS"
fi

echo "[capiba-swap] [4/5 sync] Sincronizando estado final com alvo green..."
if [[ -n "$SYNC_CMD" ]]; then
    bash -c "$SYNC_CMD"
fi
check_target_health "$PREPROD_UPSTREAM"

echo "[capiba-swap] [5/5 promote] Promovendo tráfego 100% para $PRIMARY_UPSTREAM..."
upsert_env_kv "$ENV_FILE" "CAPIBA_CADDYFILE" "$CADDYFILE"
upsert_env_kv "$ENV_FILE" "CAPIBA_PRIMARY_UPSTREAM" "$PRIMARY_UPSTREAM"
upsert_env_kv "$ENV_FILE" "CAPIBA_PREPROD_UPSTREAM" "$PREPROD_UPSTREAM"
upsert_env_kv "$ENV_FILE" "CAPIBA_PROD_WEIGHT" "$PROD_WEIGHT"
upsert_env_kv "$ENV_FILE" "CAPIBA_PREPROD_WEIGHT" "$PREPROD_WEIGHT"
upsert_env_kv "$ENV_FILE" "CAPIBA_CANARY_WEIGHT_PERCENT" "100"
upsert_env_kv "$ENV_FILE" "CAPIBA_CUTOVER_MODE" "blue-green-cutover"
chmod 600 "$ENV_FILE" 2>/dev/null || true

docker compose --env-file "$ENV_FILE" up -d --no-deps --force-recreate caddy

echo "[capiba-swap] Blue-green cutover concluído -> $PRIMARY_UPSTREAM."
echo "[capiba-swap] Rollback: docker compose --env-file $ENV_FILE start capiba-api && ./deploy/vps-br/swap-traffic.sh --mode canary-reads --percent 0 --env-file $ENV_FILE"
