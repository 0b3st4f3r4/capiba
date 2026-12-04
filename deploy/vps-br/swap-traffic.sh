#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

ENV_FILE="$REPO_ROOT/.env"
PERCENT=""
PREPROD_UPSTREAM=""
SKIP_HEALTHCHECK=false
DRY_RUN=false

usage() {
    cat <<'EOF'
Uso: ./deploy/vps-br/swap-traffic.sh --percent <0..100> [opções]

Ajusta gradualmente o percentual de tráfego direcionado de prod para pre-prod no Caddy (canary swap).

Opções:
  --percent <0..100>              Percentual de tráfego para pre-prod (0 = 100% prod, 100 = 100% pre-prod)
  --preprod-upstream <host:port>  Upstream de pre-prod (ex.: 10.0.0.12:8000 ou https://pre-prod.capiba.org)
  --env-file <caminho>            Arquivo .env (padrão: .env)
  --skip-healthcheck              Não valida GET /api/health no upstream pre-prod antes do swap
  --dry-run                       Mostra o plano sem alterar o .env nem recarregar o Caddy
  -h, --help                      Mostra esta ajuda
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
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

if [[ -z "$PERCENT" ]] || ! [[ "$PERCENT" =~ ^[0-9]+$ ]] || (( PERCENT < 0 || PERCENT > 100 )); then
    echo "Erro: informe --percent com um inteiro entre 0 e 100." >&2
    exit 2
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

if (( PERCENT > 0 )) && [[ "$DRY_RUN" == false ]] && [[ "$SKIP_HEALTHCHECK" == false ]]; then
    if ! command -v curl >/dev/null 2>&1; then
        echo "Erro: curl não encontrado para validar /api/health (use --skip-healthcheck se necessário)." >&2
        exit 1
    fi
    HEALTH_BASE="$PREPROD_UPSTREAM"
    if [[ "$HEALTH_BASE" != http://* ]] && [[ "$HEALTH_BASE" != https://* ]]; then
        HEALTH_BASE="http://${HEALTH_BASE}"
    fi
    HEALTH_URL="${HEALTH_BASE%/}/api/health"
    echo "[capiba-swap] Verificando saúde de pre-prod em $HEALTH_URL..."
    if ! curl -fsS --max-time 5 "$HEALTH_URL" >/dev/null; then
        echo "Erro: healthcheck falhou em $HEALTH_URL. Abortando swap." >&2
        exit 1
    fi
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

echo "[capiba-swap] Plano de roteamento:"
echo "  ENV_FILE:                 $ENV_FILE"
echo "  CAPIBA_CADDYFILE:         $CADDYFILE"
echo "  CAPIBA_PRIMARY_UPSTREAM:  $PRIMARY_UPSTREAM"
echo "  CAPIBA_PREPROD_UPSTREAM:  ${PREPROD_UPSTREAM:-<vazio>}"
echo "  CAPIBA_PROD_WEIGHT:       $PROD_WEIGHT%"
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

echo "[capiba-swap] Recarregando container Caddy com nova política de tráfego..."
docker compose --env-file "$ENV_FILE" up -d --no-deps --force-recreate caddy

echo "[capiba-swap] Swap concluído: prod=${PROD_WEIGHT}% / pre-prod=${PREPROD_WEIGHT}%."
echo "[capiba-swap] Rollback imediato: ./deploy/vps-br/swap-traffic.sh --percent 0 --env-file $ENV_FILE"
