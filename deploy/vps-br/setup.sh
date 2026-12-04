#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

DOMAIN="capiba.org"
ETL_MODE="--brasil"
SKIP_ETL=false
SKIP_BUILD=false

usage() {
    cat <<'EOF'
Uso: ./deploy/vps-br/setup.sh [opções]

Provisiona e sobe o Capiba 100% nacional (capiba-api + PWA + Caddy TLS) via Docker Compose.

Opções:
  --domain <domínio>   Domínio público principal (padrão: capiba.org)
  --offline            Inicializa o banco com fixture offline (--offline) em vez de --brasil
  --skip-etl           Não executa capiba-etl (mantém banco já existente no volume)
  --skip-build         Reutiliza a imagem Docker já construída
  -h, --help           Mostra esta ajuda
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --domain)
            [[ $# -ge 2 ]] || { echo "Erro: --domain exige um valor." >&2; exit 2; }
            DOMAIN="$2"
            shift 2
            ;;
        --domain=*)
            DOMAIN="${1#*=}"
            shift
            ;;
        --offline)
            ETL_MODE="--offline"
            shift
            ;;
        --skip-etl)
            SKIP_ETL=true
            shift
            ;;
        --skip-build)
            SKIP_BUILD=true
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

for cmd in docker openssl; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "Erro: comando obrigatório '$cmd' não encontrado no PATH." >&2
        exit 1
    fi
done

if ! docker compose version >/dev/null 2>&1; then
    echo "Erro: plugin 'docker compose' não disponível." >&2
    exit 1
fi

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

if [[ ! -f .env ]]; then
    if [[ ! -f .env.example ]]; then
        echo "Erro: .env.example não encontrado em $REPO_ROOT." >&2
        exit 1
    fi
    cp .env.example .env
    chmod 600 .env

    salt_hex="$(openssl rand -hex 32)"
    pepper_hex="$(openssl rand -hex 32)"
    seed_hex="$(openssl rand -hex 32)"

    upsert_env_kv .env "CAPIBA_SALT" "$salt_hex"
    upsert_env_kv .env "CAPIBA_IDENTITY_PEPPER" "$pepper_hex"
    upsert_env_kv .env "CAPIBA_SIGNING_SEED" "$seed_hex"
    upsert_env_kv .env "CAPIBA_ALLOW_INSECURE_DEV_SECRETS" "false"
    upsert_env_kv .env "CAPIBA_HSTS_ENABLED" "true"
    upsert_env_kv .env "CAPIBA_TRUST_PROXY" "true"
    upsert_env_kv .env "CAPIBA_MERKLE_ANCHOR_HOURS" "24"
    upsert_env_kv .env "CAPIBA_DOMAIN" "$DOMAIN"
    unset salt_hex pepper_hex seed_hex

    echo "[capiba-vps] Arquivo .env criado com segredos criptográficos aleatórios (permissão 600)."
else
    chmod 600 .env 2>/dev/null || true
    for dev_secret in \
        "capiba-dev-salt-brasil-v1" \
        "capiba-dev-identity-pepper-brasil-v1" \
        "capiba-dev-pqc-signing-seed-brasil-v1"; do
        if grep -qF "$dev_secret" .env; then
            echo "Erro: .env ainda contém segredo de desenvolvimento ($dev_secret). Substitua por valores gerados com 'openssl rand -hex 32'." >&2
            exit 1
        fi
    done
fi

if [[ "$SKIP_BUILD" == false ]]; then
    echo "[capiba-vps] Construindo imagem Docker do Capiba..."
    docker compose build capiba-api
fi

if [[ "$SKIP_ETL" == false ]]; then
    echo "[capiba-vps] Executando carga inicial territorial ($ETL_MODE)..."
    docker compose --profile etl run --rm capiba-etl "$ETL_MODE" \
        --db-path /app/data/capiba_brasil.db \
        --static-dir /app/data/static
fi

echo "[capiba-vps] Subindo capiba-api + Caddy TLS para ${DOMAIN}..."
CAPIBA_DOMAIN="$DOMAIN" docker compose up -d

echo ""
echo "[capiba-vps] Stack iniciada. Comandos úteis de verificação:"
echo "  docker compose ps"
echo "  docker compose logs -f capiba-api caddy"
echo "  curl -fsS https://${DOMAIN}/api/health"
echo "  curl -fsS https://${DOMAIN}/api/ledger/verify"
