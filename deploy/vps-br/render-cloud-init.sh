#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
TPL_PATH="$SCRIPT_DIR/cloud-init.yaml.tpl"

ENV_FILE="$REPO_ROOT/.env"
ENVIRONMENT="dev"
DOMAIN="capiba.org"
REPO_URL="https://github.com/0b3st4f3r4/capiba.git"
REPO_BRANCH="main"
ETL_MODE="brasil"
NODE_ROLE="primary"
OUT_PATH="/tmp/capiba-org-cloud-init.yaml"

usage() {
    cat <<'EOF'
Uso: ./deploy/vps-br/render-cloud-init.sh [opções]

Gera o arquivo user-data (YAML + Base64) para provisionar instâncias capiba-org-* com cloud-init.

Opções:
  --env-file <caminho>       Arquivo .env a embutir (padrão: .env)
  --environment <ambiente>   dev | uat | pre-prod | prod (padrão: dev)
  --node-role <papel>        primary | idp | read_replica | regional_s1 | partner_s1 | frost_guardian | etl_worker (padrão: primary)
  --domain <domínio>         Domínio principal (padrão: capiba.org)
  --repo-url <url>           Repositório Git (padrão: https://github.com/0b3st4f3r4/capiba.git)
  --repo-branch <branch>     Branch Git (padrão: main)
  --etl-mode <modo>          brasil | offline | skip (padrão: brasil)
  --out <arquivo>            Caminho do YAML gerado (padrão: /tmp/capiba-org-cloud-init.yaml)
  -h, --help                 Mostra esta ajuda
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --env-file)
            ENV_FILE="$2"
            shift 2
            ;;
        --environment)
            ENVIRONMENT="$2"
            shift 2
            ;;
        --node-role)
            NODE_ROLE="$2"
            shift 2
            ;;
        --domain)
            DOMAIN="$2"
            shift 2
            ;;
        --repo-url)
            REPO_URL="$2"
            shift 2
            ;;
        --repo-branch)
            REPO_BRANCH="$2"
            shift 2
            ;;
        --etl-mode)
            ETL_MODE="$2"
            shift 2
            ;;
        --out)
            OUT_PATH="$2"
            shift 2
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

case "$ENVIRONMENT" in
    dev|uat|pre-prod|prod) ;;
    *)
        echo "Erro: --environment deve ser dev, uat, pre-prod ou prod." >&2
        exit 2
        ;;
esac

case "$NODE_ROLE" in
    primary|idp|read_replica|regional_s1|partner_s1|frost_guardian|etl_worker) ;;
    *)
        echo "Erro: --node-role deve ser primary, idp, read_replica, regional_s1, partner_s1, frost_guardian ou etl_worker." >&2
        exit 2
        ;;
esac

case "$ETL_MODE" in
    brasil|offline|skip) ;;
    *)
        echo "Erro: --etl-mode deve ser brasil, offline ou skip." >&2
        exit 2
        ;;
esac

if [[ ! -f "$ENV_FILE" ]]; then
    echo "Erro: arquivo .env não encontrado em '$ENV_FILE'." >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "Erro: python3 é obrigatório para renderizar o cloud-init." >&2
    exit 1
fi

mkdir -p "$(dirname "$OUT_PATH")"

python3 - "$TPL_PATH" "$ENV_FILE" "$OUT_PATH" "$ENVIRONMENT" "$DOMAIN" "$REPO_URL" "$REPO_BRANCH" "$ETL_MODE" "$NODE_ROLE" <<'EOF'
import base64
import os
import sys

tpl_path, env_path, out_path, environment, domain, repo_url, repo_branch, etl_mode, node_role = sys.argv[1:]

with open(tpl_path, "r", encoding="utf-8") as fh:
    tpl = fh.read()
with open(env_path, "rb") as fh:
    env_b64 = base64.b64encode(fh.read()).decode("ascii")

rendered = (
    tpl.replace("${env_file_b64}", env_b64)
    .replace("${environment}", environment)
    .replace("${domain}", domain)
    .replace("${repo_url}", repo_url)
    .replace("${repo_branch}", repo_branch)
    .replace("${bootstrap_etl_mode}", etl_mode)
    .replace("${node_role}", node_role)
    .replace("$${", "${")
)

with open(out_path, "w", encoding="utf-8") as fh:
    fh.write(rendered)
os.chmod(out_path, 0o600)

b64_path = f"{out_path}.b64"
with open(b64_path, "w", encoding="utf-8") as fh:
    fh.write(base64.b64encode(rendered.encode("utf-8")).decode("ascii") + "\n")
os.chmod(b64_path, 0o600)
EOF

echo "[capiba-cloud-init] Gerado (permissão 0600):"
echo "  YAML:   $OUT_PATH"
echo "  Base64: ${OUT_PATH}.b64"
