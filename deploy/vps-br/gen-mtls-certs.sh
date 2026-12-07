#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

OUT_DIR="./certs/mtls"
DOMAIN="capiba.org"
CA_CN="Capiba Federation Root CA"
CA_DAYS=3650
NODE_DAYS=825
FORCE=false
DRY_RUN=false
CLEAN=false
NODES=()
EXTRA_SANS=()

usage() {
    cat <<'EOF'
Uso: ./deploy/vps-br/gen-mtls-certs.sh [opções]

Gera usando OpenSSL uma Federation Root CA (ECDSA P-256) e pares certificado/chave
por nó com extendedKeyUsage = serverAuth,clientAuth e SAN DNS/IP, além do relatório
de fingerprints SHA-256 formatado para CAPIBA_MTLS_ALLOWED_FINGERPRINTS.

Opções:
  --out-dir <dir>        Diretório de saída (padrão: ./certs/mtls)
  --domain <domínio>     Domínio base da federação (padrão: capiba.org)
  --nodes <lista_csv>    Lista separada por vírgula de nós (ex.: primary,idp,replica-ne,guardian-1)
  --node <nome[@ip]>     Adiciona um nó individual (pode repetir; @ip ou :ip adiciona SAN IP)
  --san <DNS:..|IP:..>   SAN adicional incluído nos certificados gerados (pode repetir)
  --ca-days <dias>       Validade da CA raiz em dias (padrão: 3650)
  --node-days <dias>     Validade dos certificados de nó em dias (padrão: 825)
  --force                Sobrescreve CA e certificados existentes
  --clean                Remove certificados previamente gerados em --out-dir antes de gerar
  --dry-run              Exibe o plano de geração sem gravar arquivos
  -h, --help             Mostra esta ajuda
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out-dir)
            [[ $# -ge 2 ]] || { echo "Erro: --out-dir exige um diretório." >&2; exit 2; }
            OUT_DIR="$2"
            shift 2
            ;;
        --out-dir=*)
            OUT_DIR="${1#*=}"
            shift
            ;;
        --domain)
            [[ $# -ge 2 ]] || { echo "Erro: --domain exige um domínio." >&2; exit 2; }
            DOMAIN="$2"
            shift 2
            ;;
        --domain=*)
            DOMAIN="${1#*=}"
            shift
            ;;
        --nodes)
            [[ $# -ge 2 ]] || { echo "Erro: --nodes exige uma lista CSV." >&2; exit 2; }
            IFS=',' read -r -a parsed_nodes <<< "$2"
            for item in "${parsed_nodes[@]}"; do
                trimmed="${item// /}"
                [[ -n "$trimmed" ]] && NODES+=("$trimmed")
            done
            shift 2
            ;;
        --nodes=*)
            IFS=',' read -r -a parsed_nodes <<< "${1#*=}"
            for item in "${parsed_nodes[@]}"; do
                trimmed="${item// /}"
                [[ -n "$trimmed" ]] && NODES+=("$trimmed")
            done
            shift
            ;;
        --node)
            [[ $# -ge 2 ]] || { echo "Erro: --node exige um nome." >&2; exit 2; }
            NODES+=("$2")
            shift 2
            ;;
        --node=*)
            NODES+=("${1#*=}")
            shift
            ;;
        --san)
            [[ $# -ge 2 ]] || { echo "Erro: --san exige DNS:... ou IP:...." >&2; exit 2; }
            EXTRA_SANS+=("$2")
            shift 2
            ;;
        --san=*)
            EXTRA_SANS+=("${1#*=}")
            shift
            ;;
        --ca-days)
            CA_DAYS="$2"
            shift 2
            ;;
        --node-days)
            NODE_DAYS="$2"
            shift 2
            ;;
        --force)
            FORCE=true
            shift
            ;;
        --clean)
            CLEAN=true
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

if [[ ${#NODES[@]} -eq 0 ]]; then
    NODES=("primary" "idp" "replica-ne" "guardian-1")
fi

capiba_require_cmd openssl

if ! [[ "$CA_DAYS" =~ ^[0-9]+$ ]] || ! [[ "$NODE_DAYS" =~ ^[0-9]+$ ]]; then
    capiba_die 2 "--ca-days e --node-days devem ser inteiros positivos."
fi

build_san_list() {
    local node_name="$1"
    local extra_ip="$2"
    local -a entries=(
        "DNS:${node_name}"
        "DNS:${node_name}.fed.${DOMAIN}"
        "DNS:fed.${DOMAIN}"
        "DNS:${DOMAIN}"
        "DNS:capiba-api"
        "DNS:caddy"
        "DNS:localhost"
        "IP:127.0.0.1"
    )
    if [[ -n "$extra_ip" ]]; then
        if [[ "$extra_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || [[ "$extra_ip" == *:* ]]; then
            entries+=("IP:${extra_ip}")
        else
            entries+=("DNS:${extra_ip}")
        fi
    fi
    if [[ ${#EXTRA_SANS[@]} -gt 0 ]]; then
        for san in "${EXTRA_SANS[@]}"; do
            entries+=("$san")
        done
    fi
    local IFS=','
    echo "${entries[*]}"
}

echo "[capiba-mtls] Plano de geração mTLS:"
echo "  OUT_DIR:    $OUT_DIR"
echo "  DOMAIN:     $DOMAIN"
echo "  CA_CN:      $CA_CN (validade=${CA_DAYS}d)"
echo "  NODE_DAYS:  ${NODE_DAYS}d"
echo "  CLEAN:      $CLEAN | FORCE: $FORCE"
for spec in "${NODES[@]}"; do
    node_name="${spec%%[@:]*}"
    extra_addr=""
    if [[ "$spec" == *"@"* ]]; then
        extra_addr="${spec#*@}"
    elif [[ "$spec" == *":"* ]]; then
        extra_addr="${spec#*:}"
    fi
    echo "  - nó '${node_name}': SAN=$(build_san_list "$node_name" "$extra_addr")"
done

if [[ "$DRY_RUN" == true ]]; then
    echo "[capiba-mtls] --dry-run ativo: nenhum arquivo criado ou removido."
    exit 0
fi

if [[ "$CLEAN" == true ]] && [[ -d "$OUT_DIR" ]]; then
    rm -rf "$OUT_DIR"
fi

mkdir -p "$OUT_DIR/nodes"
chmod 700 "$OUT_DIR"

CA_KEY="$OUT_DIR/ca.key"
CA_CRT="$OUT_DIR/ca.crt"

if [[ "$FORCE" == true ]] || [[ ! -f "$CA_KEY" ]] || [[ ! -f "$CA_CRT" ]]; then
    TMP_CA_CNF="$(mktemp)"
    cat > "$TMP_CA_CNF" <<EOF
[ req ]
default_md         = sha256
prompt             = no
distinguished_name = dn
x509_extensions    = v3_ca

[ dn ]
CN = ${CA_CN}
O  = Capiba Federation

[ v3_ca ]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints       = critical, CA:TRUE, pathlen:0
keyUsage               = critical, keyCertSign, cRLSign
EOF

    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$CA_KEY"
    chmod 600 "$CA_KEY"
    openssl req -x509 -new -key "$CA_KEY" -sha256 -days "$CA_DAYS" \
        -config "$TMP_CA_CNF" -extensions v3_ca -out "$CA_CRT"
    chmod 644 "$CA_CRT"
    rm -f "$TMP_CA_CNF"
    echo "[capiba-mtls] Federation Root CA gerada em $CA_CRT"
else
    echo "[capiba-mtls] Reutilizando Federation Root CA existente em $CA_CRT"
fi

REPORT_TXT="$OUT_DIR/fingerprints.txt"
REPORT_ENV="$OUT_DIR/fingerprints.env"
ALLOWED_FPS=()

{
    echo "# Capiba Federation mTLS Fingerprints (SHA-256)"
    echo "# Domain: ${DOMAIN}"
    echo ""
} > "$REPORT_TXT"

for spec in "${NODES[@]}"; do
    node_name="${spec%%[@:]*}"
    extra_addr=""
    if [[ "$spec" == *"@"* ]]; then
        extra_addr="${spec#*@}"
    elif [[ "$spec" == *":"* ]]; then
        extra_addr="${spec#*:}"
    fi

    if ! [[ "$node_name" =~ ^[a-zA-Z0-9._-]+$ ]]; then
        echo "Erro: nome de nó inválido '$node_name'." >&2
        exit 2
    fi

    NODE_DIR="$OUT_DIR/nodes/$node_name"
    NODE_KEY="$NODE_DIR/node.key"
    NODE_CSR="$NODE_DIR/node.csr"
    NODE_CRT="$NODE_DIR/node.crt"
    NODE_CA="$NODE_DIR/ca.crt"
    mkdir -p "$NODE_DIR"
    cp "$CA_CRT" "$NODE_CA"
    chmod 644 "$NODE_CA"

    SAN_STR="$(build_san_list "$node_name" "$extra_addr")"

    if [[ "$FORCE" == true ]] || [[ ! -f "$NODE_KEY" ]] || [[ ! -f "$NODE_CRT" ]]; then
        TMP_NODE_CNF="$(mktemp)"
        cat > "$TMP_NODE_CNF" <<EOF
[ req ]
default_md         = sha256
prompt             = no
distinguished_name = dn
req_extensions     = v3_req

[ dn ]
CN = capiba-${node_name}
O  = Capiba Federation
OU = ${node_name}

[ v3_req ]
basicConstraints       = critical, CA:FALSE
keyUsage               = critical, digitalSignature, keyEncipherment
extendedKeyUsage       = serverAuth, clientAuth
subjectKeyIdentifier   = hash
subjectAltName         = ${SAN_STR}

[ v3_node ]
basicConstraints       = critical, CA:FALSE
keyUsage               = critical, digitalSignature, keyEncipherment
extendedKeyUsage       = serverAuth, clientAuth
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName         = ${SAN_STR}
EOF

        openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$NODE_KEY"
        chmod 600 "$NODE_KEY"
        openssl req -new -key "$NODE_KEY" -config "$TMP_NODE_CNF" -out "$NODE_CSR"
        openssl x509 -req -in "$NODE_CSR" -CA "$CA_CRT" -CAkey "$CA_KEY" \
            -CAcreateserial -out "$NODE_CRT" -days "$NODE_DAYS" -sha256 \
            -extfile "$TMP_NODE_CNF" -extensions v3_node
        chmod 644 "$NODE_CRT"
        rm -f "$NODE_CSR" "$TMP_NODE_CNF"
    fi

    FP_RAW="$(openssl x509 -in "$NODE_CRT" -noout -fingerprint -sha256)"
    FP_HEX="$(echo "${FP_RAW#*=}" | tr -d ':' | tr '[:upper:]' '[:lower:]')"
    ALLOWED_FPS+=("$FP_HEX")

    {
        echo "node=${node_name}"
        echo "  subject=CN=capiba-${node_name}, O=Capiba Federation, OU=${node_name}"
        echo "  san=${SAN_STR}"
        echo "  fingerprint_sha256=${FP_HEX}"
        echo "  mount=${NODE_DIR}:/etc/capiba/mtls:ro"
        echo ""
    } >> "$REPORT_TXT"
done

ALLOWED_CSV="$(IFS=','; echo "${ALLOWED_FPS[*]}")"
{
    echo "CAPIBA_MTLS_ALLOWED_FINGERPRINTS=${ALLOWED_CSV}"
} > "$REPORT_ENV"
chmod 600 "$REPORT_ENV"

echo "CAPIBA_MTLS_ALLOWED_FINGERPRINTS=${ALLOWED_CSV}" >> "$REPORT_TXT"

echo "[capiba-mtls] Certificados gerados com sucesso:"
cat "$REPORT_TXT"
