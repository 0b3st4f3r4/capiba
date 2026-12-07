#!/usr/bin/env bash
# Shared DRY helpers for Capiba VPS deploy/ops scripts (`deploy/vps-br/*.sh`).

capiba_log() {
    local prefix="${1:-capiba-vps}"
    shift
    echo "[$prefix] $*"
}

capiba_warn() {
    local prefix="${1:-capiba-vps}"
    shift
    echo "[$prefix][aviso] $*" >&2
}

capiba_die() {
    local code=1
    if [[ "${1:-}" =~ ^[0-9]+$ ]]; then
        code="$1"
        shift
    fi
    echo "Erro: $*" >&2
    exit "$code"
}

capiba_require_cmd() {
    local cmd
    for cmd in "$@"; do
        command -v "$cmd" >/dev/null 2>&1 || capiba_die 1 "comando obrigatório '$cmd' não encontrado no PATH."
    done
}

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
