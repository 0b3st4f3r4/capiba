#cloud-config
package_update: true
packages:
  - ca-certificates
  - curl
  - git
  - gnupg
  - openssl
  - unzip
  - ufw
  - cron
  - zram-tools

write_files:
  - path: /etc/systemd/journald.conf.d/capiba.conf
    owner: root:root
    permissions: "0644"
    content: |
      [Journal]
      SystemMaxUse=100M
      RuntimeMaxUse=32M
      MaxRetentionSec=7day
      Compress=yes

  - path: /etc/sysctl.d/99-capiba-memory.conf
    owner: root:root
    permissions: "0644"
    content: |
      vm.swappiness=60
      vm.vfs_cache_pressure=100
      vm.dirty_background_ratio=5
      vm.dirty_ratio=10

  - path: /etc/default/zramswap
    owner: root:root
    permissions: "0644"
    content: |
      ALGO=zstd
      PERCENT=50
      PRIORITY=100

  - path: /etc/docker/daemon.json
    owner: root:root
    permissions: "0644"
    content: |
      {
        "log-driver": "json-file",
        "log-opts": {
          "max-size": "10m",
          "max-file": "3"
        },
        "live-restore": true,
        "storage-driver": "overlay2"
      }

  - path: /opt/capiba/.env
    encoding: b64
    owner: root:root
    permissions: "0600"
    content: ${env_file_b64}

  - path: /usr/local/bin/capiba-bootstrap.sh
    owner: root:root
    permissions: "0755"
    content: |
      #!/usr/bin/env bash
      set -euo pipefail

      CAPIBA_ENV="${environment}"
      DOMAIN="${domain}"
      REPO_URL="${repo_url}"
      REPO_BRANCH="${repo_branch}"
      ETL_MODE="${bootstrap_etl_mode}"
      DEFAULT_NODE_ROLE="${node_role}"
      APP_DIR="/opt/capiba"

      export DEBIAN_FRONTEND=noninteractive

      echo "[capiba-bootstrap] Aplicando otimizações de RAM/swap (sysctl + zram + journald)..."
      sysctl --system >/dev/null 2>&1 || true
      systemctl restart systemd-journald || true
      if command -v zramswap >/dev/null 2>&1 || systemctl list-unit-files | grep -q '^zramswap'; then
        if ! systemctl restart zramswap >/dev/null 2>&1; then
          sed -i 's/^ALGO=zstd/ALGO=lz4/' /etc/default/zramswap || true
          systemctl restart zramswap >/dev/null 2>&1 || true
        fi
        systemctl enable zramswap >/dev/null 2>&1 || true
      fi

      set -a
      # shellcheck disable=SC1091
      source "$APP_DIR/.env"
      set +a

      NODE_ROLE="$${CAPIBA_NODE_ROLE:-$DEFAULT_NODE_ROLE}"
      CAPIBA_IMAGE="$${CAPIBA_IMAGE:-}"
      CAPIBA_LITESTREAM_S3_BUCKET="$${CAPIBA_LITESTREAM_S3_BUCKET:-}"
      CAPIBA_LITESTREAM_S3_ENDPOINT="$${CAPIBA_LITESTREAM_S3_ENDPOINT:-}"
      CAPIBA_LITESTREAM_S3_PREFIX="$${CAPIBA_LITESTREAM_S3_PREFIX:-capiba}"
      CAPIBA_BOOTSTRAP_FORCE_ETL="$${CAPIBA_BOOTSTRAP_FORCE_ETL:-false}"
      CAPIBA_MTLS_REQUIRED="$${CAPIBA_MTLS_REQUIRED:-false}"
      CAPIBA_CADDYFILE="$${CAPIBA_CADDYFILE:-./deploy/Caddyfile}"
      CAPIBA_STATIC_GEOJSON_URL="$${CAPIBA_STATIC_GEOJSON_URL:-}"
      CAPIBA_CORPUS_BUNDLE_DIR="$${CAPIBA_CORPUS_BUNDLE_DIR:-}"

      echo "[capiba-bootstrap] Configurando firewall UFW (SSH 22, HTTP 80, HTTPS 443)..."
      ufw --force reset >/dev/null 2>&1 || true
      ufw default deny incoming
      ufw default allow outgoing
      ufw allow 22/tcp
      ufw allow 80/tcp
      ufw allow 443/tcp
      ufw allow 443/udp
      if [ "$CAPIBA_MTLS_REQUIRED" = "true" ] || [ "$CAPIBA_CADDYFILE" = "./deploy/Caddyfile.mtls" ]; then
        ufw allow 8443/tcp
      fi
      ufw --force enable

      if ! command -v docker >/dev/null 2>&1; then
        echo "[capiba-bootstrap] Instalando Docker Engine + Compose plugin..."
        install -m 0755 -d /etc/apt/keyrings
        . /etc/os-release
        DOCKER_DISTRO="$ID"
        if [ "$DOCKER_DISTRO" != "ubuntu" ] && [ "$DOCKER_DISTRO" != "debian" ]; then
          DOCKER_DISTRO="ubuntu"
        fi
        curl -fsSL "https://download.docker.com/linux/$DOCKER_DISTRO/gpg" -o /etc/apt/keyrings/docker.asc
        chmod a+r /etc/apt/keyrings/docker.asc
        echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$DOCKER_DISTRO $VERSION_CODENAME stable" \
          > /etc/apt/sources.list.d/docker.list
        apt-get update
        apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
        apt-get clean
        rm -rf /var/lib/apt/lists/*
      fi
      systemctl enable --now docker
      systemctl reload docker >/dev/null 2>&1 || systemctl restart docker

      mkdir -p "$APP_DIR"
      if [ ! -d "$APP_DIR/.git" ]; then
        echo "[capiba-bootstrap] Clonando repositório Capiba ($REPO_BRANCH)..."
        TMP_CLONE="$(mktemp -d)"
        git clone --depth 1 --branch "$REPO_BRANCH" "$REPO_URL" "$TMP_CLONE"
        cp -a "$TMP_CLONE/." "$APP_DIR/"
        rm -rf "$TMP_CLONE"
      else
        echo "[capiba-bootstrap] Atualizando repositório Capiba ($REPO_BRANCH)..."
        git -C "$APP_DIR" fetch origin "$REPO_BRANCH" --depth 1
        git -C "$APP_DIR" checkout -B "$REPO_BRANCH" "origin/$REPO_BRANCH"
      fi

      cd "$APP_DIR"
      chmod 600 "$APP_DIR/.env"

      SETUP_ARGS=(--domain "$DOMAIN")

      if [ -n "$CAPIBA_IMAGE" ]; then
        echo "[capiba-bootstrap] Baixando imagem pré-compilada: $CAPIBA_IMAGE..."
        docker compose pull capiba-api
        SETUP_ARGS+=(--skip-build)
      fi

      if [ "$ETL_MODE" = "skip" ]; then
        SETUP_ARGS+=(--skip-etl)
      elif [ "$NODE_ROLE" != "primary" ] && [ "$NODE_ROLE" != "etl_worker" ] && [ "$CAPIBA_BOOTSTRAP_FORCE_ETL" != "true" ]; then
        echo "[capiba-bootstrap] Nó '$NODE_ROLE' não executa ETL inicial completo; usando restauração S3/bundle."
        SETUP_ARGS+=(--skip-etl)
      elif [ "$ETL_MODE" = "offline" ]; then
        SETUP_ARGS+=(--offline)
      elif [ -n "$CAPIBA_LITESTREAM_S3_BUCKET" ] && [ -n "$CAPIBA_LITESTREAM_S3_ENDPOINT" ] && [ "$CAPIBA_BOOTSTRAP_FORCE_ETL" != "true" ]; then
        echo "[capiba-bootstrap] Litestream S3 nacional ativo; pulando ETL inicial para restaurar réplica existente (static-geojson.zip restaurado no entrypoint se ausente)."
        SETUP_ARGS+=(--skip-etl)
      fi

      if [ -n "$CAPIBA_CORPUS_BUNDLE_DIR" ] && [ -d "$CAPIBA_CORPUS_BUNDLE_DIR" ]; then
        echo "[capiba-bootstrap] Aplicando corpus-bundle de $CAPIBA_CORPUS_BUNDLE_DIR..."
        docker compose --profile etl run --rm -v "$CAPIBA_CORPUS_BUNDLE_DIR:/app/corpus-bundle:ro" capiba-etl \
          --apply-corpus-bundle /app/corpus-bundle \
          --db-path /app/data/capiba_brasil.db \
          --static-dir /app/data/static || \
          echo "[capiba-bootstrap] AVISO: falha ao aplicar corpus-bundle; seguindo com setup padrão."
      fi

      chmod +x \
        "$APP_DIR/deploy/vps-br/setup.sh" \
        "$APP_DIR/deploy/vps-br/swap-traffic.sh" \
        "$APP_DIR/deploy/vps-br/gen-mtls-certs.sh"
      "$APP_DIR/deploy/vps-br/setup.sh" "$${SETUP_ARGS[@]}"

      # Instala cron de ETL APENAS em prod e quando o papel do nó inclui ETL (evita duplicidade em pre-prod/réplicas)
      if [ "$CAPIBA_ENV" = "prod" ] && { [ "$NODE_ROLE" = "primary" ] || [ "$NODE_ROLE" = "etl_worker" ]; }; then
        cat > /etc/cron.d/capiba-etl <<EOF
      SHELL=/bin/bash
      PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
      30 4 * * 0 root cd $APP_DIR && docker compose --profile etl run --rm capiba-etl --sync-outcomes-all --db-path /app/data/capiba_brasil.db --static-dir /app/data/static >> /var/log/capiba-etl.log 2>&1
      0 3 * * * root cd $APP_DIR && docker compose --profile etl run --rm capiba-etl --sync-pncp --db-path /app/data/capiba_brasil.db --static-dir /app/data/static >> /var/log/capiba-etl.log 2>&1
      EOF
        chmod 0644 /etc/cron.d/capiba-etl
      else
        rm -f /etc/cron.d/capiba-etl
      fi

      cat > /etc/cron.d/capiba-maintenance <<EOF
      SHELL=/bin/bash
      PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
      15 5 * * 0 root docker image prune -af --filter "until=168h" >/dev/null 2>&1 || true
      20 5 * * 0 root docker builder prune -af --filter "until=168h" >/dev/null 2>&1 || true
      25 5 * * 0 root [ -f /var/log/capiba-etl.log ] && [ \$(stat -c %s /var/log/capiba-etl.log 2>/dev/null || echo 0) -gt 20971520 ] && tail -n 1000 /var/log/capiba-etl.log > /var/log/capiba-etl.log.tmp && mv /var/log/capiba-etl.log.tmp /var/log/capiba-etl.log || true
      EOF
      chmod 0644 /etc/cron.d/capiba-maintenance

      echo "[capiba-bootstrap] Concluído para $DOMAIN (ambiente=$CAPIBA_ENV, papel=$NODE_ROLE)."

runcmd:
  - /usr/local/bin/capiba-bootstrap.sh
