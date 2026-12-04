#cloud-config
package_update: true
packages:
  - ca-certificates
  - curl
  - git
  - gnupg
  - openssl
  - ufw
  - cron

write_files:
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

      DOMAIN="${domain}"
      REPO_URL="${repo_url}"
      REPO_BRANCH="${repo_branch}"
      ETL_MODE="${bootstrap_etl_mode}"
      APP_DIR="/opt/capiba"

      export DEBIAN_FRONTEND=noninteractive

      echo "[capiba-bootstrap] Configurando firewall UFW (SSH 22, HTTP 80, HTTPS 443)..."
      ufw --force reset >/dev/null 2>&1 || true
      ufw default deny incoming
      ufw default allow outgoing
      ufw allow 22/tcp
      ufw allow 80/tcp
      ufw allow 443/tcp
      ufw allow 443/udp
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
      fi
      systemctl enable --now docker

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

      set -a
      # shellcheck disable=SC1091
      source "$APP_DIR/.env"
      set +a

      CAPIBA_IMAGE="$${CAPIBA_IMAGE:-}"
      CAPIBA_LITESTREAM_S3_BUCKET="$${CAPIBA_LITESTREAM_S3_BUCKET:-}"
      CAPIBA_LITESTREAM_S3_ENDPOINT="$${CAPIBA_LITESTREAM_S3_ENDPOINT:-}"
      CAPIBA_BOOTSTRAP_FORCE_ETL="$${CAPIBA_BOOTSTRAP_FORCE_ETL:-false}"

      SETUP_ARGS=(--domain "$DOMAIN")

      if [ -n "$CAPIBA_IMAGE" ]; then
        echo "[capiba-bootstrap] Baixando imagem pré-compilada: $CAPIBA_IMAGE..."
        docker compose pull capiba-api
        SETUP_ARGS+=(--skip-build)
      fi

      if [ "$ETL_MODE" = "skip" ]; then
        SETUP_ARGS+=(--skip-etl)
      elif [ "$ETL_MODE" = "offline" ]; then
        SETUP_ARGS+=(--offline)
      elif [ -n "$CAPIBA_LITESTREAM_S3_BUCKET" ] && [ -n "$CAPIBA_LITESTREAM_S3_ENDPOINT" ] && [ "$CAPIBA_BOOTSTRAP_FORCE_ETL" != "true" ]; then
        echo "[capiba-bootstrap] Litestream S3 nacional ativo; pulando ETL inicial para restaurar réplica existente."
        SETUP_ARGS+=(--skip-etl)
      fi

      chmod +x "$APP_DIR/deploy/vps-br/setup.sh"
      "$APP_DIR/deploy/vps-br/setup.sh" "$${SETUP_ARGS[@]}"

      cat > /etc/cron.d/capiba-etl <<EOF
      SHELL=/bin/bash
      PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
      30 4 * * 0 root cd $APP_DIR && docker compose --profile etl run --rm capiba-etl --sync-outcomes-all --db-path /app/data/capiba_brasil.db --static-dir /app/data/static >> /var/log/capiba-etl.log 2>&1
      0 3 * * * root cd $APP_DIR && docker compose --profile etl run --rm capiba-etl --sync-pncp --db-path /app/data/capiba_brasil.db --static-dir /app/data/static >> /var/log/capiba-etl.log 2>&1
      EOF
      chmod 0644 /etc/cron.d/capiba-etl

      echo "[capiba-bootstrap] Concluído para $DOMAIN."

runcmd:
  - /usr/local/bin/capiba-bootstrap.sh
