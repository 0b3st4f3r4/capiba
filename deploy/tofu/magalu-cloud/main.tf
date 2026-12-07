provider "mgc" {
  region = var.region
}

locals {
  create_ssh_key           = var.ssh_key_name == "" && var.ssh_public_key != ""
  effective_ssh_name       = var.ssh_key_name != "" ? var.ssh_key_name : (var.enabled && local.create_ssh_key ? mgc_ssh_keys.capiba[0].name : "")
  effective_node_id        = var.node_id != "" ? var.node_id : var.instance_name
  requires_identity_pepper = contains(["primary", "idp"], var.node_role)

  worker_threads       = var.low_memory_profile ? 1 : 2
  max_blocking_threads = var.low_memory_profile ? 8 : 16
  sqlite_cache_kb      = var.low_memory_profile ? 1024 : 2048
  sqlite_journal_limit = var.low_memory_profile ? 8388608 : 16777216
  api_mem_limit        = var.low_memory_profile ? "256m" : "384m"
  api_memswap_limit    = var.low_memory_profile ? "512m" : "768m"
  caddy_mem_limit      = var.low_memory_profile ? "64m" : "96m"
  caddy_memswap_limit  = var.low_memory_profile ? "128m" : "192m"
  etl_mem_limit        = var.low_memory_profile ? "512m" : "768m"
  etl_memswap_limit    = var.low_memory_profile ? "1024m" : "1536m"

  use_canary       = var.canary_weight_percent > 0 && var.canary_weight_percent < 100 && var.preprod_upstream != ""
  full_preprod     = var.canary_weight_percent == 100 && var.preprod_upstream != ""
  caddyfile_path   = var.mtls_enabled ? "./deploy/Caddyfile.mtls" : (local.use_canary ? "./deploy/Caddyfile.canary" : "./deploy/Caddyfile")
  primary_upstream = local.full_preprod ? var.preprod_upstream : "capiba-api:8000"
  prod_weight      = local.full_preprod ? 0 : (100 - var.canary_weight_percent)
  preprod_weight   = local.use_canary || local.full_preprod ? var.canary_weight_percent : 0

  env_lines = compact([
    "CAPIBA_ENV=${var.environment}",
    "CAPIBA_NODE_ROLE=${var.node_role}",
    "CAPIBA_NODE_ID=${local.effective_node_id}",
    var.trusted_idp_pubkeys != "" ? "CAPIBA_TRUSTED_IDP_PUBKEYS=${var.trusted_idp_pubkeys}" : "",
    var.capiba_federation_peers != "" ? "CAPIBA_FEDERATION_PEERS=${var.capiba_federation_peers}" : "",
    var.capiba_operator_pubkeys != "" ? "CAPIBA_OPERATOR_PUBKEYS=${var.capiba_operator_pubkeys}" : "",
    "CAPIBA_DOMAIN=${var.domain}",
    "CAPIBA_BIND=0.0.0.0:8000",
    "CAPIBA_DB_PATH=/app/data/capiba_brasil.db",
    local.requires_identity_pepper ? "CAPIBA_IDENTITY_DB_PATH=/app/data/capiba_identity.db" : "",
    "CAPIBA_STATIC_DATA_DIR=/app/data/static",
    "CAPIBA_WEB_DIR=/app/web",
    "CAPIBA_MERKLE_ANCHOR_PATH=/app/data/merkle_anchors.jsonl",
    "CAPIBA_BACKUP_DIR=/app/data/backups",
    var.static_geojson_url != "" ? "CAPIBA_STATIC_GEOJSON_URL=${var.static_geojson_url}" : "",
    "RUST_LOG=warn,capiba_api=info",
    "MALLOC_ARENA_MAX=2",
    "CAPIBA_WORKER_THREADS=${local.worker_threads}",
    "CAPIBA_MAX_BLOCKING_THREADS=${local.max_blocking_threads}",
    "CAPIBA_SQLITE_CACHE_KB=${local.sqlite_cache_kb}",
    "CAPIBA_SQLITE_MMAP_BYTES=0",
    "CAPIBA_SQLITE_WAL_AUTOCHECKPOINT=1000",
    "CAPIBA_SQLITE_JOURNAL_LIMIT_BYTES=${local.sqlite_journal_limit}",
    "CAPIBA_API_MEM_LIMIT=${local.api_mem_limit}",
    "CAPIBA_API_MEMSWAP_LIMIT=${local.api_memswap_limit}",
    "CAPIBA_CADDY_MEM_LIMIT=${local.caddy_mem_limit}",
    "CAPIBA_CADDY_MEMSWAP_LIMIT=${local.caddy_memswap_limit}",
    "CAPIBA_ETL_MEM_LIMIT=${local.etl_mem_limit}",
    "CAPIBA_ETL_MEMSWAP_LIMIT=${local.etl_memswap_limit}",
    "CAPIBA_CADDYFILE=${local.caddyfile_path}",
    "CAPIBA_PRIMARY_UPSTREAM=${local.primary_upstream}",
    "CAPIBA_PROD_WEIGHT=${local.prod_weight}",
    "CAPIBA_PREPROD_WEIGHT=${local.preprod_weight}",
    "CAPIBA_CANARY_WEIGHT_PERCENT=${var.canary_weight_percent}",
    var.preprod_upstream != "" ? "CAPIBA_PREPROD_UPSTREAM=${var.preprod_upstream}" : "",
    "CAPIBA_MTLS_REQUIRED=${var.mtls_enabled}",
    var.mtls_enabled ? "CAPIBA_MTLS_CA_CERT_PATH=/etc/capiba/mtls/ca.crt" : "",
    var.mtls_enabled ? "CAPIBA_MTLS_CLIENT_CERT_PATH=/etc/capiba/mtls/node.crt" : "",
    var.mtls_enabled ? "CAPIBA_MTLS_CLIENT_KEY_PATH=/etc/capiba/mtls/node.key" : "",
    var.mtls_allowed_fingerprints != "" ? "CAPIBA_MTLS_ALLOWED_FINGERPRINTS=${var.mtls_allowed_fingerprints}" : "",
    "CAPIBA_SALT=${var.capiba_salt}",
    local.requires_identity_pepper || var.capiba_identity_pepper != "" ? "CAPIBA_IDENTITY_PEPPER=${var.capiba_identity_pepper}" : "",
    "CAPIBA_SIGNING_SEED=${var.capiba_signing_seed}",
    "CAPIBA_ALLOW_INSECURE_DEV_SECRETS=false",
    "CAPIBA_HSTS_ENABLED=true",
    "CAPIBA_TRUST_PROXY=true",
    "CAPIBA_MERKLE_ANCHOR_HOURS=${var.environment == "prod" || var.environment == "pre-prod" ? 24 : 0}",
    "CAPIBA_EMAIL_FROM=${var.capiba_email_from}",
    var.capiba_image != "" ? "CAPIBA_IMAGE=${var.capiba_image}" : "",
    var.capiba_smtp_host != "" ? "CAPIBA_SMTP_HOST=${var.capiba_smtp_host}" : "",
    var.capiba_smtp_host != "" ? "CAPIBA_SMTP_PORT=${var.capiba_smtp_port}" : "",
    var.capiba_smtp_username != "" ? "CAPIBA_SMTP_USERNAME=${var.capiba_smtp_username}" : "",
    var.capiba_smtp_password != "" ? "CAPIBA_SMTP_PASSWORD=${var.capiba_smtp_password}" : "",
    var.capiba_smtp_host != "" ? "CAPIBA_SMTP_TLS=${var.capiba_smtp_tls}" : "",
    var.capiba_email_webhook_url != "" ? "CAPIBA_EMAIL_WEBHOOK_URL=${var.capiba_email_webhook_url}" : "",
    var.capiba_email_webhook_token != "" ? "CAPIBA_EMAIL_WEBHOOK_TOKEN=${var.capiba_email_webhook_token}" : "",
    var.capiba_govbr_client_id != "" ? "CAPIBA_GOVBR_CLIENT_ID=${var.capiba_govbr_client_id}" : "",
    var.capiba_govbr_client_secret != "" ? "CAPIBA_GOVBR_CLIENT_SECRET=${var.capiba_govbr_client_secret}" : "",
    var.capiba_govbr_redirect_uri != "" ? "CAPIBA_GOVBR_REDIRECT_URI=${var.capiba_govbr_redirect_uri}" : "",
    "CAPIBA_GOVBR_AUTHORIZE_URL=${var.capiba_govbr_authorize_url}",
    var.litestream_s3_bucket != "" ? "CAPIBA_LITESTREAM_S3_BUCKET=${var.litestream_s3_bucket}" : "",
    var.litestream_s3_endpoint != "" ? "CAPIBA_LITESTREAM_S3_ENDPOINT=${var.litestream_s3_endpoint}" : "",
    var.litestream_s3_region != "" ? "CAPIBA_LITESTREAM_S3_REGION=${var.litestream_s3_region}" : "",
    var.litestream_s3_prefix != "" ? "CAPIBA_LITESTREAM_S3_PREFIX=${var.litestream_s3_prefix}" : "",
    var.litestream_access_key_id != "" ? "LITESTREAM_ACCESS_KEY_ID=${var.litestream_access_key_id}" : "",
    var.litestream_secret_access_key != "" ? "LITESTREAM_SECRET_ACCESS_KEY=${var.litestream_secret_access_key}" : "",
    var.litestream_age_recipient != "" ? "CAPIBA_LITESTREAM_AGE_RECIPIENT=${var.litestream_age_recipient}" : "",
    var.litestream_age_identity != "" ? "CAPIBA_LITESTREAM_AGE_IDENTITY=${var.litestream_age_identity}" : "",
    var.dados_gov_api_key != "" ? "DADOS_GOV_API_KEY=${var.dados_gov_api_key}" : "",
  ])

  env_file_content = "${join("\n", local.env_lines)}\n"

  cloud_init_yaml = templatefile("${path.module}/../../vps-br/cloud-init.yaml.tpl", {
    env_file_b64       = base64encode(local.env_file_content)
    environment        = var.environment
    node_role          = var.node_role
    domain             = var.domain
    repo_url           = var.repo_url
    repo_branch        = var.repo_branch
    bootstrap_etl_mode = var.bootstrap_etl_mode
  })
}

resource "mgc_ssh_keys" "capiba" {
  count = var.enabled && local.create_ssh_key ? 1 : 0
  name  = "${var.instance_name}-key"
  key   = var.ssh_public_key
}

resource "mgc_network_security_groups" "capiba" {
  count       = var.enabled ? 1 : 0
  name        = "${var.instance_name}-sg"
  description = "Firewall de entrada para Capiba ${var.environment}/${var.node_role} (${var.domain})"
}

resource "mgc_network_security_groups_rules" "allow_ssh" {
  for_each          = var.enabled ? toset(var.ssh_allowed_cidrs) : toset([])
  security_group_id = mgc_network_security_groups.capiba[0].id
  description       = "Permitir SSH (${each.value})"
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 22
  port_range_max    = 22
  remote_cidr_ip    = each.value
}

resource "mgc_network_security_groups_rules" "allow_http" {
  count             = var.enabled ? 1 : 0
  security_group_id = mgc_network_security_groups.capiba[0].id
  description       = "Permitir HTTP (ACME/Redirecionamento Caddy)"
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 80
  port_range_max    = 80
  remote_cidr_ip    = "0.0.0.0/0"
}

resource "mgc_network_security_groups_rules" "allow_https_tcp" {
  count             = var.enabled ? 1 : 0
  security_group_id = mgc_network_security_groups.capiba[0].id
  description       = "Permitir HTTPS TCP"
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 443
  port_range_max    = 443
  remote_cidr_ip    = "0.0.0.0/0"
}

resource "mgc_network_security_groups_rules" "allow_https_udp" {
  count             = var.enabled ? 1 : 0
  security_group_id = mgc_network_security_groups.capiba[0].id
  description       = "Permitir HTTP/3 QUIC UDP"
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "udp"
  port_range_min    = 443
  port_range_max    = 443
  remote_cidr_ip    = "0.0.0.0/0"
}

resource "mgc_network_security_groups_rules" "allow_mtls_tcp" {
  for_each          = var.enabled && var.mtls_enabled ? toset(var.mtls_allowed_cidrs) : toset([])
  security_group_id = mgc_network_security_groups.capiba[0].id
  description       = "Permitir mTLS Federation HTTPS TCP (${each.value})"
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 8443
  port_range_max    = 8443
  remote_cidr_ip    = each.value
}

resource "mgc_virtual_machine_instances" "capiba" {
  count                = var.enabled ? 1 : 0
  name                 = var.instance_name
  machine_type         = var.machine_type
  image                = var.image
  ssh_key_name         = local.effective_ssh_name
  allocate_public_ipv4 = var.allocate_public_ipv4
  user_data            = base64encode(local.cloud_init_yaml)

  creation_security_groups = [
    mgc_network_security_groups.capiba[0].id,
  ]

  lifecycle {
    ignore_changes = [user_data]

    precondition {
      condition     = var.ssh_key_name != "" || var.ssh_public_key != ""
      error_message = "Informe ssh_key_name ou ssh_public_key para provisionar a instância."
    }

    precondition {
      condition     = length(var.capiba_salt) >= 16 && length(var.capiba_signing_seed) >= 16
      error_message = "capiba_salt e capiba_signing_seed devem ter pelo menos 16 caracteres quando enabled = true."
    }

    precondition {
      condition     = !local.requires_identity_pepper || length(var.capiba_identity_pepper) >= 16
      error_message = "capiba_identity_pepper deve ter pelo menos 16 caracteres quando node_role for primary ou idp e enabled = true."
    }

    precondition {
      condition     = var.canary_weight_percent == 0 || var.preprod_upstream != ""
      error_message = "canary_weight_percent > 0 exige preprod_upstream preenchido (ex.: pre-prod.capiba.org:443)."
    }

    precondition {
      condition     = !var.mtls_enabled || length(var.mtls_allowed_cidrs) > 0
      error_message = "mtls_enabled = true exige mtls_allowed_cidrs explícito (nunca 0.0.0.0/0 por padrão)."
    }
  }
}
