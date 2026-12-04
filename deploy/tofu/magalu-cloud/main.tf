provider "mgc" {
  region = var.region
}

locals {
  create_ssh_key     = var.ssh_key_name == "" && var.ssh_public_key != ""
  effective_ssh_name = var.ssh_key_name != "" ? var.ssh_key_name : (local.create_ssh_key ? mgc_ssh_keys.capiba[0].name : "")

  env_lines = compact([
    "CAPIBA_DOMAIN=${var.domain}",
    "CAPIBA_BIND=0.0.0.0:8000",
    "CAPIBA_DB_PATH=/app/data/capiba_brasil.db",
    "CAPIBA_IDENTITY_DB_PATH=/app/data/capiba_identity.db",
    "CAPIBA_STATIC_DATA_DIR=/app/data/static",
    "CAPIBA_WEB_DIR=/app/web",
    "CAPIBA_MERKLE_ANCHOR_PATH=/app/data/merkle_anchors.jsonl",
    "RUST_LOG=info",
    "CAPIBA_SALT=${var.capiba_salt}",
    "CAPIBA_IDENTITY_PEPPER=${var.capiba_identity_pepper}",
    "CAPIBA_SIGNING_SEED=${var.capiba_signing_seed}",
    "CAPIBA_ALLOW_INSECURE_DEV_SECRETS=false",
    "CAPIBA_HSTS_ENABLED=true",
    "CAPIBA_TRUST_PROXY=true",
    "CAPIBA_MERKLE_ANCHOR_HOURS=24",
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
    var.dados_gov_api_key != "" ? "DADOS_GOV_API_KEY=${var.dados_gov_api_key}" : "",
  ])

  env_file_content = "${join("\n", local.env_lines)}\n"

  cloud_init_yaml = templatefile("${path.module}/../../vps-br/cloud-init.yaml.tpl", {
    env_file_b64       = base64encode(local.env_file_content)
    domain             = var.domain
    repo_url           = var.repo_url
    repo_branch        = var.repo_branch
    bootstrap_etl_mode = var.bootstrap_etl_mode
  })
}

resource "mgc_ssh_keys" "capiba" {
  count = local.create_ssh_key ? 1 : 0
  name  = "${var.instance_name}-key"
  key   = var.ssh_public_key
}

resource "mgc_network_security_groups" "capiba" {
  name        = "${var.instance_name}-sg"
  description = "Firewall de entrada para Capiba (${var.domain})"
}

resource "mgc_network_security_groups_rules" "allow_ssh" {
  for_each          = toset(var.ssh_allowed_cidrs)
  security_group_id = mgc_network_security_groups.capiba.id
  description       = "Permitir SSH (${each.value})"
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 22
  port_range_max    = 22
  remote_cidr_ip    = each.value
}

resource "mgc_network_security_groups_rules" "allow_http" {
  security_group_id = mgc_network_security_groups.capiba.id
  description       = "Permitir HTTP (ACME/Redirecionamento Caddy)"
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 80
  port_range_max    = 80
  remote_cidr_ip    = "0.0.0.0/0"
}

resource "mgc_network_security_groups_rules" "allow_https_tcp" {
  security_group_id = mgc_network_security_groups.capiba.id
  description       = "Permitir HTTPS TCP"
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 443
  port_range_max    = 443
  remote_cidr_ip    = "0.0.0.0/0"
}

resource "mgc_network_security_groups_rules" "allow_https_udp" {
  security_group_id = mgc_network_security_groups.capiba.id
  description       = "Permitir HTTP/3 QUIC UDP"
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "udp"
  port_range_min    = 443
  port_range_max    = 443
  remote_cidr_ip    = "0.0.0.0/0"
}

resource "mgc_virtual_machine_instances" "capiba" {
  name                 = var.instance_name
  machine_type         = var.machine_type
  image                = var.image
  ssh_key_name         = local.effective_ssh_name
  allocate_public_ipv4 = var.allocate_public_ipv4
  user_data            = base64encode(local.cloud_init_yaml)

  creation_security_groups = [
    mgc_network_security_groups.capiba.id,
  ]

  lifecycle {
    ignore_changes = [user_data]

    precondition {
      condition     = var.ssh_key_name != "" || var.ssh_public_key != ""
      error_message = "Informe ssh_key_name ou ssh_public_key para provisionar a instância."
    }
  }
}
