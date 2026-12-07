variable "environment" {
  description = "Ambiente lógico do deploy (dev, uat, pre-prod ou prod)."
  type        = string
  default     = "dev"

  validation {
    condition     = contains(["dev", "uat", "pre-prod", "prod"], var.environment)
    error_message = "environment deve ser dev, uat, pre-prod ou prod."
  }
}

variable "enabled" {
  description = "Liga (true) ou desliga (false) o provisionamento de recursos na Magalu Cloud. Inicia desligado (0 VMs / custo zero)."
  type        = bool
  default     = false
}

variable "node_role" {
  description = "Papel cibernético do nó na federação Capiba (primary, idp, read_replica, regional_s1, partner_s1, frost_guardian ou etl_worker)."
  type        = string
  default     = "primary"

  validation {
    condition     = contains(["primary", "idp", "read_replica", "regional_s1", "partner_s1", "frost_guardian", "etl_worker"], var.node_role)
    error_message = "node_role deve ser primary, idp, read_replica, regional_s1, partner_s1, frost_guardian ou etl_worker."
  }
}

variable "node_id" {
  description = "Identificador único do nó na federação (vazio usa instance_name)."
  type        = string
  default     = ""
}

variable "trusted_idp_pubkeys" {
  description = "Chaves públicas híbridas confiáveis do IdP soberano (separadas por vírgula) para nós sem banco de identidade."
  type        = string
  default     = ""
}

variable "capiba_federation_peers" {
  description = "URLs de peers federados confiáveis (separadas por vírgula) para sincronização Merkle/custódia."
  type        = string
  default     = ""
}

variable "capiba_operator_pubkeys" {
  description = "Chaves públicas híbridas autorizadas para operadores federados (separadas por vírgula)."
  type        = string
  default     = ""
}

variable "mtls_enabled" {
  description = "Habilita terminação e autenticação mTLS sobre HTTPS na porta 8443 (deploy/Caddyfile.mtls)."
  type        = bool
  default     = false
}

variable "mtls_allowed_fingerprints" {
  description = "Lista de fingerprints SHA-256 hex (separados por vírgula) autorizados para pares mTLS."
  type        = string
  default     = ""
  sensitive   = true
}

variable "static_geojson_url" {
  description = "URL opcional do pacote static-geojson.zip para bootstrap geográfico sem ETL completo."
  type        = string
  default     = ""
}

variable "region" {
  description = "Região da Magalu Cloud onde a VM será criada (br-se1 ou br-ne1)."
  type        = string
  default     = "br-se1"

  validation {
    condition     = contains(["br-se1", "br-ne1"], var.region)
    error_message = "A região deve ser br-se1 (São Paulo) ou br-ne1 (Fortaleza)."
  }
}

variable "instance_name" {
  description = "Nome da instância virtual na Magalu Cloud (ex.: capiba-org-dev)."
  type        = string
  default     = "capiba-org-dev"

  validation {
    condition     = can(regex("^capiba-org-[a-z0-9-]+$", var.instance_name))
    error_message = "instance_name deve seguir o padrão capiba-org-<sufixo> (apenas minúsculas, dígitos e hífen)."
  }
}

variable "machine_type" {
  description = "Flavor da máquina virtual na Magalu Cloud (ex.: BV1-1-10 ou BV2-2-40)."
  type        = string
  default     = "BV1-1-10"
}

variable "image" {
  description = "Imagem base Linux da Magalu Cloud."
  type        = string
  default     = "cloud-ubuntu-24.04 LTS"
}

variable "ssh_key_name" {
  description = "Nome da chave SSH já cadastrada na Magalu Cloud (opcional se ssh_public_key for informado)."
  type        = string
  default     = ""
}

variable "ssh_public_key" {
  description = "Chave pública SSH para criar mgc_ssh_keys quando ssh_key_name estiver vazio."
  type        = string
  default     = ""
}

variable "ssh_allowed_cidrs" {
  description = "Lista de CIDRs IPv4 autorizados para acesso SSH na porta 22 (vazio = bloqueado por padrão)."
  type        = list(string)
  default     = []
}

variable "mtls_allowed_cidrs" {
  description = "Lista de CIDRs IPv4 autorizados para mTLS Federation na porta 8443 quando mtls_enabled = true."
  type        = list(string)
  default     = []
}

variable "allocate_public_ipv4" {
  description = "Aloca IPv4 público na interface primária da instância."
  type        = bool
  default     = true
}

variable "domain" {
  description = "Domínio público principal servido pelo Caddy + capiba-api."
  type        = string
  default     = "dev.capiba.org"
}

variable "low_memory_profile" {
  description = "Ativa perfil ultra-enxuto de RAM/threads/cache (recomendado para VMs de 1 GB como BV1-1-10)."
  type        = bool
  default     = true
}

variable "preprod_upstream" {
  description = "Upstream (host:porta) do ambiente pre-prod para swapping gradual no Caddy de prod."
  type        = string
  default     = ""
}

variable "canary_weight_percent" {
  description = "Percentual inteiro (0 a 100) do tráfego de prod redirecionado gradualmente para pre-prod."
  type        = number
  default     = 0

  validation {
    condition     = var.canary_weight_percent >= 0 && var.canary_weight_percent <= 100 && floor(var.canary_weight_percent) == var.canary_weight_percent
    error_message = "canary_weight_percent deve ser um número inteiro entre 0 e 100."
  }
}

variable "repo_url" {
  description = "URL do repositório Git clonado no bootstrap da VM."
  type        = string
  default     = "https://github.com/0b3st4f3r4/capiba.git"
}

variable "repo_branch" {
  description = "Branch Git utilizada no bootstrap inicial da VM."
  type        = string
  default     = "main"
}

variable "capiba_image" {
  description = "Imagem Docker pré-compilada opcional (vazio = compila na VM durante o bootstrap)."
  type        = string
  default     = ""
}

variable "bootstrap_etl_mode" {
  description = "Modo inicial do ETL no primeiro boot: brasil, offline ou skip."
  type        = string
  default     = "offline"

  validation {
    condition     = contains(["brasil", "offline", "skip"], var.bootstrap_etl_mode)
    error_message = "bootstrap_etl_mode deve ser brasil, offline ou skip."
  }
}

variable "capiba_salt" {
  description = "Segredo HMAC de pseudonimização/endereços (min. 16 chars aleatórios quando enabled = true)."
  type        = string
  default     = ""
  sensitive   = true
}

variable "capiba_identity_pepper" {
  description = "Pepper exclusivo do banco isolado de identidade (min. 16 chars aleatórios quando enabled = true e node_role for primary ou idp)."
  type        = string
  default     = ""
  sensitive   = true
}

variable "capiba_signing_seed" {
  description = "Seed determinística da chave híbrida pós-quântica (min. 16 chars aleatórios quando enabled = true)."
  type        = string
  default     = ""
  sensitive   = true
}

variable "capiba_email_from" {
  description = "Remetente padrão dos e-mails de verificação e 2FA."
  type        = string
  default     = "Capiba <noreply@capiba.org>"
}

variable "capiba_smtp_host" {
  description = "Servidor SMTP opcional para envio de códigos 2FA."
  type        = string
  default     = ""
}

variable "capiba_smtp_port" {
  description = "Porta SMTP (padrão 587)."
  type        = number
  default     = 587
}

variable "capiba_smtp_username" {
  description = "Usuário SMTP opcional."
  type        = string
  default     = ""
}

variable "capiba_smtp_password" {
  description = "Senha SMTP opcional."
  type        = string
  default     = ""
  sensitive   = true
}

variable "capiba_smtp_tls" {
  description = "Modo TLS SMTP: starttls, tls ou none."
  type        = string
  default     = "starttls"
}

variable "capiba_email_webhook_url" {
  description = "Endpoint HTTP alternativo para envio transacional de códigos 2FA."
  type        = string
  default     = ""
}

variable "capiba_email_webhook_token" {
  description = "Bearer token opcional para o webhook de e-mail."
  type        = string
  default     = ""
  sensitive   = true
}

variable "capiba_govbr_client_id" {
  description = "Client ID do Login Único gov.br (OIDC)."
  type        = string
  default     = ""
}

variable "capiba_govbr_client_secret" {
  description = "Client Secret do Login Único gov.br (OIDC)."
  type        = string
  default     = ""
  sensitive   = true
}

variable "capiba_govbr_redirect_uri" {
  description = "Redirect URI registrada no gov.br (ex.: https://capiba.org/api/auth/govbr/callback)."
  type        = string
  default     = ""
}

variable "capiba_govbr_authorize_url" {
  description = "Endpoint de autorização OIDC do gov.br."
  type        = string
  default     = "https://sso.acesso.gov.br/authorize"
}

variable "litestream_s3_bucket" {
  description = "Bucket S3 nacional para replicação contínua Litestream."
  type        = string
  default     = ""
}

variable "litestream_s3_endpoint" {
  description = "Endpoint S3 nacional (ex.: https://br-se1.magaluobjects.com)."
  type        = string
  default     = ""
}

variable "litestream_s3_region" {
  description = "Região S3 do bucket Litestream."
  type        = string
  default     = "br-se1"
}

variable "litestream_s3_prefix" {
  description = "Prefixo das chaves no bucket Litestream."
  type        = string
  default     = "capiba"
}

variable "litestream_access_key_id" {
  description = "Access Key ID do bucket S3 nacional para Litestream."
  type        = string
  default     = ""
  sensitive   = true
}

variable "litestream_secret_access_key" {
  description = "Secret Access Key do bucket S3 nacional para Litestream."
  type        = string
  default     = ""
  sensitive   = true
}

variable "litestream_age_recipient" {
  description = "Chave pública age1... para cifragem client-side dos snapshots/WAL Litestream v0.3 no S3."
  type        = string
  default     = ""
}

variable "litestream_age_identity" {
  description = "Chave privada AGE-SECRET-KEY-1... para restauração/verificação de snapshots Litestream cifrados com age."
  type        = string
  default     = ""
  sensitive   = true
}

variable "dados_gov_api_key" {
  description = "Chave opcional do Portal Brasileiro de Dados Abertos (SIPIA)."
  type        = string
  default     = ""
  sensitive   = true
}
