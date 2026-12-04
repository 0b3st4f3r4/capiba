output "environment" {
  description = "Ambiente lógico selecionado (dev, uat, pre-prod ou prod)."
  value       = var.environment
}

output "node_role" {
  description = "Papel cibernético configurado para o nó."
  value       = var.node_role
}

output "node_id" {
  description = "Identificador lógico do nó na federação."
  value       = local.effective_node_id
}

output "mtls_enabled" {
  description = "Indica se mTLS sobre HTTPS na porta 8443 está habilitado."
  value       = var.mtls_enabled
}

output "enabled" {
  description = "Indica se o ambiente está ligado (true) ou desligado (false)."
  value       = var.enabled
}

output "status" {
  description = "Estado operacional resumido do ambiente (active ou disabled)."
  value       = var.enabled ? "active" : "disabled"
}

output "canary_weight_percent" {
  description = "Percentual de tráfego direcionado ao pre-prod (0 a 100)."
  value       = var.canary_weight_percent
}

output "instance_id" {
  description = "ID da instância na Magalu Cloud (null quando desligado)."
  value       = try(mgc_virtual_machine_instances.capiba[0].id, null)
}

output "instance_name" {
  description = "Nome da instância provisionada (null quando desligado)."
  value       = try(mgc_virtual_machine_instances.capiba[0].name, null)
}

output "public_ipv4" {
  description = "IPv4 público alocado para a instância (null quando desligado)."
  value       = try(mgc_virtual_machine_instances.capiba[0].ipv4, null)
}

output "private_ipv4" {
  description = "IPv4 privado na VPC (null quando desligado)."
  value       = try(mgc_virtual_machine_instances.capiba[0].local_ipv4, null)
}

output "security_group_id" {
  description = "ID do Security Group criado para a instância (null quando desligado)."
  value       = try(mgc_network_security_groups.capiba[0].id, null)
}

output "dns_record_hint" {
  description = "Registro DNS A recomendado para apontar o domínio para a VM."
  value       = var.enabled ? "Aponte registro A de ${var.domain} -> ${try(coalesce(mgc_virtual_machine_instances.capiba[0].ipv4, "<pendente>"), "<pendente>")}" : "Ambiente ${var.environment} (${var.node_role}) desligado (enabled = false, 0 VMs / custo zero)."
}
