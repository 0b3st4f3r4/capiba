output "instance_id" {
  description = "ID da instância na Magalu Cloud."
  value       = mgc_virtual_machine_instances.capiba.id
}

output "instance_name" {
  description = "Nome da instância provisionada."
  value       = mgc_virtual_machine_instances.capiba.name
}

output "public_ipv4" {
  description = "IPv4 público alocado para a instância."
  value       = mgc_virtual_machine_instances.capiba.ipv4
}

output "private_ipv4" {
  description = "IPv4 privado na VPC."
  value       = mgc_virtual_machine_instances.capiba.local_ipv4
}

output "security_group_id" {
  description = "ID do Security Group criado para a instância."
  value       = mgc_network_security_groups.capiba.id
}

output "dns_record_hint" {
  description = "Registro DNS A recomendado para apontar o domínio para a VM."
  value       = "Aponte registro A de ${var.domain} -> ${coalesce(mgc_virtual_machine_instances.capiba.ipv4, "<pendente>")}"
}
