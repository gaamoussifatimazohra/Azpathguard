output "resource_group" {
  value = azurerm_resource_group.rg.name
}

output "web_public_ip" {
  value = azurerm_public_ip.web_ip.ip_address
}

output "key_vault_name" {
  value = azurerm_key_vault.kv.name
}

output "storage_account_name" {
  value = azurerm_storage_account.data.name
}

output "workspace_name" {
  value = azurerm_log_analytics_workspace.law.name
}