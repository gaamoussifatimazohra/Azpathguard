data "azurerm_client_config" "current" {}

# Suffixe aléatoire : les noms de stockage et de Key Vault sont uniques mondialement
resource "random_string" "suffix" {
  length  = 6
  lower   = true
  upper   = false
  numeric = true
  special = false
}

# --- Stockage : public dans la version vulnérable, privé dans la version durcie ---
resource "azurerm_storage_account" "data" {
  name                            = "stazpg${random_string.suffix.result}"
  location                        = azurerm_resource_group.rg.location
  resource_group_name             = azurerm_resource_group.rg.name
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  min_tls_version                 = "TLS1_2"
  allow_nested_items_to_be_public = !var.hardened
}

resource "azurerm_storage_container" "sensitive" {
  name                  = "donnees-sensibles"
  storage_account_id    = azurerm_storage_account.data.id
  container_access_type = var.hardened ? "private" : "blob"
}

# --- Key Vault : lisible par l'identité de la VM app ---
resource "azurerm_key_vault" "kv" {
  name                       = "kv-azpg-${random_string.suffix.result}"
  location                   = azurerm_resource_group.rg.location
  resource_group_name        = azurerm_resource_group.rg.name
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  sku_name                   = "standard"
  soft_delete_retention_days = 7
  purge_protection_enabled   = false

  # Toi : gérer les secrets du lab
  access_policy {
    tenant_id          = data.azurerm_client_config.current.tenant_id
    object_id          = data.azurerm_client_config.current.object_id
    secret_permissions = ["Get", "List", "Set", "Delete", "Purge", "Recover"]
  }

  # L'application (identité de la VM app) : lire les secrets
  access_policy {
    tenant_id          = data.azurerm_client_config.current.tenant_id
    object_id          = azurerm_linux_virtual_machine.app.identity[0].principal_id
    secret_permissions = ["Get", "List"]
  }
}