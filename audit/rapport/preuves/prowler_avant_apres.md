# Prowler: comparaison sur le même laboratoire

| État | Résultats rattachés au lab | PASS | FAIL |
|---|---:|---:|---:|
| Initial historique | 32 | 15 | 17 |
| Après durcissement | 33 | 17 | 16 |

Paires contrôle/ressource communes : 32.
Uniquement avant : 0 ; uniquement après : 1.

| Transition sur les paires communes | Nombre |
|---|---:|
| FAIL->FAIL | 15 |
| FAIL->PASS | 2 |
| PASS->PASS | 15 |

## Détail pseudonymisé

| Contrôle | Ressource | Avant | Après |
|---|---|---|---|
| keyvault_logging_enabled | resource-295e65a99a51 | PASS | PASS |
| keyvault_private_endpoints | resource-295e65a99a51 | FAIL | FAIL |
| keyvault_rbac_enabled | resource-295e65a99a51 | FAIL | FAIL |
| keyvault_recoverable | resource-295e65a99a51 | FAIL | FAIL |
| network_http_internet_access_restricted | resource-a4189182fcb8 | PASS | PASS |
| network_http_internet_access_restricted | resource-bdf00ccda3a8 | PASS | PASS |
| network_rdp_internet_access_restricted | resource-a4189182fcb8 | PASS | PASS |
| network_rdp_internet_access_restricted | resource-bdf00ccda3a8 | PASS | PASS |
| network_ssh_internet_access_restricted | resource-a4189182fcb8 | PASS | PASS |
| network_ssh_internet_access_restricted | resource-bdf00ccda3a8 | FAIL | PASS |
| network_subnet_nsg_associated | resource-a2bb7da16aed | PASS | PASS |
| network_subnet_nsg_associated | resource-38d1a74908b1 | PASS | PASS |
| network_udp_internet_access_restricted | resource-a4189182fcb8 | PASS | PASS |
| network_udp_internet_access_restricted | resource-bdf00ccda3a8 | PASS | PASS |
| network_vnet_ddos_protection_enabled | resource-165929f914d1 | FAIL | FAIL |
| storage_account_key_access_disabled | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_account_public_network_access_disabled | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_blob_public_access_level_is_disabled | resource-58d9d6c497e9 | FAIL | PASS |
| storage_blob_versioning_is_enabled | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_cross_tenant_replication_disabled | resource-58d9d6c497e9 | PASS | PASS |
| storage_default_network_access_rule_is_denied | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_default_to_entra_authorization_enabled | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_ensure_azure_services_are_trusted_to_access_is_enabled | resource-58d9d6c497e9 | PASS | PASS |
| storage_ensure_file_shares_soft_delete_is_enabled | resource-0256b8244465 | PASS | PASS |
| storage_ensure_minimum_tls_version_12 | resource-58d9d6c497e9 | PASS | PASS |
| storage_ensure_private_endpoints_in_storage_accounts | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_ensure_soft_delete_is_enabled | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_geo_redundant_enabled | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_infrastructure_encryption_is_enabled | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_key_rotation_90_days | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_secure_transfer_required_is_enabled | resource-58d9d6c497e9 | PASS | PASS |
| storage_smb_channel_encryption_with_secure_algorithm | resource-0256b8244465 | FAIL | FAIL |

Une ligne absente du second scan n’est jamais considérée comme corrigée. Vérifier les erreurs de collecte et les droits avant d’interpréter les écarts.
