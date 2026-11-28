"""Plan d'exemple avancé 3 : secret du Key Vault contenant la clé d'un stockage."""
import json
from pathlib import Path

from make_fixture import IN_RG, PRINCIPAL, SPECS, make_plan, ref

# On reprend du lab simple : réseau, NSG ouvert en SSH, IP publique, VM et identité
KEEP = [
    ("azurerm_resource_group", "rg"),
    ("azurerm_virtual_network", "vnet"),
    ("azurerm_subnet", "web"),
    ("azurerm_network_security_group", "nsg_web"),
    ("azurerm_subnet_network_security_group_association", "web"),
    ("azurerm_public_ip", "vm_ip"),
    ("azurerm_network_interface", "vm_nic"),
    ("azurerm_linux_virtual_machine", "vm"),
]
BASE = {(t, n): (t, n, v, e) for t, n, v, e in SPECS}
CURRENT_USER = {"object_id": {"references": ["data.azurerm_client_config.current.object_id",
                                             "data.azurerm_client_config.current"]}}

SPECS_SECRET = [BASE[key] for key in KEEP] + [
    # Stockage privé, et l'identité de la VM n'a aucun rôle dessus
    ("azurerm_storage_account", "data", {
        "name": "stazpgsecret123", "allow_nested_items_to_be_public": False}, IN_RG),
    ("azurerm_storage_container", "sensitive", {
        "name": "donnees-sensibles", "container_access_type": "private"},
     {"storage_account_name": ref("azurerm_storage_account.data", "name")}),
    # Mais l'identité de la VM peut lire le coffre...
    ("azurerm_key_vault", "kv", {"name": "kv-azpg-secret123", "sku_name": "standard"}, {
        **IN_RG, "access_policy": [{"object_id": PRINCIPAL}, CURRENT_USER]}),
    # ... et le coffre contient la clé d'accès du stockage
    ("azurerm_key_vault_secret", "storage_key", {"name": "storage-account-key"}, {
        "key_vault_id": ref("azurerm_key_vault.kv"),
        "value": {"references": ["azurerm_storage_account.data.primary_access_key",
                                 "azurerm_storage_account.data"]}}),
]


if __name__ == "__main__":
    out = Path(__file__).parent / "plan_secret.json"
    out.write_text(json.dumps(make_plan(SPECS_SECRET), indent=2), encoding="utf-8")
    print(f"Écrit : {out}")