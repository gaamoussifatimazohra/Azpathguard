"""Plan d'exemple avancé 2 : élévation de privilèges par un rôle personnalisé."""
import json
from pathlib import Path

from make_fixture import IN_RG, PRINCIPAL, RG, SPECS, make_plan, ref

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
ROLE = "azurerm_role_definition.deploy"

SPECS_RBAC = [BASE[key] for key in KEEP] + [
    # Un rôle au nom anodin, mais qui contient roleAssignments/write
    ("azurerm_role_definition", "deploy", {
        "name": "Deployment Operator",
        "permissions": [{
            "actions": [
                "Microsoft.Resources/deployments/*",
                "Microsoft.Compute/virtualMachines/read",
                "Microsoft.Authorization/roleAssignments/write",
            ],
            "not_actions": [], "data_actions": [], "not_data_actions": [],
        }]}, {"scope": ref(RG)}),
    ("azurerm_role_assignment", "deploy_operator", {}, {
        "scope": ref(RG),
        "principal_id": PRINCIPAL,
        "role_definition_id": {"references": [f"{ROLE}.role_definition_resource_id", ROLE]},
    }),
    # Données privées : aucun accès direct, ni pour Internet ni pour l'identité
    ("azurerm_storage_account", "data", {
        "name": "stazpgrbac123", "allow_nested_items_to_be_public": False}, IN_RG),
    ("azurerm_storage_container", "sensitive", {
        "name": "donnees-sensibles", "container_access_type": "private"},
     {"storage_account_name": ref("azurerm_storage_account.data", "name")}),
    ("azurerm_key_vault", "kv", {"name": "kv-azpg-rbac123", "sku_name": "standard"}, {
        **IN_RG, "access_policy": [
            {"object_id": {"references": ["data.azurerm_client_config.current.object_id",
                                          "data.azurerm_client_config.current"]}}]}),
]


if __name__ == "__main__":
    out = Path(__file__).parent / "plan_rbac.json"
    out.write_text(json.dumps(make_plan(SPECS_RBAC), indent=2), encoding="utf-8")
    print(f"Écrit : {out}")