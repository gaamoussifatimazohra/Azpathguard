"""Génère un plan Terraform JSON d'exemple (même structure que terraform show -json)."""
import json
from pathlib import Path


def ref(addr, attr="id"):
    return {"references": [f"{addr}.{attr}", addr]}


RG = "azurerm_resource_group.rg"
VM = "azurerm_linux_virtual_machine.vm"
PRINCIPAL = {"references": [f"{VM}.identity[0].principal_id", f"{VM}.identity[0]", VM]}
IN_RG = {"resource_group_name": ref(RG, "name")}

SPECS = [
    ("azurerm_resource_group", "rg", {"name": "rg-azpathguard-vuln"}, {}),
    ("azurerm_virtual_network", "vnet", {"name": "vnet-azpathguard"}, IN_RG),
    ("azurerm_subnet", "web", {"name": "snet-web", "address_prefixes": ["10.0.1.0/24"]},
     {**IN_RG, "virtual_network_name": ref("azurerm_virtual_network.vnet", "name")}),
    ("azurerm_network_security_group", "nsg_web", {
        "name": "nsg-web",
        "security_rule": [{
            "name": "allow-ssh-internet", "priority": 100, "direction": "Inbound",
            "access": "Allow", "protocol": "Tcp", "source_port_range": "*",
            "destination_port_range": "22", "destination_port_ranges": [],
            "source_address_prefix": "*", "source_address_prefixes": [],
            "destination_address_prefix": "*", "destination_address_prefixes": [],
        }]}, IN_RG),
    ("azurerm_subnet_network_security_group_association", "web", {}, {
        "subnet_id": ref("azurerm_subnet.web"),
        "network_security_group_id": ref("azurerm_network_security_group.nsg_web")}),
    ("azurerm_public_ip", "vm_ip", {"name": "pip-vm-web", "sku": "Standard"}, IN_RG),
    ("azurerm_network_interface", "vm_nic", {"name": "nic-vm-web"}, {
        **IN_RG,
        "ip_configuration": [{
            "subnet_id": ref("azurerm_subnet.web"),
            "public_ip_address_id": ref("azurerm_public_ip.vm_ip")}]}),
    ("azurerm_linux_virtual_machine", "vm", {
        "name": "vm-web", "size": "Standard_B1s",
        "identity": [{"type": "SystemAssigned", "identity_ids": None}]},
     {**IN_RG, "network_interface_ids": ref("azurerm_network_interface.vm_nic")}),
    ("azurerm_role_assignment", "vm_contributor", {"role_definition_name": "Contributor"},
     {"scope": ref(RG), "principal_id": PRINCIPAL}),
    ("azurerm_storage_account", "data", {
        "name": "stazpgabc123", "allow_nested_items_to_be_public": True}, IN_RG),
    ("azurerm_storage_container", "sensitive", {
        "name": "donnees-sensibles", "container_access_type": "blob"},
     {"storage_account_name": ref("azurerm_storage_account.data", "name")}),
    ("azurerm_key_vault", "kv", {"name": "kv-azpg-abc123", "sku_name": "standard"}, {
        **IN_RG,
        "access_policy": [
            {"object_id": PRINCIPAL},
            {"object_id": {"references": ["data.azurerm_client_config.current.object_id",
                                          "data.azurerm_client_config.current"]}}]}),
    ("azurerm_key_vault_secret", "db_password", {"name": "db-password"},
     {"key_vault_id": ref("azurerm_key_vault.kv")}),
]


def make_plan(specs):
    planned, config = [], []
    for rtype, name, values, exprs in specs:
        base = {"address": f"{rtype}.{name}", "mode": "managed", "type": rtype, "name": name}
        planned.append({**base, "values": values})
        config.append({**base, "expressions": exprs})
    return {
        "format_version": "1.2",
        "planned_values": {"root_module": {"resources": planned}},
        "configuration": {"root_module": {"resources": config}},
    }


if __name__ == "__main__":
    out = Path(__file__).parent / "plan_vulnerable.json"
    out.write_text(json.dumps(make_plan(SPECS), indent=2), encoding="utf-8")
    print(f"Écrit : {out}")