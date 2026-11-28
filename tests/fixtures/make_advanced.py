"""Plan d'exemple avancé : mouvement latéral entre deux sous-réseaux."""
import json
from pathlib import Path

from make_fixture import IN_RG, RG, make_plan, ref

VM_APP = "azurerm_linux_virtual_machine.app"
PRINCIPAL_APP = {"references": [f"{VM_APP}.identity[0].principal_id",
                                f"{VM_APP}.identity[0]", VM_APP]}
IN_VNET = {**IN_RG, "virtual_network_name": ref("azurerm_virtual_network.vnet", "name")}


def rule(name, priority, source, port):
    return {
        "name": name, "priority": priority, "direction": "Inbound", "access": "Allow",
        "protocol": "Tcp", "source_port_range": "*", "destination_port_range": port,
        "destination_port_ranges": [], "source_address_prefix": source,
        "source_address_prefixes": [], "destination_address_prefix": "*",
        "destination_address_prefixes": [],
    }


def vm_spec(name, nic):
    return ("azurerm_linux_virtual_machine", name, {
        "name": f"vm-{name}", "size": "Standard_B1s",
        "identity": [{"type": "SystemAssigned", "identity_ids": None}]},
        {**IN_RG, "network_interface_ids": ref(f"azurerm_network_interface.{nic}")})


SPECS = [
    ("azurerm_resource_group", "rg", {"name": "rg-azpathguard-adv"}, {}),
    ("azurerm_virtual_network", "vnet", {"name": "vnet-azpathguard"}, IN_RG),
    ("azurerm_subnet", "web", {"name": "snet-web", "address_prefixes": ["10.0.1.0/24"]}, IN_VNET),
    ("azurerm_subnet", "internal",
     {"name": "snet-internal", "address_prefixes": ["10.0.2.0/24"]}, IN_VNET),
    # Le sous-réseau web accepte le SSH depuis Internet
    ("azurerm_network_security_group", "nsg_web", {
        "name": "nsg-web", "security_rule": [rule("allow-ssh-internet", 100, "*", "22")]}, IN_RG),
    # Le sous-réseau interne accepte le SSH depuis tout le réseau virtuel
    ("azurerm_network_security_group", "nsg_internal", {
        "name": "nsg-internal",
        "security_rule": [rule("allow-ssh-vnet", 100, "VirtualNetwork", "22")]}, IN_RG),
    ("azurerm_subnet_network_security_group_association", "web", {}, {
        "subnet_id": ref("azurerm_subnet.web"),
        "network_security_group_id": ref("azurerm_network_security_group.nsg_web")}),
    ("azurerm_subnet_network_security_group_association", "internal", {}, {
        "subnet_id": ref("azurerm_subnet.internal"),
        "network_security_group_id": ref("azurerm_network_security_group.nsg_internal")}),
    # VM web : exposée sur Internet, aucun rôle
    ("azurerm_public_ip", "web_ip", {"name": "pip-vm-web", "sku": "Standard"}, IN_RG),
    ("azurerm_network_interface", "web_nic", {"name": "nic-vm-web"}, {
        **IN_RG, "ip_configuration": [{
            "subnet_id": ref("azurerm_subnet.web"),
            "public_ip_address_id": ref("azurerm_public_ip.web_ip")}]}),
    vm_spec("web", "web_nic"),
    # VM app : interne, sans IP publique, mais identité très puissante
    ("azurerm_network_interface", "app_nic", {"name": "nic-vm-app"}, {
        **IN_RG, "ip_configuration": [{"subnet_id": ref("azurerm_subnet.internal")}]}),
    vm_spec("app", "app_nic"),
    ("azurerm_role_assignment", "app_contributor", {"role_definition_name": "Contributor"},
     {"scope": ref(RG), "principal_id": PRINCIPAL_APP}),
    # Stockage privé : plus d'accès public direct
    ("azurerm_storage_account", "data", {
        "name": "stazpgadv123", "allow_nested_items_to_be_public": False}, IN_RG),
    ("azurerm_storage_container", "sensitive", {
        "name": "donnees-sensibles", "container_access_type": "private"},
     {"storage_account_name": ref("azurerm_storage_account.data", "name")}),
    ("azurerm_key_vault", "kv", {"name": "kv-azpg-adv123", "sku_name": "standard"}, {
        **IN_RG, "access_policy": [
            {"object_id": PRINCIPAL_APP},
            {"object_id": {"references": ["data.azurerm_client_config.current.object_id",
                                          "data.azurerm_client_config.current"]}}]}),
]


if __name__ == "__main__":
    out = Path(__file__).parent / "plan_advanced.json"
    out.write_text(json.dumps(make_plan(SPECS), indent=2), encoding="utf-8")
    print(f"Écrit : {out}")