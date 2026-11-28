from pathlib import Path

from azpathguard.parser import load_plan

PLAN = Path(__file__).parent / "fixtures" / "plan_vulnerable.json"


def by_address():
    return {r.address: r for r in load_plan(PLAN)}


def test_all_resources_extracted():
    assert len(load_plan(PLAN)) == 13


def test_key_resource_types_present():
    types = {r.type for r in load_plan(PLAN)}
    assert "azurerm_network_security_group" in types
    assert "azurerm_linux_virtual_machine" in types
    assert "azurerm_key_vault" in types


def test_role_assignment_links_to_vm_and_resource_group():
    role = by_address()["azurerm_role_assignment.vm_contributor"]
    assert "azurerm_linux_virtual_machine.vm" in role.refs["principal_id"]
    assert "azurerm_resource_group.rg" in role.refs["scope"]


def test_nested_references_are_found():
    nic = by_address()["azurerm_network_interface.vm_nic"]
    assert "azurerm_subnet.web" in nic.refs["ip_configuration"]
    assert "azurerm_public_ip.vm_ip" in nic.refs["ip_configuration"]


def test_nsg_rule_values_are_kept():
    nsg = by_address()["azurerm_network_security_group.nsg_web"]
    rule = nsg.values["security_rule"][0]
    assert rule["destination_port_range"] == "22"
    assert rule["source_address_prefix"] == "*"