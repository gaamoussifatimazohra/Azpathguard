from pathlib import Path

from azpathguard.graph import build_graph, internet_open_ports
from azpathguard.parser import load_plan

PLAN = Path(__file__).parent / "fixtures" / "plan_vulnerable.json"
VM = "azurerm_linux_virtual_machine.vm"
IDENTITY = f"identity:{VM}"
RG = "azurerm_resource_group.rg"


def graph():
    return build_graph(load_plan(PLAN))


def edges_between(G, u, v):
    """Liste des arêtes (avec leurs attributs) entre deux nœuds."""
    return list((G.get_edge_data(u, v) or {}).values())


def test_ssh_exposed_from_internet():
    edge = edges_between(graph(), "internet", VM)[0]
    assert edge["type"] == "exposes"
    assert 22 in edge["ports"]


def test_vm_identity_has_contributor_on_resource_group():
    G = graph()
    assert edges_between(G, VM, IDENTITY)[0]["type"] == "has_identity"
    role_edge = edges_between(G, IDENTITY, RG)[0]
    assert role_edge["type"] == "has_role"
    assert role_edge["role"] == "Contributor"


def test_identity_can_read_keyvault_secrets():
    edge = edges_between(graph(), IDENTITY, "azurerm_key_vault.kv")[0]
    assert edge["type"] == "can_read_secrets"


def test_storage_is_public():
    edge = edges_between(graph(), "internet", "azurerm_storage_account.data")[0]
    assert edge["type"] == "public_access"


def test_sensitive_assets_are_marked():
    G = graph()
    sensitive = {n for n, d in G.nodes(data=True) if d.get("sensitive")}
    assert sensitive == {"azurerm_storage_account.data", "azurerm_key_vault.kv"}


def test_graph_size_requirements_ef2():
    G = graph()
    assert len({d["type"] for _, d in G.nodes(data=True)}) >= 6
    assert len({d["type"] for _, _, d in G.edges(data=True)}) >= 5


def test_deny_rule_with_better_priority_wins():
    rules = [
        {"direction": "Inbound", "access": "Deny", "priority": 90,
         "source_address_prefix": "*", "destination_port_range": "22"},
        {"direction": "Inbound", "access": "Allow", "priority": 100,
         "source_address_prefix": "*", "destination_port_range": "22"},
    ]
    assert internet_open_ports(rules) == []


def test_port_range_and_private_source():
    rules = [
        {"direction": "Inbound", "access": "Allow", "priority": 100,
         "source_address_prefix": "10.0.0.0/16", "destination_port_range": "22"},
        {"direction": "Inbound", "access": "Allow", "priority": 110,
         "source_address_prefix": "Internet", "destination_port_range": "3380-3390"},
    ]
    assert internet_open_ports(rules) == [3389]