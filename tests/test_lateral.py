import ipaddress
from pathlib import Path

from azpathguard.graph import build_graph, vnet_open_ports
from azpathguard.parser import load_plan
from azpathguard.paths import find_paths

PLAN = Path(__file__).parent / "fixtures" / "plan_advanced.json"
WEB = "azurerm_linux_virtual_machine.web"
APP = "azurerm_linux_virtual_machine.app"
ID_WEB = f"identity:{WEB}"
STORAGE = "azurerm_storage_account.data"
NSG_INTERNAL = "azurerm_network_security_group.nsg_internal"


def rule(access, priority, source, port):
    return {
        "name": f"{access.lower()}-{priority}", "priority": priority,
        "direction": "Inbound", "access": access, "protocol": "Tcp",
        "source_port_range": "*", "destination_port_range": port,
        "destination_port_ranges": [], "source_address_prefix": source,
        "source_address_prefixes": [], "destination_address_prefix": "*",
        "destination_address_prefixes": [],
    }


def resources_with_internal_rules(rules):
    """Charge le plan avancé en remplaçant les règles du NSG interne."""
    resources = load_plan(PLAN)
    nsg = next(r for r in resources if r.address == NSG_INTERNAL)
    nsg.values["security_rule"] = rules
    return resources


def internet_paths(paths):
    return [p for p in paths if p.entry == "internet"]


def test_lateral_edge_from_web_to_app():
    G = build_graph(load_plan(PLAN))
    edge = list(G.get_edge_data(WEB, APP).values())[0]
    assert edge["type"] == "lateral_network"
    assert edge["ports"] == [22]


def test_web_vm_identity_has_no_rights():
    G = build_graph(load_plan(PLAN))
    assert list(G.out_edges(ID_WEB)) == []


def test_six_paths_three_from_internet():
    paths = find_paths(build_graph(load_plan(PLAN)))
    assert len(paths) == 6
    assert len(internet_paths(paths)) == 3


def test_all_internet_paths_use_lateral_movement():
    found = internet_paths(find_paths(build_graph(load_plan(PLAN))))
    assert len(found) == 3
    for p in found:
        assert WEB in p.nodes and APP in p.nodes
        assert "T1021.004" in [s["technique"] for s in p.steps]


def test_no_direct_internet_path_to_data():
    found = internet_paths(find_paths(build_graph(load_plan(PLAN))))
    assert len(found) == 3
    assert all(p.hops >= 4 for p in found)


def test_full_chain_with_techniques():
    paths = internet_paths(find_paths(build_graph(load_plan(PLAN))))
    chain = [p for p in paths if p.target == STORAGE]
    assert len(chain) == 1
    assert [s["technique"] for s in chain[0].steps] == [
        "T1133", "T1021.004", "T1552.005", "T1078.004", "T1530"]


def test_internet_scores():
    paths = internet_paths(find_paths(build_graph(load_plan(PLAN))))
    assert sorted(p.score for p in paths) == [73, 74, 74]


def test_default_vnet_rule_allows_lateral_without_explicit_rule():
    # Sans aucune règle personnalisée, Azure autorise le trafic interne (AllowVnetInBound)
    G = build_graph(resources_with_internal_rules([]))
    edge = list(G.get_edge_data(WEB, APP).values())[0]
    assert edge["type"] == "lateral_network"


def test_explicit_deny_removes_internet_paths():
    before = internet_paths(find_paths(build_graph(load_plan(PLAN))))
    assert len(before) == 3                      # il y a bien des chemins avant le durcissement
    deny = rule("Deny", 90, "VirtualNetwork", "22")
    allow = rule("Allow", 100, "VirtualNetwork", "22")
    after = find_paths(build_graph(resources_with_internal_rules([deny, allow])))
    assert internet_paths(after) == []           # et plus aucun après


def test_vnet_open_ports_by_source_network():
    deny = rule("Deny", 90, "10.0.1.0/24", "22")
    from_web = [ipaddress.ip_network("10.0.1.0/24")]
    from_other = [ipaddress.ip_network("10.0.3.0/24")]
    assert vnet_open_ports([deny], from_web, [22]) == []
    assert vnet_open_ports([deny], from_other, [22]) == [22]
    assert vnet_open_ports([], from_web, [22]) == [22]