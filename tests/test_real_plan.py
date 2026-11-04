"""Régressions révélées par un vrai plan Azure : ressources avec count et storage_account_id."""
import copy

from azpathguard.graph import INTERNET, build_graph
from azpathguard.parser import parse_plan

VM = "azurerm_linux_virtual_machine.app"


def _res(rtype, name, values, address=None, **extra):
    return {"address": address or f"{rtype}.{name}", "mode": "managed",
            "type": rtype, "name": name, "values": values, **extra}


def _plan(storage_attr="storage_account_id"):
    resources = [
        _res("azurerm_resource_group", "rg", {"name": "rg-test"}),
        _res("azurerm_linux_virtual_machine", "app",
             {"name": "vm-app", "identity": [{"type": "SystemAssigned"}]}),
        # Avec count, planned_values ajoute [0] à l'adresse
        _res("azurerm_role_assignment", "app_contributor",
             {"role_definition_name": "Contributor"},
             address="azurerm_role_assignment.app_contributor[0]", index=0),
        _res("azurerm_storage_account", "data",
             {"name": "stdata", "allow_nested_items_to_be_public": True}),
        _res("azurerm_storage_container", "sensitive",
             {"name": "c", "container_access_type": "blob"}),
    ]
    config = [
        # Dans configuration, la même ressource n'a PAS de [0]
        {"address": "azurerm_role_assignment.app_contributor", "expressions": {
            "scope": {"references": ["azurerm_resource_group.rg.id",
                                     "azurerm_resource_group.rg"]},
            "principal_id": {"references": [f"{VM}.identity[0].principal_id",
                                            f"{VM}.identity[0]", f"{VM}.identity", VM]}}},
        {"address": "azurerm_storage_container.sensitive", "expressions": {
            storage_attr: {"references": ["azurerm_storage_account.data.id",
                                          "azurerm_storage_account.data"]}}},
    ]
    return {"planned_values": {"root_module": {"resources": resources}},
            "configuration": {"root_module": {"resources": config}}}


def _edges(G, edge_type):
    return [(u, v) for u, v, d in G.edges(data=True) if d["type"] == edge_type]


def test_references_found_for_resource_with_count():
    resources = parse_plan(_plan())
    role = next(r for r in resources if r.type == "azurerm_role_assignment")
    assert role.address.endswith("[0]")
    assert role.refs["scope"] == ["azurerm_resource_group.rg"]
    assert VM in role.refs["principal_id"]


def test_role_assignment_with_count_creates_has_role_edge():
    G = build_graph(parse_plan(_plan()))
    assert (f"identity:{VM}", "azurerm_resource_group.rg") in _edges(G, "has_role")


def test_public_storage_found_with_storage_account_id():
    G = build_graph(parse_plan(_plan("storage_account_id")))
    assert (INTERNET, "azurerm_storage_account.data") in _edges(G, "public_access")


def test_public_storage_still_found_with_storage_account_name():
    G = build_graph(parse_plan(copy.deepcopy(_plan("storage_account_name"))))
    assert (INTERNET, "azurerm_storage_account.data") in _edges(G, "public_access")