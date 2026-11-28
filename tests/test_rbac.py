from pathlib import Path

from azpathguard.graph import build_graph
from azpathguard.parser import Resource, load_plan
from azpathguard.paths import find_paths
from azpathguard.roles import (can_write_role_assignments, custom_role_can_assign,
                               custom_role_is_broad)

PLAN = Path(__file__).parent / "fixtures" / "plan_rbac.json"
VM = "azurerm_linux_virtual_machine.vm"
IDENTITY = f"identity:{VM}"
RG = "azurerm_resource_group.rg"
STORAGE = "azurerm_storage_account.data"
KEYVAULT = "azurerm_key_vault.kv"
ROLE = "azurerm_role_definition.deploy"

ORIGINAL_ACTIONS = [
    "Microsoft.Resources/deployments/*",
    "Microsoft.Compute/virtualMachines/read",
    "Microsoft.Authorization/roleAssignments/write",
]


def block(actions, not_actions=None):
    return {"actions": actions, "not_actions": not_actions or [],
            "data_actions": [], "not_data_actions": []}


def paths_with_permissions(permissions):
    """Recharge le plan en remplaçant les permissions du rôle personnalisé."""
    resources = load_plan(PLAN)
    role = next(r for r in resources if r.address == ROLE)
    role.values["permissions"] = permissions
    return find_paths(build_graph(resources))


def internet_paths(paths):
    return [p for p in paths if p.entry == "internet"]


def techniques(path):
    return [step["technique"] for step in path.steps]


def test_custom_role_becomes_can_assign_edge():
    G = build_graph(load_plan(PLAN))
    edge = list(G.get_edge_data(IDENTITY, RG).values())[0]
    assert edge["type"] == "can_assign_roles"
    assert edge["role"] == "Deployment Operator"


def test_vm_identity_has_no_direct_access_to_data():
    G = build_graph(load_plan(PLAN))
    assert {v for _, v in G.out_edges(IDENTITY)} == {RG}


def test_four_paths_two_from_internet():
    paths = find_paths(build_graph(load_plan(PLAN)))
    assert len(paths) == 4
    assert len(internet_paths(paths)) == 2


def test_chain_to_storage_with_techniques():
    paths = internet_paths(find_paths(build_graph(load_plan(PLAN))))
    chain = [p for p in paths if p.target == STORAGE]
    assert len(chain) == 1
    assert techniques(chain[0]) == ["T1133", "T1552.005", "T1098.003", "T1530"]
    assert chain[0].score == 88 and chain[0].level == "CRITICAL"


def test_chain_to_keyvault_with_techniques():
    paths = internet_paths(find_paths(build_graph(load_plan(PLAN))))
    chain = [p for p in paths if p.target == KEYVAULT]
    assert len(chain) == 1
    assert techniques(chain[0]) == ["T1133", "T1552.005", "T1098.003", "T1555.006"]


def test_all_scores():
    paths = find_paths(build_graph(load_plan(PLAN)))
    assert sorted(p.score for p in paths) == [81, 81, 88, 88]


def test_removing_dangerous_permission_removes_all_paths():
    before = paths_with_permissions([block(ORIGINAL_ACTIONS)])
    assert len(internet_paths(before)) == 2          # des chemins existent avant
    safe = [block(ORIGINAL_ACTIONS[:2])]             # on retire roleAssignments/write
    assert paths_with_permissions(safe) == []        # et aucun après, même depuis l'identité


def test_not_actions_cancels_escalation():
    excluded = [block(ORIGINAL_ACTIONS, ["Microsoft.Authorization/*/write"])]
    assert paths_with_permissions(excluded) == []


def test_authorization_wildcard_is_dangerous():
    paths = paths_with_permissions([block(["Microsoft.Authorization/*"])])
    assert len(internet_paths(paths)) == 2


def test_broad_role_without_authorization_write_is_less_severe():
    broad = [block(["*"], ["Microsoft.Authorization/*/write"])]
    found = internet_paths(paths_with_permissions(broad))
    assert len(found) == 2
    assert sorted(p.score for p in found) == [63, 63]
    assert all(p.level == "HIGH" for p in found)
    assert all("T1098.003" not in techniques(p) for p in found)


def test_can_write_role_assignments_patterns():
    assert can_write_role_assignments(["Microsoft.Authorization/roleAssignments/write"], [])
    assert can_write_role_assignments(["microsoft.authorization/roleassignments/WRITE"], [])
    assert can_write_role_assignments(["Microsoft.Authorization/*/write"], [])
    assert can_write_role_assignments(["*"], [])
    assert not can_write_role_assignments(["Microsoft.Authorization/*/read"], [])
    assert not can_write_role_assignments(["Microsoft.Storage/*"], [])
    assert not can_write_role_assignments(["*"], ["Microsoft.Authorization/*/Write"])
    assert not can_write_role_assignments(None, None)


def test_one_permission_block_is_enough():
    role = Resource(address="x", type="azurerm_role_definition", name="x", values={
        "permissions": [
            block(["*"], ["Microsoft.Authorization/*/write"]),
            block(["Microsoft.Authorization/roleAssignments/write"]),
        ]})
    assert custom_role_can_assign(role)


def test_is_broad_detects_star_action():
    broad = Resource("x", "azurerm_role_definition", "x", {"permissions": [block(["*"])]})
    narrow = Resource("y", "azurerm_role_definition", "y", {"permissions": [block(["a/b/c"])]})
    assert custom_role_is_broad(broad)
    assert not custom_role_is_broad(narrow)