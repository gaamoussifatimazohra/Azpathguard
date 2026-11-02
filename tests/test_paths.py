from pathlib import Path

from azpathguard.graph import build_graph
from azpathguard.parser import load_plan
from azpathguard.paths import compute_score, find_paths, level_of

PLAN = Path(__file__).parent / "fixtures" / "plan_vulnerable.json"
VM = "azurerm_linux_virtual_machine.vm"


def paths():
    return find_paths(build_graph(load_plan(PLAN)))


def techniques(path):
    return [step["technique"] for step in path.steps]


def test_seven_paths_found():
    assert len(paths()) == 7


def test_at_least_three_distinct_internet_paths():
    internet = {tuple(p.nodes) for p in paths() if p.entry == "internet"}
    assert len(internet) >= 3


def test_direct_public_storage_path():
    direct = [p for p in paths() if p.entry == "internet" and p.hops == 1]
    assert len(direct) == 1
    assert direct[0].target == "azurerm_storage_account.data"
    assert direct[0].score == 80 and direct[0].level == "CRITICAL"
    assert techniques(direct[0]) == ["T1530"]


def test_vm_identity_keyvault_path():
    kv = [p for p in paths()
          if p.entry == "internet" and p.hops == 3
          and p.target == "azurerm_key_vault.kv"]
    assert len(kv) == 1
    assert techniques(kv[0]) == ["T1133", "T1552.005", "T1555.006"]


def test_full_chain_to_storage():
    chain = [p for p in paths()
             if p.entry == "internet" and p.hops == 4
             and p.target == "azurerm_storage_account.data"]
    assert len(chain) == 1
    assert techniques(chain[0]) == ["T1133", "T1552.005", "T1078.004", "T1530"]
    assert chain[0].privilege == 8


def test_paths_are_ranked_by_score():
    scores = [p.score for p in paths()]
    assert scores == sorted(scores, reverse=True)


def test_score_and_level():
    assert compute_score("internet", 1, 6) == 80
    assert level_of(80) == "CRITICAL"
    assert level_of(50) == "HIGH"
    assert level_of(45) == "MEDIUM"
    assert level_of(29) == "LOW"


def test_closing_ssh_removes_vm_paths_from_internet():
    resources = load_plan(PLAN)
    nsg = next(r for r in resources if r.type == "azurerm_network_security_group")
    nsg.values["security_rule"] = []          # on supprime la règle qui ouvre le port 22
    result = find_paths(build_graph(resources))
    internet = [p for p in result if p.entry == "internet"]
    assert len(internet) == 1                  # seul le stockage public reste
    assert all(VM not in p.nodes for p in internet)