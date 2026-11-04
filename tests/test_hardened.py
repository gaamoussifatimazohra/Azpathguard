"""Tests de la version durcie : le durcissement doit réellement réduire les chemins."""
from pathlib import Path

from azpathguard.cli import main
from azpathguard.compare import stats
from azpathguard.graph import build_graph
from azpathguard.parser import load_plan
from azpathguard.paths import find_paths

FIXTURES = Path(__file__).parent / "fixtures"
BEFORE = str(FIXTURES / "plan_advanced.json")
AFTER = str(FIXTURES / "plan_hardened.json")


def _paths(plan):
    return find_paths(build_graph(load_plan(plan)))


def test_baseline_has_three_internet_paths():
    assert sum(1 for p in _paths(BEFORE) if p.entry == "internet") == 3


def test_hardened_has_no_internet_path():
    assert [p for p in _paths(AFTER) if p.entry == "internet"] == []


def test_hardened_keeps_only_the_residual_identity_path():
    remaining = _paths(AFTER)
    assert len(remaining) == 1
    assert remaining[0].entry == "identity"
    assert remaining[0].target == "azurerm_key_vault.kv"


def test_hardening_reduces_every_indicator():
    before, after = stats(BEFORE), stats(AFTER)
    assert (before["Chemins au total"], after["Chemins au total"]) == (6, 1)
    assert (before["Depuis Internet"], after["Depuis Internet"]) == (3, 0)
    assert after["Actifs sensibles atteints"] < before["Actifs sensibles atteints"]


def test_ci_passes_on_hardened_plan(capsys):
    # Même commande que la CI : le plan durci doit être accepté (code 0).
    assert main([AFTER, "--fail-on", "HIGH", "--entry", "internet"]) == 0


def test_residual_risk_is_still_reported_without_internet_filter(capsys):
    # Sans le filtre, le risque résiduel (identité -> Key Vault) reste visible.
    assert main([AFTER, "--fail-on", "CRITICAL"]) == 1