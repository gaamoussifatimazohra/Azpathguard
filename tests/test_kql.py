"""Tests du générateur de règles KQL : noms réels, fichiers produits, Terraform cohérent."""
from pathlib import Path

from azpathguard.kql import generate

FIXTURES = Path(__file__).parent / "fixtures"
ADVANCED = str(FIXTURES / "plan_advanced.json")
HARDENED = str(FIXTURES / "plan_hardened.json")


def _read(path):
    return path.read_text(encoding="utf-8")


def test_advanced_plan_generates_six_rules(tmp_path):
    produced = generate(ADVANCED, tmp_path)
    assert {r.technique for r, _, _ in produced} == {
        "T1133", "T1021.004", "T1552.005", "T1078.004", "T1555.006", "T1530"}


def test_all_option_generates_the_seven_rules(tmp_path):
    produced = generate(ADVANCED, tmp_path, include_all=True)
    assert len(produced) == 7
    assert "T1098.003" in {r.technique for r, _, _ in produced}


def test_queries_contain_the_real_azure_names(tmp_path):
    generate(ADVANCED, tmp_path)
    kql = tmp_path / "kql"
    assert "kv-azpg-adv123" in _read(kql / "T1555_006.kql")
    assert "stazpgadv123" in _read(kql / "T1530.kql")
    assert "rg-azpathguard-adv" in _read(kql / "T1133.kql")
    assert "vm-app" in _read(kql / "T1552_005.kql")


def test_ssh_rule_uses_source_subnet_and_target_vm(tmp_path):
    generate(ADVANCED, tmp_path)
    text = _read(tmp_path / "kql" / "T1021_004.kql")
    assert "10.0.1.0/24" in text      # sous-réseau de la VM web (source du rebond)
    assert "vm-app" in text           # VM interne ciblée


def test_ports_come_from_the_path(tmp_path):
    generate(ADVANCED, tmp_path)
    assert "(22|" in _read(tmp_path / "kql" / "T1133.kql")


def test_no_unfilled_placeholder_when_plan_has_the_technique(tmp_path):
    generate(ADVANCED, tmp_path)
    for f in (tmp_path / "kql").glob("*.kql"):
        text = _read(f)
        assert "<<" not in text and "<A_REMPLACER>" not in text, f.name


def test_terraform_has_one_resource_per_rule_and_balanced_heredocs(tmp_path):
    produced = generate(ADVANCED, tmp_path)
    tf = _read(tmp_path / "sentinel_rules.tf")
    assert tf.count("azurerm_sentinel_alert_rule_scheduled") == len(produced)
    assert tf.count('variable "workspace_id"') == 1
    assert tf.count("<<-EOT") == tf.count("\n  EOT") == len(produced)


def test_index_lists_every_rule(tmp_path):
    produced = generate(ADVANCED, tmp_path)
    index = _read(tmp_path / "INDEX.md")
    for rule, _, _ in produced:
        assert rule.technique in index


def test_hardened_plan_only_needs_the_residual_rule(tmp_path):
    produced = generate(HARDENED, tmp_path)
    assert [r.technique for r, _, _ in produced] == ["T1555.006"]