"""Tests de la commande : codes de sortie 0 (OK), 1 (chemin bloquant), 2 (erreur)."""
from pathlib import Path

import pytest

from azpathguard.cli import main

FIXTURES = Path(__file__).parent / "fixtures"
ADVANCED = str(FIXTURES / "plan_advanced.json")
VULNERABLE = str(FIXTURES / "plan_vulnerable.json")


def test_exit_1_when_critical_path_found(capsys):
    assert main([ADVANCED]) == 1
    assert "ECHEC" in capsys.readouterr().out


def test_exit_0_when_no_path_reaches_threshold(capsys):
    # Depuis Internet, aucun actif sensible n'est joignable en 1 seul saut
    # sur le plan avancé (il faut passer par la VM web puis la VM app).
    assert main([ADVANCED, "--entry", "internet", "--max-hops", "1"]) == 0
    assert "OK" in capsys.readouterr().out

def test_internet_filter_keeps_exactly_three_paths(capsys):
    assert main([ADVANCED, "--entry", "internet"]) == 1
    out = capsys.readouterr().out
    assert "CRITICAL 3" in out


def test_all_entries_gives_more_paths_than_internet_only(capsys):
    main([ADVANCED, "--entry", "internet"])
    internet_only = capsys.readouterr().out.count("[CRITICAL")
    main([ADVANCED])
    everything = capsys.readouterr().out.count("[CRITICAL")
    assert everything > internet_only


def test_fail_on_threshold_is_respected(capsys):
    # Le plan avancé n'a que des chemins CRITICAL : le seuil CRITICAL bloque.
    assert main([ADVANCED, "--fail-on", "CRITICAL"]) == 1
    # Le lab simple contient aussi des chemins CRITICAL.
    assert main([VULNERABLE, "--fail-on", "CRITICAL"]) == 1


def test_exit_2_when_file_missing(capsys):
    assert main(["fichier_absent.json"]) == 2
    assert "Erreur" in capsys.readouterr().err


def test_exit_2_when_json_invalid(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("ceci n'est pas du JSON", encoding="utf-8")
    assert main([str(bad)]) == 2


def test_invalid_threshold_is_rejected():
    # argparse refuse une valeur hors liste et quitte avec le code 2.
    with pytest.raises(SystemExit) as e:
        main([ADVANCED, "--fail-on", "BANANE"])
    assert e.value.code == 2