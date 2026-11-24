#!/usr/bin/env python3
"""
Tests pour EA6 - Vérification de l'expiration du registre des risques.
Teste que le script check_expiry.py détecte correctement les risques expirés.

Usage:
    pytest test_check_expiry.py -v
"""

import sys
from datetime import date
from pathlib import Path

# Ajouter le dossier scripts au path
sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))

from check_expiry import parse_risks_yaml, check_expiration


# --- Données de test ---

RISKS_VALID = """
- id: RISK-TEST-001
  risque: "Risque de test non expiré"
  justification: "Pour les tests"
  responsable: "Testeur"
  expiration: "2099-12-31"
"""

RISKS_EXPIRED = """
- id: RISK-TEST-002
  risque: "Risque de test expiré"
  justification: "Pour les tests"
  responsable: "Testeur"
  expiration: "2020-01-01"
"""

RISKS_MIXED = """
- id: RISK-TEST-003
  risque: "Risque valide"
  justification: "Test"
  responsable: "Testeur"
  expiration: "2099-12-31"

- id: RISK-TEST-004
  risque: "Risque expiré"
  justification: "Test"
  responsable: "Testeur"
  expiration: "2020-01-01"
"""

# --- Tests ---


def test_parse_risks_yaml():
    """Test que le parser YAML extrait correctement les risques."""
    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml",
                                     delete=False, encoding="utf-8") as f:
        f.write(RISKS_MIXED)
        f.flush()
        risks = parse_risks_yaml(f.name)
    assert len(risks) == 2
    assert risks[0]["id"] == "RISK-TEST-003"
    assert risks[1]["id"] == "RISK-TEST-004"
    assert risks[0]["responsable"] == "Testeur"


def test_no_expired_risk():
    """Test qu'un risque avec une date future n'est pas détecté comme expiré."""
    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml",
                                     delete=False, encoding="utf-8") as f:
        f.write(RISKS_VALID)
        f.flush()
        risks = parse_risks_yaml(f.name)
    expired = check_expiration(risks, today=date(2026, 11, 6))
    assert len(expired) == 0, "Un risque avec expiration 2099 ne devrait pas être expiré"


def test_expired_risk_detected():
    """Test qu'un risque avec une date passée est détecté comme expiré."""
    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml",
                                     delete=False, encoding="utf-8") as f:
        f.write(RISKS_EXPIRED)
        f.flush()
        risks = parse_risks_yaml(f.name)
    expired = check_expiration(risks, today=date(2026, 11, 6))
    assert len(expired) == 1, "Le risque expiré en 2020 devrait être détecté"
    assert expired[0]["id"] == "RISK-TEST-002"
    assert expired[0]["days_expired"] > 0


def test_mixed_risks():
    """Test avec un mélange de risques valides et expirés."""
    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml",
                                     delete=False, encoding="utf-8") as f:
        f.write(RISKS_MIXED)
        f.flush()
        risks = parse_risks_yaml(f.name)
    expired = check_expiration(risks, today=date(2026, 11, 6))
    assert len(expired) == 1
    assert expired[0]["id"] == "RISK-TEST-004"


def test_risks_file_exists():
    """Test que le fichier risks.yaml réel est lisible et contient des risques."""
    risks_path = Path(__file__).parent.parent / "risk-register" / "risks.yaml"
    assert risks_path.is_file(), "Le registre réel doit exister"
    if risks_path.exists():
        risks = parse_risks_yaml(str(risks_path))
        assert len(risks) > 0, "Le registre des risques devrait contenir au moins un risque"
        for risk in risks:
            assert "id" in risk
            assert "expiration" in risk
