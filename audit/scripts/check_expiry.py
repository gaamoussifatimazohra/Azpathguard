#!/usr/bin/env python3
"""
EA6 - Vérification de l'expiration du registre des risques
===========================================================
Lit le registre des risques (risks.yaml), vérifie qu'aucun risque
n'a une date d'expiration dépassée, et renvoie un code de sortie 1
si au moins un risque est expiré.

Usage:
    python check_expiry.py [--risks-file ../risk-register/risks.yaml]

Codes de sortie:
    0 = Tous les risques sont valides (aucun expiré)
    1 = Au moins un risque est expiré
"""

import argparse
import sys
from datetime import datetime, date
from pathlib import Path


def parse_risks_yaml(yaml_path: str) -> list[dict]:
    """
    Parse un fichier YAML simple (sans dépendance externe).
    Gère le format spécifique du registre des risques.
    """
    risks = []
    current_risk = None

    with open(yaml_path, "r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, 1):
            stripped = line.strip()

            # Ignorer les commentaires et lignes vides
            if stripped.startswith("#") or not stripped:
                continue

            # Nouvel élément de risque
            if stripped.startswith("- id:"):
                if current_risk is not None:
                    risks.append(current_risk)
                current_risk = {"id": stripped.split(":", 1)[1].strip()}

            elif current_risk is not None and ":" in stripped:
                key, value = stripped.split(":", 1)
                key = key.strip()
                value = value.strip()

                # Retirer les guillemets autour de la valeur
                if value.startswith('"') and value.endswith('"'):
                    value = value[1:-1]
                elif value.startswith("'") and value.endswith("'"):
                    value = value[1:-1]

                current_risk[key] = value

    # Ne pas oublier le dernier
    if current_risk is not None:
        risks.append(current_risk)

    return risks


def check_expiration(risks: list[dict], today: date = None) -> list[dict]:
    """
    Vérifie chaque risque et retourne la liste des risques expirés.
    """
    if today is None:
        today = date.today()

    expired = []
    for risk in risks:
        exp_str = risk.get("expiration", "")
        if not exp_str:
            continue
        try:
            exp_date = datetime.strptime(exp_str, "%Y-%m-%d").date()
        except ValueError:
            print(f"  [!] Format de date invalide pour {risk.get('id', '?')}: {exp_str}")
            continue

        if exp_date < today:
            risk["days_expired"] = (today - exp_date).days
            expired.append(risk)

    return expired


def main():
    import io
    # Forcer l'encodage UTF-8 sur Windows (uniquement en exécution directe)
    if sys.platform == "win32":
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
        sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(
        description="EA6 - Vérification de l'expiration du registre des risques"
    )
    parser.add_argument(
        "--risks-file",
        default=str(Path(__file__).parent / "risks.yaml"),
        help="Chemin vers le fichier risks.yaml",
    )
    args = parser.parse_args()

    print("\n  EA6 - Vérification du registre des risques")
    print(f"  Fichier: {args.risks_file}")
    print()

    # Vérifier que le fichier existe
    if not Path(args.risks_file).exists():
        print(f"  [!] Fichier introuvable: {args.risks_file}")
        sys.exit(1)

    # Parser le registre
    risks = parse_risks_yaml(args.risks_file)
    print(f"  {len(risks)} risques enregistrés")

    # Afficher tous les risques
    print()
    for risk in risks:
        print(f"  {risk.get('id', '?')}: expire le {risk.get('expiration', 'N/A')}")

    # Vérifier les expirations
    expired = check_expiration(risks)

    print()
    if not expired:
        print("  ✅ Aucun risque expiré. Tous les risques sont valides.")
        sys.exit(0)
    else:
        print(f"  ❌ {len(expired)} risque(s) expiré(s):")
        for risk in expired:
            print(f"     - {risk['id']}: expiré depuis {risk['days_expired']} jour(s) "
                  f"(était valable jusqu'au {risk['expiration']})")
        print()
        print("  Action requise: renouveler ou clore le risque.")
        sys.exit(1)


if __name__ == "__main__":
    main()
