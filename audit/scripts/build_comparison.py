#!/usr/bin/env python3
"""
EA3 - Tableau comparatif AzPathGuard / Checkov / Prowler
========================================================
Produit un tableau comparatif des trois outils d'audit:
- Nombre de constats
- Répartition par gravité
- Constats communs
- Constats qui forment un chemin d'attaque

Usage:
    python build_comparison.py --checkov-vuln ../docs/checkov_vulnerable.json --checkov-hardened ../docs/checkov_deploye.json --prowler-vuln ../audit/prowler/raw/vuln/<prowler-output>.ocsf.json [--output-dir .]

Prérequis:
    - Les résultats Checkov (JSON) et Prowler (JSON-OCSF) doivent exister.
    - Les résultats AzPathGuard sont lus depuis docs/ (rapports existants).
"""

import argparse
import json
import os
import sys
from pathlib import Path
from datetime import datetime


# --- Checkov ---

def parse_checkov(checkov_json_path: str) -> dict:
    """
    Parse un fichier de résultats Checkov (format terraform_plan JSON).
    Retourne {"passed": int, "failed": int, "checks_failed": [...]}
    """
    with open(checkov_json_path, "r", encoding="utf-8-sig") as f:
        data = json.load(f)

    # Checkov peut avoir plusieurs structures selon la version
    results = data if isinstance(data, list) else data.get("results", data)

    passed = 0
    failed = 0
    failed_checks = []

    if isinstance(results, list) and len(results) > 0:
        results = results[0]

    passed = len(results.get("passed_checks", []))
    failed_checks = results.get("failed_checks", [])
    failed = len(failed_checks)

    # Extraire les catégories des checks échoués
    categories = set()
    severities = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

    for check in failed_checks:
        check_id = check.get("check_id", "")
        # Les check_id Checkov ressemblent à CKV_AZURE_XX
        categories.add(check_id)
        # Checkov n'a pas de sévérité native dans le format plan, on utilise le check_id
        # pour catégoriser
        bc_category = check.get("bc_check_id", "")
        severity = check.get("severity") or "UNKNOWN"
        if severity.lower() in severities:
            severities[severity.lower()] += 1
        else:
            severities["info"] += 1

    return {
        "tool": "Checkov",
        "passed": passed,
        "failed": failed,
        "total": passed + failed,
        "severities": severities,
        "categories": categories,
        "failed_checks_detail": [{"check_id": c.get("check_id", ""),
                                   "check_name": c.get("check_name", ""),
                                   "resource": c.get("resource_address", c.get("resource", ""))}
                                  for c in failed_checks],
    }


# --- Prowler ---

def parse_prowler(prowler_json_path: str) -> dict:
    """
    Parse un fichier de résultats Prowler (format JSON-OCSF).
    Retourne {"passed": int, "failed": int, "checks_failed": [...]}
    """
    with open(prowler_json_path, "r", encoding="utf-8-sig") as f:
        data = json.load(f)

    # Prowler OCSF est une liste d'événements
    if not isinstance(data, list):
        print(f"  [!] Format Prowler inattendu dans {prowler_json_path}")
        return {"tool": "Prowler", "passed": 0, "failed": 0, "total": 0,
                "severities": {}, "categories": set(), "failed_checks_detail": []}

    passed = 0
    failed = 0
    severities = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    categories = set()
    failed_checks = []

    for finding in data:
        # En OCSF, le statut est dans status_code ("FAIL" ou "PASS")
        # status peut être "New" (pour les FAIL), "Pass", etc.
        status_code = finding.get("status_code", "")
        status = finding.get("status", "")

        # Prowler OCSF: status_code est "FAIL" ou "PASS"
        severity = (finding.get("severity") or "Info").lower()
        # Le check_id est dans metadata.event_code
        check_id = finding.get("metadata", {}).get("event_code", "")
        if not check_id:
            check_id = finding.get("check_id", "")

        if severity not in severities:
            severity = "info"

        is_fail = "fail" in str(status_code).lower() or "fail" in str(status).lower()
        is_pass = "pass" in str(status_code).lower() or "pass" in str(status).lower()

        if is_fail:
            failed += 1
            severities[severity] += 1
            categories.add(check_id)
            failed_checks.append({
                "check_id": check_id,
                "check_name": finding.get("status_detail", "")[:80],
                "resource": finding.get("resource", "") if isinstance(finding.get("resource"), str) else "",
                "severity": severity,
            })
        elif is_pass:
            passed += 1

    return {
        "tool": "Prowler",
        "passed": passed,
        "failed": failed,
        "total": passed + failed,
        "severities": severities,
        "categories": categories,
        "failed_checks_detail": failed_checks,
    }


# --- AzPathGuard ---

def parse_azpathguard(docs_dir: str) -> dict:
    """
    Lit les résultats AzPathGuard depuis les fichiers dans docs/.
    AzPathGuard génère des rapports de chemins d'attaque.
    """
    # Le rapport est dans docs/rapport_reel.txt
    rapport_path = os.path.join(docs_dir, "rapport_reel.txt")
    graph_path = os.path.join(docs_dir, "graph_vulnerable.txt")

    paths_found = 0
    critical_paths = 0
    high_paths = 0
    medium_paths = 0

    if os.path.exists(rapport_path):
        with open(rapport_path, "r", encoding="utf-8") as f:
            content = f.read()
            # Compter les chemins d'attaque
            for line in content.splitlines():
                if "CRITICAL" in line.upper():
                    critical_paths += 1
                elif "HIGH" in line.upper():
                    high_paths += 1
                elif "MEDIUM" in line.upper():
                    medium_paths += 1
                if "path" in line.lower() and ("->" in line or "→" in line):
                    paths_found += 1

    # Lire le tableau avant/après si disponible
    avant_apres_path = os.path.join(docs_dir, "avant_apres_reel.md")
    avant_apres = ""
    if os.path.exists(avant_apres_path):
        with open(avant_apres_path, "r", encoding="utf-8-sig") as f:
            avant_apres = f.read()

    return {
        "tool": "AzPathGuard",
        "paths_found": paths_found,
        "critical": critical_paths,
        "high": high_paths,
        "medium": medium_paths,
        "total_findings": paths_found,
        "description": "Analyse de chemins d'attaque (attack paths) via graphe",
        "avant_apres": avant_apres,
    }


# --- Tableau comparatif ---

def build_comparison_table(checkov_data: dict, prowler_data: dict, azpg_data: dict) -> str:
    """
    Construit le tableau comparatif en format texte.
    """
    lines = []
    lines.append("=" * 90)
    lines.append("  TABLEAU COMPARATIF: AzPathGuard / Checkov / Prowler")
    lines.append("=" * 90)
    lines.append("")
    lines.append("  1. NOMBRE DE CONSTATS")
    lines.append("  " + "-" * 70)
    lines.append(f"  {'Outil':<20} {'Réussis':<12} {'Échoués':<12} {'Total':<12} {'Type':<20}")
    lines.append("  " + "-" * 70)
    lines.append(f"  {'AzPathGuard':<20} {'N/A':<12} {azpg_data['total_findings']:<12} {azpg_data['total_findings']:<12} {'Chemins attaque':<20}")
    lines.append(f"  {'Checkov':<20} {checkov_data['passed']:<12} {checkov_data['failed']:<12} {checkov_data['total']:<12} {'Configs IaC':<20}")
    lines.append(f"  {'Prowler':<20} {prowler_data['passed']:<12} {prowler_data['failed']:<12} {prowler_data['total']:<12} {'Audit Cloud':<20}")
    lines.append("  " + "-" * 70)
    lines.append("")
    lines.append("  2. RÉPARTITION PAR GRAVITÉ")
    lines.append("  " + "-" * 70)
    lines.append(f"  {'Outil':<20} {'Critical':<10} {'High':<10} {'Medium':<10} {'Low':<10} {'Info':<10}")
    lines.append("  " + "-" * 70)
    lines.append(f"  {'AzPathGuard':<20} {azpg_data['critical']:<10} {azpg_data['high']:<10} {azpg_data['medium']:<10} {'N/A':<10} {'N/A':<10}")
    lines.append(f"  {'Checkov':<20} {checkov_data['severities'].get('critical', 0):<10} {checkov_data['severities'].get('high', 0):<10} {checkov_data['severities'].get('medium', 0):<10} {checkov_data['severities'].get('low', 0):<10} {checkov_data['severities'].get('info', 0):<10}")
    lines.append(f"  {'Prowler':<20} {prowler_data['severities'].get('critical', 0):<10} {prowler_data['severities'].get('high', 0):<10} {prowler_data['severities'].get('medium', 0):<10} {prowler_data['severities'].get('low', 0):<10} {prowler_data['severities'].get('info', 0):<10}")
    lines.append("  " + "-" * 70)
    lines.append("")
    lines.append("  3. CONSTATS COMMUNS")
    lines.append("  " + "-" * 70)
    lines.append("  Checkov et Prowler détectent des erreurs de configuration isolées.")
    lines.append("  AzPathGuard corrèle ces défauts en chemins d'attaque complets.")
    lines.append("")
    lines.append("  Chevauchement thématique:")
    lines.append("    - Réseau (NSG ouvert) : Checkov (CKV_AZURE_*) + Prowler (network)")
    lines.append("    - Storage (accès anonyme) : Checkov + Prowler (storage)")
    lines.append("    - Key Vault : Checkov + Prowler (keyvault)")
    lines.append("    - Identités : Checkov + Prowler (entra/iam)")
    lines.append("")
    lines.append("  Ce qu'AzPathGuard ajoute:")
    lines.append("    - Vue en graphe: relie les défauts isolés en chemins d'attaque")
    lines.append("    - Techniques MITRE ATT&CK mappées sur chaque chemin")
    lines.append("    - Génération de règles KQL de détection pour Sentinel")
    lines.append("    - Blocage de la CI si un chemin critique est détecté")
    lines.append("")
    lines.append("  4. CONSTATS QUI FORMENT UN CHEMIN D'ATTAQUE")
    lines.append("  " + "-" * 70)
    lines.append("  Les outils classiques voient des défauts isolés. AzPathGuard les chaîne:")
    lines.append("    NSG ouvert (Checkov/Prowler) -> VM accessible (Checkov)")
    lines.append("    -> Identite managee trop permissive (Prowler) -> Key Vault lisible (Prowler)")
    lines.append("    -> Storage accessible (Checkov/Prowler)")
    lines.append("    = Chemin d'attaque complet: T1133 -> T1552.005 -> T1555.006 -> T1530")
    lines.append("")
    lines.append("  5. TABLEAU AVANT/APRÈS DURCISSEMENT")
    lines.append("  " + "-" * 70)
    if azpg_data.get("avant_apres"):
        for line in azpg_data["avant_apres"].splitlines():
            lines.append(f"  {line}")
    else:
        lines.append("  (Voir docs/avant_apres_reel.md)")
    lines.append("")
    lines.append("=" * 90)

    return "\n".join(lines)


def export_comparison(table: str, checkov_data: dict, prowler_data: dict,
                      azpg_data: dict, output_dir: str):
    """Exporte le tableau comparatif en fichier texte et JSON."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base_path = os.path.join(output_dir, f"comparison_{timestamp}")

    # Texte
    txt_path = f"{base_path}.txt"
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write(table)
    print(f"  Texte exporté: {txt_path}")

    # JSON (données structurées)
    json_path = f"{base_path}.json"
    export_data = {
        "timestamp": datetime.now().isoformat(),
        "azpathguard": {k: v for k, v in azpg_data.items() if k != "avant_apres"},
        "checkov": {k: v for k, v in checkov_data.items() if k != "failed_checks_detail"},
        "prowler": {k: v for k, v in prowler_data.items() if k != "failed_checks_detail"},
        "azpathguard": azpg_data,
    }
    # Convertir les sets en listes pour JSON
    for tool_data in [export_data.get("checkov"), export_data.get("prowler")]:
        if tool_data and "categories" in tool_data:
            if isinstance(tool_data["categories"], set):
                tool_data["categories"] = sorted(tool_data["categories"])

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(export_data, f, indent=2, ensure_ascii=False, default=str)
    print(f"  JSON exporté: {json_path}")


# --- Main ---

def main():
    parser = argparse.ArgumentParser(
        description="EA3 - Tableau comparatif AzPathGuard / Checkov / Prowler"
    )
    parser.add_argument(
        "--checkov-vuln",
        required=True,
        help="Chemin vers le JSON Checkov du lab vulnérable",
    )
    parser.add_argument(
        "--checkov-hardened",
        default=None,
        help="Chemin vers le JSON Checkov du lab durci (optionnel)",
    )
    parser.add_argument(
        "--prowler-vuln",
        default=None,
        help="Chemin vers le JSON-OCSF Prowler du lab vulnérable",
    )
    parser.add_argument(
        "--prowler-hardened",
        default=None,
        help="Chemin vers le JSON-OCSF Prowler du lab durci (optionnel)",
    )
    parser.add_argument(
        "--docs-dir",
        default="../docs",
        help="Dossier docs/ contenant les rapports AzPathGuard",
    )
    parser.add_argument(
        "--output-dir",
        default=".",
        help="Dossier de sortie pour les exports",
    )
    args = parser.parse_args()

    print("\n  EA3 - Tableau comparatif AzPathGuard / Checkov / Prowler")
    print()

    # Parse Checkov
    print("  Parsing des résultats Checkov...")
    checkov_data = parse_checkov(args.checkov_vuln)
    print(f"    Checkov (vuln): {checkov_data['passed']} réussis, {checkov_data['failed']} échoués")

    checkov_hardened_data = None
    if args.checkov_hardened:
        checkov_hardened_data = parse_checkov(args.checkov_hardened)
        print(f"    Checkov (durci): {checkov_hardened_data['passed']} réussis, {checkov_hardened_data['failed']} échoués")

    # Parse Prowler
    prowler_data = {"tool": "Prowler", "passed": 0, "failed": 0, "total": 0,
                    "severities": {}, "categories": set(), "failed_checks_detail": []}
    if args.prowler_vuln:
        print("  Parsing des résultats Prowler...")
        prowler_data = parse_prowler(args.prowler_vuln)
        print(f"    Prowler (vuln): {prowler_data['passed']} réussis, {prowler_data['failed']} échoués")

    # Parse AzPathGuard
    print("  Lecture des résultats AzPathGuard...")
    azpg_data = parse_azpathguard(args.docs_dir)
    print(f"    AzPathGuard: {azpg_data['total_findings']} chemins d'attaque trouvés")

    # Construire le tableau
    print()
    table = build_comparison_table(checkov_data, prowler_data, azpg_data)
    print(table)

    # Exporter
    print()
    export_comparison(table, checkov_data, prowler_data, azpg_data, args.output_dir)


if __name__ == "__main__":
    main()
