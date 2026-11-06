#!/usr/bin/env python3
"""
EA5 - Traçabilité du lab Azure
==============================
Extrait du journal d'activité Azure la traçabilité du lab : qui a créé ou
modifié quoi, et quand. Les résultats sont filtrés sur le groupe de
ressources du lab AzPathGuard.

Usage:
    python activity_log.py --resource-group rg-azpathguard-lab [--hours 48] [--output-dir .]

Prérequis:
    - Azure CLI connecté (az login)
    - Accès en lecture seule au journal d'activité Azure
"""

import argparse
import csv
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta


def get_activity_log(resource_group: str, hours: int = 48) -> list[dict]:
    """
    Récupère le journal d'activité Azure filtré sur le groupe de ressources.
    Retourne une liste d'événements normalisés.
    """
    # Calculer la fenêtre temporelle
    from datetime import timezone
    end_time = datetime.now(timezone.utc).replace(tzinfo=None)
    start_time = end_time - timedelta(hours=hours)
    start_str = start_time.strftime("%Y-%m-%dT%H:%M:%SZ")
    end_str = end_time.strftime("%Y-%m-%dT%H:%M:%SZ")

    cmd = [
        "az", "monitor", "activity-log", "list",
        "--resource-group", resource_group,
        "--start-time", start_str,
        "--end-time", end_str,
        "-o", "json",
    ]

    print(f"  Récupération du journal d'activité (dernières {hours}h)...")
    print(f"  Groupe de ressources: {resource_group}")
    print(f"  Fenetre: {start_str} -> {end_str}")
    print()

    result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                           shell=True)
    if result.returncode != 0:
        print(f"  [!] Erreur: {result.stderr.strip()}")
        sys.exit(1)

    try:
        events = json.loads(result.stdout)
    except json.JSONDecodeError:
        print("  [!] Erreur: impossible de parser la sortie JSON")
        sys.exit(1)

    return events


def normalize_events(events: list[dict]) -> list[dict]:
    """
    Normalise les événements du journal d'activité en entrées lisibles.
    Garde: timestamp, caller, operation, resource, status, resourceGroup.
    """
    normalized = []
    for event in events:
        entry = {
            "timestamp": event.get("eventTimestamp", ""),
            "caller": event.get("caller", ""),
            "operationName": event.get("operationName", {}).get("localizedValue",
                            event.get("operationName", {}).get("value", "")),
            "resourceGroup": event.get("resourceGroup", ""),
            "resourceId": event.get("resourceId", ""),
            "status": event.get("status", {}).get("localizedValue",
                        event.get("status", {}).get("value", "")),
            "category": event.get("category", {}).get("localizedValue",
                        event.get("category", {}).get("value", "")),
            "level": event.get("level", ""),
            "submissionTimestamp": event.get("submissionTimestamp", ""),
        }
        normalized.append(entry)

    # Trier par timestamp décroissant (plus récent d'abord)
    normalized.sort(key=lambda x: x["timestamp"], reverse=True)
    return normalized


def print_traceability_table(events: list[dict], limit: int = 30):
    """Affiche le tableau de traçabilité."""
    print("\n" + "=" * 100)
    print("  TABLEAU DE TRAÇABILITÉ DU LAB AZPATHGUARD")
    print("=" * 100)

    if not events:
        print("  Aucun événement trouvé dans la fenêtre temporelle.")
        print("=" * 100 + "\n")
        return

    print(f"  {'Timestamp':<25} {'Caller':<30} {'Opération':<35} {'Statut':<10}")
    print("-" * 100)
    for e in events[:limit]:
        # Tronquer les valeurs longues
        ts = e["timestamp"][:19].replace("T", " ") if e["timestamp"] else ""
        caller = (e["caller"][:28] + "..") if len(e["caller"]) > 30 else e["caller"]
        op = (e["operationName"][:33] + "..") if len(e["operationName"]) > 35 else e["operationName"]
        status = e["status"]
        print(f"  {ts:<25} {caller:<30} {op:<35} {status:<10}")

    if len(events) > limit:
        print(f"  ... et {len(events) - limit} autres événements (voir export complet)")
    print("-" * 100)
    print(f"  Total: {len(events)} événements")
    print("=" * 100 + "\n")


def export_events(events: list[dict], output_dir: str, resource_group: str):
    """Exporte les événements en JSON et CSV."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base_path = os.path.join(output_dir, f"activity_log_{timestamp}")

    # JSON (fichier complet)
    json_path = f"{base_path}.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(events, f, indent=2, ensure_ascii=False)
    print(f"  JSON exporté: {json_path}")

    # CSV (fichier lisible)
    csv_path = f"{base_path}.csv"
    fields = ["timestamp", "caller", "operationName", "resourceGroup",
              "resourceId", "status", "category", "level", "submissionTimestamp"]
    with open(csv_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for e in events:
            writer.writerow(e)
    print(f"  CSV exporté: {csv_path}")


def main():
    parser = argparse.ArgumentParser(
        description="EA5 - Traçabilité du lab Azure via le journal d'activité"
    )
    parser.add_argument(
        "--resource-group",
        default="rg-azpathguard-lab",
        help="Groupe de ressources du lab (défaut: rg-azpathguard-lab)",
    )
    parser.add_argument(
        "--hours",
        type=int,
        default=48,
        help="Fenêtre temporelle en heures (défaut: 48)",
    )
    parser.add_argument(
        "--output-dir",
        default=".",
        help="Dossier de sortie pour les exports (défaut: .)",
    )
    args = parser.parse_args()

    print("\n  EA5 - Traçabilité du lab Azure")
    print()

    # Vérifier que Azure CLI est connecté
    print("  Vérification de la connexion Azure CLI...", end=" ")
    check = subprocess.run(
        ["az", "account", "show", "--query", "user.name", "-o", "tsv"],
        capture_output=True, text=True, encoding="utf-8",
        shell=True,
    )
    if check.returncode != 0:
        print("ÉCHEC")
        print("  Erreur: Azure CLI non connecté. Lancez 'az login' d'abord.")
        sys.exit(1)
    print(f"OK ({check.stdout.strip()})")

    # Récupérer le journal
    events = get_activity_log(args.resource_group, args.hours)
    print(f"  {len(events)} événements récupérés")

    # Normaliser
    normalized = normalize_events(events)

    # Afficher et exporter
    print_traceability_table(normalized)
    export_events(normalized, args.output_dir, args.resource_group)


if __name__ == "__main__":
    main()
