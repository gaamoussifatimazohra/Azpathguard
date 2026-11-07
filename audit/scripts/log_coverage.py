#!/usr/bin/env python3
"""
EA4 - Audit de couverture des journaux
======================================
Pour chaque règle KQL du dossier detections/, extrait le nom de la table
utilisée, interroge le workspace Log Analytics pour vérifier qu'elle existe
et reçoit des données, puis produit une matrice « règle → table → absente/vide/présente ».

Usage:
    python log_coverage.py --workspace-id <law-workspace-id> [--detections-dir ../detections/kql]

Prérequis:
    - Azure CLI connecté (az login)
    - az extension add --name log-analytics (si nécessaire)
    - Accès en lecture seule au workspace Log Analytics
"""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from datetime import datetime


# --- Extraction des tables depuis un fichier KQL ---

def extract_tables_from_kql(file_path: str) -> list[str]:
    """
    Extrait les noms de tables KQL d'un fichier .kql.
    Détecte les noms apparaissant juste après un pipe '|', en début de requête,
    ou dans une instruction 'let ... = <Table>'.
    Retourne une liste de noms de tables uniques.
    """
    with open(file_path, "r", encoding="utf-8") as f:
        content = f.read()

    # Supprimer les commentaires
    lines = []
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        # Retirer les commentaires en fin de ligne
        if "//" in stripped:
            stripped = stripped.split("//")[0].strip()
        if stripped:
            lines.append(stripped)
    text = "\n".join(lines)

    # Tables connues Azure Monitor / Log Analytics
    known_tables = {
        "AzureActivity", "AzureDiagnostics", "Syslog",
        "AADManagedIdentitySignInLogs", "StorageBlobLogs",
        "SigninLogs", "AuditLogs", "OfficeActivity",
        "SecurityAlert", "SecurityEvent", "SecurityIncident",
        "Heartbeat", "Usage", "Operation",
        "AppRequests", "AppServiceConsoleLogs", "AppServiceHTTPLogs",
        "AzureMetrics", "AzureActivity", "AddonAzureBDCAuditLogs",
        "AWSCloudTrail", "GCPAuditLogs",
        "let", "dynamic", "datatable", "print",
    }

    # Pattern: nom apparaissant après un pipe + optional whitespace + nom
    # ou nom en début de ligne (première table de la requête principale)
    pipe_pattern = re.compile(r'\|\s*([A-Za-z_][A-Za-z0-9_]*)')
    start_pattern = re.compile(r'^([A-Za-z_][A-Za-z0-9_]*)\s*$', re.MULTILINE)

    tables = set()

    # Chercher les tables après un pipe (ex: "| where Table ..." n'est pas une table,
    # mais "| join (Table | ...)" peut contenir une table)
    # En réalité, la première table apparaît en début de bloc, pas après un pipe.
    # On cherche les identifiants qui sont des tables connues ou qui ressemblent à des tables.

    # Méthode: récupérer tous les identifiants qui apparaissent soit:
    # 1. En début de ligne (première table de la requête)
    # 2. Après "let ... = " (définition de variable qui référence une table)
    # 3. Après "| join (" ou "| union ("

    # Pattern 1: début de ligne = nom de table (avant le premier pipe de ce bloc)
    for line in lines:
        stripped = line.strip()
        if not stripped.startswith("|") and not stripped.startswith("let") and not stripped.startswith("//"):
            # Premier mot pourrait être une table
            match = re.match(r'^([A-Za-z_][A-Za-z0-9_]*)', stripped)
            if match:
                name = match.group(1)
                if name not in {"let", "dynamic", "datatable", "print", "project", "where", "extend", "summarize", "join", "union"}:
                    tables.add(name)

    # Pattern 2: après "let var = Table"
    let_pattern = re.compile(r'let\s+\w+\s*=\s*([A-Za-z_][A-Za-z0-9_]*)')
    for m in let_pattern.finditer(text):
        name = m.group(1)
        if name not in {"let", "dynamic", "datatable", "print"}:
            tables.add(name)

    # Pattern 3: après "| join (" ou "| union ("
    join_pattern = re.compile(r'(?:join|union)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)')
    for m in join_pattern.finditer(text):
        name = m.group(1)
        tables.add(name)

    # Filtrer les mots-clés KQL qui ne sont pas des tables
    kql_keywords = {
        "let", "dynamic", "datatable", "print", "project", "where", "extend",
        "summarize", "join", "union", "distinct", "count", "ago", "between",
        "extract", "parse_json", "tostring", "tobool", "toint", "todatetime",
        "has_any", "has", "contains", "startswith", "endswith", "matches",
        "regex", "ipv4_is_in_any_range", "in", "not", "and", "or", "by",
        "dynamic", "true", "false", "null", "bool", "int", "long", "string",
        "now", "iff", "iif", "case", "strcat", "split", "tolower", "toupper",
        "isnull", "isnotnull", "isempty", "isnotempty", "kind", "on",
        "hint", "remote", "broadcast", "inner", "outer", "left", "right",
        "full", "innerunique", "bag", "array", "today", "now", "ago",
    }

    tables = {t for t in tables if t not in kql_keywords and not t[0].islower()}

    # Garder seulement celles qui ressemblent à des tables Azure Monitor
    # (première lettre majuscule ou table connue)
    result = sorted(tables)

    return result


# --- Requête Log Analytics via Azure CLI ---

def query_log_analytics(workspace_id: str, query: str) -> dict:
    """
    Exécute une requête KQL sur le workspace Log Analytics via Azure CLI.
    Retourne le résultat parsé depuis JSON.
    """
    cmd = [
        "az", "monitor", "log-analytics", "query",
        "-w", workspace_id,
        "--analytics-query", query,
        "-o", "json",
    ]
    # shell=True nécessaire sur Windows pour résoudre az.cmd
    result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                           shell=True)
    if result.returncode != 0:
        return {"error": result.stderr.strip(), "tables": []}
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        return {"error": f"Failed to parse JSON output", "tables": []}


def check_table_has_data(workspace_id: str, table_name: str) -> dict:
    """
    Vérifie si une table existe et reçoit des données dans le workspace.
    Retourne {"exists": bool, "count": int, "error": str|None}
    """
    query = f"{table_name} | summarize count() | project RecordCount = count_"
    result = query_log_analytics(workspace_id, query)

    if isinstance(result, dict) and "error" in result and result.get("error"):
        error_msg = result["error"]
        # Erreur type: "The query has referenced table 'X' which is not available"
        if any(k in error_msg.lower() for k in ("not available", "not found", "failed to resolve", "sem0100")):
            return {"exists": False, "count": 0, "error": "Table not found"}
        return {"exists": False, "count": 0, "error": error_msg}

    # La sortie de az monitor log-analytics query -o json peut être:
    # - Une liste: [{"tables": [{"name": "PrimaryResult", "columns": [...], "rows": [[75]]}]}]
    # - Un dict: {"tables": [...]}
    # - Une liste directe de rows
    # Format réel d'az : [{"RecordCount": "18", "TableName": "PrimaryResult"}]
    if (isinstance(result, list) and result and isinstance(result[0], dict)
            and "RecordCount" in result[0]):
        return {"exists": True, "count": int(result[0]["RecordCount"]), "error": None}

    tables_data = []
    if isinstance(result, list):
        # Chercher l'élément contenant "tables"
        for item in result:
            if isinstance(item, dict) and "tables" in item:
                tables_data = item["tables"]
                break
            elif isinstance(item, dict) and "rows" in item:
                tables_data = [item]
                break
        if not tables_data and result:
            # Peut être directement la structure
            tables_data = result
    elif isinstance(result, dict):
        tables_data = result.get("tables", [])

    if not tables_data:
        return {"exists": False, "count": 0, "error": "No data returned"}

    # Extraire le count depuis le premier table
    first_table = tables_data[0] if isinstance(tables_data, list) else tables_data
    rows = first_table.get("rows", []) if isinstance(first_table, dict) else []
    if rows and len(rows) > 0 and len(rows[0]) > 0:
        count = rows[0][0]
        return {"exists": True, "count": int(count), "error": None}

    return {"exists": False, "count": 0, "error": "Unrecognized response format"}


# --- Génération de la matrice ---

def build_coverage_matrix(detections_dir: str, workspace_id: str) -> list[dict]:
    """
    Pour chaque fichier KQL, extrait les tables utilisées et vérifie leur présence.
    Retourne une liste d'entrées: {rule, table, exists, count, status}
    """
    kql_files = sorted(Path(detections_dir).glob("*.kql"))
    if not kql_files:
        print(f"[!] Aucun fichier .kql trouvé dans {detections_dir}")
        return []

    matrix = []
    all_tables = set()

    # D'abord, extraire toutes les tables de toutes les règles
    rule_tables = {}
    for kql_file in kql_files:
        rule_name = kql_file.stem  # ex: T1133
        tables = extract_tables_from_kql(str(kql_file))
        rule_tables[rule_name] = tables
        all_tables.update(tables)
        print(f"  Règle {rule_name}: tables détectées = {tables}")

    print(f"\n  Tables uniques à vérifier: {sorted(all_tables)}\n")

    # Vérifier chaque table une seule fois
    table_status = {}
    for table in sorted(all_tables):
        print(f"  Vérification de la table '{table}'...", end=" ")
        status = check_table_has_data(workspace_id, table)
        table_status[table] = status
        if not status["exists"]:
            print(f"ABSENTE ({status['error']})")
        elif status["count"] == 0:
            print(f"VIDE (0 enregistrement)")
        else:
            print(f"PRÉSENTE ({status['count']} enregistrements)")

    # Construire la matrice finale
    print()
    for rule_name, tables in rule_tables.items():
        for table in tables:
            status = table_status.get(table, {"exists": False, "count": 0, "error": "Not checked"})
            # Trois états: absente, vide, présente
            if not status["exists"]:
                state = "ABSENTE"
            elif status["count"] == 0:
                state = "VIDE"
            else:
                state = "PRÉSENTE"
            matrix.append({
                "rule": rule_name,
                "table": table,
                "exists": status["exists"],
                "record_count": status["count"],
                "status": state,
                "error": status.get("error"),
            })

    return matrix


# --- Affichage et export ---

def print_matrix(matrix: list[dict]):
    """Affiche la matrice en tableau lisible."""
    print("\n" + "=" * 80)
    print("  MATRICE DE COUVERTURE DES JOURNAUX")
    print("=" * 80)
    print(f"  {'Règle':<12} {'Table':<30} {'Statut':<10} {'Enregistrements':<15}")
    print("-" * 80)
    for row in matrix:
        print(f"  {row['rule']:<12} {row['table']:<30} {row['status']:<10} {row['record_count']:<15}")
    print("-" * 80)

    present = sum(1 for r in matrix if r["status"] == "PRÉSENTE")
    vide = sum(1 for r in matrix if r["status"] == "VIDE")
    absente = sum(1 for r in matrix if r["status"] == "ABSENTE")
    print(f"  Total: {present} presentes, {vide} vides, {absente} absentes sur {len(matrix)} tables")
    print("=" * 80 + "\n")


def export_matrix(matrix: list[dict], output_dir: str):
    """Exporte la matrice en JSON et CSV."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base_path = os.path.join(output_dir, f"coverage_matrix_{timestamp}")

    # JSON
    json_path = f"{base_path}.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(matrix, f, indent=2, ensure_ascii=False)
    print(f"  JSON exporté: {json_path}")

    # CSV
    csv_path = f"{base_path}.csv"
    with open(csv_path, "w", encoding="utf-8") as f:
        f.write("rule,table,exists,record_count,status,error\n")
        for row in matrix:
            f.write(f"{row['rule']},{row['table']},{row['exists']},"
                    f"{row['record_count']},{row['status']},{row.get('error', '')}\n")
    print(f"  CSV exporté: {csv_path}")


# --- Main ---

def main():
    parser = argparse.ArgumentParser(
        description="EA4 - Audit de couverture des journaux pour les règles KQL AzPathGuard"
    )
    parser.add_argument(
        "--workspace-id",
        required=True,
        help="ID du workspace Log Analytics (ex: <WORKSPACE_ID>)",
    )
    parser.add_argument(
        "--detections-dir",
        default="../detections/kql",
        help="Dossier contenant les fichiers .kql (défaut: ../detections/kql)",
    )
    parser.add_argument(
        "--output-dir",
        default=".",
        help="Dossier de sortie pour les exports (défaut: .)",
    )
    args = parser.parse_args()

    print("\n  EA4 - Audit de couverture des journaux")
    print("  Workspace: <WORKSPACE_ID>")
    print(f"  Detections: {args.detections_dir}")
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
    print("OK (compte Azure CLI connecte)")

    # Construire la matrice
    matrix = build_coverage_matrix(args.detections_dir, args.workspace_id)

    if not matrix:
        print("\n  [!] Aucune donnée à afficher.")
        sys.exit(1)

    # Afficher et exporter
    print_matrix(matrix)
    export_matrix(matrix, args.output_dir)


if __name__ == "__main__":
    main()
