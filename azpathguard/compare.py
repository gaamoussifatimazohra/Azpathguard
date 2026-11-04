"""Comparaison avant/après : tableau chiffré (Markdown) des chemins d'attaque."""
import sys
from pathlib import Path

from .graph import build_graph
from .parser import load_plan
from .paths import find_paths

LEVELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def stats(plan_path):
    """Indicateurs d'un plan : nombre de chemins par origine et par niveau, etc."""
    paths = find_paths(build_graph(load_plan(plan_path)))
    return {
        "Chemins au total": len(paths),
        "Depuis Internet": sum(1 for p in paths if p.entry == "internet"),
        "Depuis une identité compromise": sum(1 for p in paths if p.entry == "identity"),
        **{f"Niveau {lvl}": sum(1 for p in paths if p.level == lvl) for lvl in LEVELS},
        "Score maximal": max((p.score for p in paths), default=0),
        "Actifs sensibles atteints": len({p.target for p in paths}),
    }


def reduction(before, after):
    if before == 0:
        return "-"
    return f"{round(100 * (before - after) / before)} %"


def comparison_table(before_plan, after_plan):
    b, a = stats(before_plan), stats(after_plan)
    lines = ["| Indicateur | Avant | Après | Réduction |", "|---|---:|---:|---:|"]
    for key in b:
        lines.append(f"| {key} | {b[key]} | {a[key]} | {reduction(b[key], a[key])} |")
    return "\n".join(lines)


if __name__ == "__main__":
    table = comparison_table(sys.argv[1], sys.argv[2])
    print(table)
    if len(sys.argv) > 3:
        Path(sys.argv[3]).write_text(table + "\n", encoding="utf-8")
        print(f"\nTableau écrit dans {sys.argv[3]}")