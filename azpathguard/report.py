"""Export du graphe d'attaque : fichier DOT (Graphviz), image PNG et rapport texte.

Les arêtes qui appartiennent à un chemin critique sont dessinées en rouge,
avec l'identifiant de la technique ATT&CK. Les autres restent en gris.
"""
import shutil
import subprocess
import sys
from pathlib import Path

from .graph import build_graph
from .parser import load_plan
from .paths import find_paths, format_report

# Couleur de remplissage par type de noeud
NODE_COLORS = {
    "internet": "#f4b6b6",
    "resource_group": "#e8e8e8",
    "subnet": "#d6e4f5",
    "nsg": "#fbe8b0",
    "vm": "#c9e7c9",
    "identity": "#e3d1f0",
    "storage": "#ffd9b3",
    "keyvault": "#ffd9b3",
}

RED = "#d62728"
GREY = "#999999"


def _q(text):
    """Met un texte entre guillemets pour le format DOT."""
    return '"' + str(text).replace('"', '\\"') + '"'


def critical_edges(paths, levels=("CRITICAL",)):
    """Retourne {(source, cible, type): {techniques}} pour les chemins des niveaux demandés."""
    marked = {}
    for p in paths:
        if p.level not in levels:
            continue
        for s in p.steps:
            key = (s["from"], s["to"], s["type"])
            marked.setdefault(key, set())
            if s["technique"]:
                marked[key].add(s["technique"])
    return marked


def export_dot(G, paths, levels=("CRITICAL",)):
    marked = critical_edges(paths, levels)
    on_path = {n for key in marked for n in key[:2]}

    lines = ["digraph AzPathGuard {",
             "  rankdir=LR;",
             '  node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=10];',
             '  edge [fontname="Helvetica", fontsize=9];']

    for n, d in G.nodes(data=True):
        color = NODE_COLORS.get(d["type"], "#ffffff")
        attrs = [f"fillcolor={_q(color)}", f"label={_q(n + chr(10) + '(' + d['type'] + ')')}"]
        if d.get("sensitive"):
            attrs.append("peripheries=2")
        if n in on_path:
            attrs.append(f"color={_q(RED)}")
            attrs.append("penwidth=2")
        lines.append(f"  {_q(n)} [{', '.join(attrs)}];")

    for u, v, d in G.edges(data=True):
        key = (u, v, d["type"])
        if key in marked:
            label = d["type"]
            if marked[key]:
                label += "\\n" + ", ".join(sorted(marked[key]))
            attrs = [f"label={_q(label)}", f"color={_q(RED)}",
                     f"fontcolor={_q(RED)}", "penwidth=2.5"]
        else:
            attrs = [f"label={_q(d['type'])}", f"color={_q(GREY)}",
                     f"fontcolor={_q(GREY)}", "style=dashed"]
        lines.append(f"  {_q(u)} -> {_q(v)} [{', '.join(attrs)}];")

    lines.append("}")
    return "\n".join(lines)


def render(plan_path, out_prefix, levels=("CRITICAL",)):
    """Écrit <prefix>.dot, <prefix>.png (si Graphviz est là) et <prefix>.txt."""
    G = build_graph(load_plan(plan_path))
    paths = find_paths(G)
    out = Path(out_prefix)
    out.parent.mkdir(parents=True, exist_ok=True)

    dot_file = out.with_suffix(".dot")
    dot_file.write_text(export_dot(G, paths, levels), encoding="utf-8")
    out.with_suffix(".txt").write_text(format_report(paths), encoding="utf-8")

    png_file = out.with_suffix(".png")
    if shutil.which("dot"):
        subprocess.run(["dot", "-Tpng", str(dot_file), "-o", str(png_file)], check=True)
    else:
        print("Graphviz (dot) introuvable : seul le fichier .dot a été écrit.")
    return G, paths


if __name__ == "__main__":
    G, found = render(sys.argv[1], sys.argv[2])
    print(f"{G.number_of_nodes()} noeuds, {G.number_of_edges()} arêtes, {len(found)} chemins")