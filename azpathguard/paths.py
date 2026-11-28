"""Moteur de chemins d'attaque : énumération, score, niveau de criticité."""
import sys
from dataclasses import dataclass

import networkx as nx

from azpathguard.attack import TECHNIQUES, technique_for_edge
from azpathguard.graph import INTERNET, build_graph
from azpathguard.parser import load_plan

# Arêtes qu'un attaquant peut emprunter (in_subnet et protected_by sont structurelles)
TRAVERSABLE = {"exposes", "public_access", "has_identity", "has_role",
               "can_read_secrets", "contains", "lateral_network", "can_assign_roles",
               "holds_credential"}

ROLE_PRIVILEGE = {"Owner": 10, "User Access Administrator": 9, "Contributor": 8, "Reader": 2}
EDGE_PRIVILEGE = {"exposes": 3, "has_identity": 3, "public_access": 6,
                  "can_read_secrets": 7, "contains": 0, "lateral_network": 3,
                  "can_assign_roles": 10, "holds_credential": 8}
MAX_HOPS = 6


@dataclass
class AttackPath:
    entry: str        # "internet" ou "identity"
    target: str
    nodes: list
    steps: list
    hops: int
    privilege: int
    score: int
    level: str


def edge_privilege(edge):
    if edge["type"] == "has_role":
        return ROLE_PRIVILEGE.get(edge.get("role"), 5)
    return EDGE_PRIVILEGE.get(edge["type"], 0)


def compute_score(entry, hops, privilege):
    """Score sur 100 : exposition (30 ou 15) + privilège (jusqu'à 50) + brièveté (jusqu'à 20)."""
    exposure = 30 if entry == "internet" else 15
    return exposure + privilege * 5 + max(0, 6 - hops) * 4


def level_of(score):
    if score >= 70:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"


def _traversal_graph(G):
    """Graphe simple (une arête par couple) ne gardant que les arêtes empruntables."""
    D = nx.DiGraph()
    D.add_nodes_from(G.nodes(data=True))
    for u, v, data in G.edges(data=True):
        if data["type"] not in TRAVERSABLE:
            continue
        priv = edge_privilege(data)
        if not D.has_edge(u, v) or priv > D[u][v]["privilege"]:
            D.add_edge(u, v, privilege=priv, **data)
    return D


def _detail(edge):
    if edge["type"] in ("exposes", "lateral_network"):
        return f"ports {edge['ports']}"
    if edge["type"] in ("has_role", "can_assign_roles"):
        return f"role {edge.get('role')}"
    if edge["type"] == "holds_credential":
        return f"secret {edge.get('secret')}"
    if edge["type"] == "public_access":
        return f"conteneur {edge.get('container')}"
    return ""


def _build_path(D, G, nodes, entry):
    steps = []
    for u, v in zip(nodes, nodes[1:]):
        edge = D[u][v]
        steps.append({
            "from": u, "to": v, "type": edge["type"], "privilege": edge["privilege"],
            "detail": _detail(edge), "technique": technique_for_edge(edge, G.nodes[v]),
        })
    hops = len(steps)
    privilege = max(s["privilege"] for s in steps)
    score = compute_score(entry, hops, privilege)
    return AttackPath(entry, nodes[-1], nodes, steps, hops, privilege, score, level_of(score))


def find_paths(G, max_hops=MAX_HOPS):
    """Tous les chemins depuis Internet ou une identité compromise vers un actif sensible."""
    D = _traversal_graph(G)
    sources = [(INTERNET, "internet")]
    sources += [(n, "identity") for n, d in G.nodes(data=True) if d["type"] == "identity"]
    targets = [n for n, d in G.nodes(data=True) if d.get("sensitive")]

    results = []
    for src, entry in sources:
        for tgt in targets:
            for nodes in nx.all_simple_paths(D, src, tgt, cutoff=max_hops):
                results.append(_build_path(D, G, nodes, entry))
    return sorted(results, key=lambda p: (-p.score, p.hops))


def format_report(paths):
    lines = []
    for i, p in enumerate(paths, 1):
        lines.append(f"#{i} [{p.level} {p.score}/100] {p.nodes[0]} -> {p.target} "
                     f"({p.hops} saut(s), privilege {p.privilege})")
        for n, s in enumerate(p.steps, 1):
            tid = s["technique"]
            attack = f"{tid} {TECHNIQUES[tid][0]}" if tid else "-"
            detail = f" ({s['detail']})" if s["detail"] else ""
            lines.append(f"   {n}. {s['from']} --{s['type']}{detail}--> {s['to']}  [{attack}]")
    return "\n".join(lines)


if __name__ == "__main__":
    found = find_paths(build_graph(load_plan(sys.argv[1])))
    print(format_report(found))