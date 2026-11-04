"""Lecture d'un plan Terraform JSON (terraform show -json)."""
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Resource:
    address: str          # ex : azurerm_subnet.web
    type: str             # ex : azurerm_subnet
    name: str             # ex : web
    values: dict          # attributs concrets (planned_values)
    refs: dict = field(default_factory=dict)  # attribut -> liste d'adresses référencées


def _collect_refs(expr):
    """Parcourt récursivement une expression et collecte toutes les références."""
    found = []
    if isinstance(expr, dict):
        for key, val in expr.items():
            if key == "references":
                found.extend(val)
            else:
                found.extend(_collect_refs(val))
    elif isinstance(expr, list):
        for item in expr:
            found.extend(_collect_refs(item))
    return found


def _to_address(ref):
    """'azurerm_subnet.web.id' devient 'azurerm_subnet.web' (None pour var, local...)."""
    parts = ref.split(".")
    if parts[0] in ("var", "local", "path", "each", "count", "module"):
        return None
    if parts[0] == "data":
        return ".".join(p.split("[")[0] for p in parts[:3])
    return ".".join(p.split("[")[0] for p in parts[:2])


def _walk_planned(module):
    """Retourne toutes les ressources (module racine et modules enfants)."""
    resources = list(module.get("resources", []))
    for child in module.get("child_modules", []):
        resources.extend(_walk_planned(child))
    return resources

def _config_address(address):
    """'type.nom[0]' (planned_values) devient 'type.nom' (section configuration)."""
    return re.sub(r"\[[^\]]*\]$", "", address)


def parse_plan(plan):
    """Transforme le dictionnaire JSON du plan en liste de Resource."""
    # 1) Les liens entre ressources, depuis la section configuration
    config_refs = {}
    for res in plan["configuration"]["root_module"].get("resources", []):
        per_attr = {}
        for attr, expr in res.get("expressions", {}).items():
            addrs = {_to_address(r) for r in _collect_refs(expr)}
            addrs.discard(None)
            if addrs:
                per_attr[attr] = sorted(addrs)
        config_refs[res["address"]] = per_attr

    # 2) Les attributs concrets, depuis planned_values
    resources = []
    for res in _walk_planned(plan["planned_values"]["root_module"]):
        if res.get("mode") != "managed":
            continue
        resources.append(
            Resource(
                address=res["address"],
                type=res["type"],
                name=res["name"],
                values=res.get("values", {}),
                                          refs=config_refs.get(_config_address(res["address"]), {}),
            )
        )
    return resources


def load_plan(path):
    with open(Path(path), encoding="utf-8") as f:
        return parse_plan(json.load(f))


if __name__ == "__main__":
    for r in load_plan(sys.argv[1]):
        print(f"{r.address}  [{r.type}]")
        for attr, targets in r.refs.items():
            print(f"    {attr} -> {', '.join(targets)}")