"""Analyse des rôles Azure personnalisés : un rôle permet-il de s'attribuer d'autres rôles ?"""
from fnmatch import fnmatchcase

ROLE_WRITE_ACTION = "microsoft.authorization/roleassignments/write"


def _matches(patterns, target):
    """Vrai si l'un des motifs (avec jokers *) correspond à l'action visée."""
    return any(fnmatchcase(target, p.lower()) for p in patterns or [])


def can_write_role_assignments(actions, not_actions):
    """Vrai si les actions autorisent roleAssignments/write et qu'aucune exclusion ne l'annule."""
    return _matches(actions, ROLE_WRITE_ACTION) and not _matches(not_actions, ROLE_WRITE_ACTION)


def custom_role_can_assign(role_resource):
    """Un bloc de permissions suffit : Azure additionne les droits de tous les blocs."""
    for block in role_resource.values.get("permissions") or []:
        if can_write_role_assignments(block.get("actions"), block.get("not_actions")):
            return True
    return False


def custom_role_is_broad(role_resource):
    """Vrai si le rôle contient l'action joker « * » (droits sur toutes les opérations)."""
    return any("*" in (block.get("actions") or [])
               for block in role_resource.values.get("permissions") or [])