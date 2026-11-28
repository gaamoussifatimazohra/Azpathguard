"""Plan durci : mêmes ressources que plan_advanced, avec trois corrections."""
import json
from pathlib import Path

from make_advanced import SPECS, rule
from make_fixture import make_plan

# Plage d'administration (adresse de documentation RFC 5737, à remplacer par la vraie)
ADMIN_CIDR = "203.0.113.0/24"


def deny_rule(name, priority, source, port):
    return {**rule(name, priority, source, port), "access": "Deny"}


def harden(spec):
    kind, name, values, refs = spec
    if kind == "azurerm_network_security_group" and name == "nsg_web":
        # Correction 1 : SSH autorisé uniquement depuis la plage d'administration
        values = {**values, "security_rule": [rule("allow-ssh-admin", 100, ADMIN_CIDR, "22")]}
    if kind == "azurerm_network_security_group" and name == "nsg_internal":
        # Correction 2 : plus de SSH latéral depuis le réseau virtuel
        values = {**values, "security_rule": [deny_rule("deny-ssh-vnet", 90, "VirtualNetwork", "22")]}
    return (kind, name, values, refs)


# Correction 3 : on retire le rôle Contributor de la VM app
HARDENED = [harden(s) for s in SPECS
            if not (s[0] == "azurerm_role_assignment" and s[1] == "app_contributor")]


if __name__ == "__main__":
    out = Path(__file__).parent / "plan_hardened.json"
    out.write_text(json.dumps(make_plan(HARDENED), indent=2), encoding="utf-8")
    print(f"Écrit : {out}")