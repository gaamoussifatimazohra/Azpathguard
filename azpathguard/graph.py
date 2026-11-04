"""Construction du graphe d'attaque à partir des ressources du plan."""
import ipaddress
import sys

import networkx as nx

from azpathguard.parser import load_plan
from azpathguard.roles import custom_role_can_assign, custom_role_is_broad

INTERNET = "internet"
CANDIDATE_PORTS = [22, 3389, 445, 5985, 80, 443]
INTERNET_SOURCES = {"*", "0.0.0.0/0", "internet", "any"}
VNET_SOURCES = {"*", "virtualnetwork", "any"}

# Ports d'administration utilisés pour rebondir d'une VM à l'autre
ADMIN_PORTS = {
    "azurerm_linux_virtual_machine": [22],
    "azurerm_windows_virtual_machine": [3389, 5985],
}

NODE_TYPES = {
    "azurerm_resource_group": "resource_group",
    "azurerm_subnet": "subnet",
    "azurerm_network_security_group": "nsg",
    "azurerm_linux_virtual_machine": "vm",
    "azurerm_windows_virtual_machine": "vm",
    "azurerm_storage_account": "storage",
    "azurerm_key_vault": "keyvault",
}
SENSITIVE = {"storage", "keyvault"}


def _from_internet(rule):
    sources = [rule.get("source_address_prefix")] + list(rule.get("source_address_prefixes") or [])
    return any(s and s.lower() in INTERNET_SOURCES for s in sources)


def _from_network(rule, src_networks):
    """Vrai si la règle concerne le trafic venant d'un des réseaux donnés."""
    sources = [rule.get("source_address_prefix")] + list(rule.get("source_address_prefixes") or [])
    for source in filter(None, sources):
        if source.lower() in VNET_SOURCES:
            return True
        try:
            net = ipaddress.ip_network(source, strict=False)
        except ValueError:
            continue
        if any(n.version == net.version and n.subnet_of(net) for n in src_networks):
            return True
    return False


def _port_matches(rule, port):
    ranges = [rule.get("destination_port_range")] + list(rule.get("destination_port_ranges") or [])
    for r in filter(None, ranges):
        if r == "*":
            return True
        if "-" in r:
            low, high = r.split("-")
            if int(low) <= port <= int(high):
                return True
        elif int(r) == port:
            return True
    return False


def _open_ports(rules, ports, source_matches, default_allow):
    """Azure évalue les règles par priorité : la première qui correspond décide.

    Sans règle correspondante, c'est la règle par défaut qui s'applique.
    """
    inbound = sorted(
        (r for r in rules if r.get("direction") == "Inbound"),
        key=lambda r: r.get("priority", 65000),
    )
    result = []
    for port in ports:
        decision = default_allow
        for rule in inbound:
            if source_matches(rule) and _port_matches(rule, port):
                decision = rule.get("access") == "Allow"
                break
        if decision:
            result.append(port)
    return result


def internet_open_ports(rules):
    """Ports joignables depuis Internet (par défaut : DenyAllInBound)."""
    return _open_ports(rules, CANDIDATE_PORTS, _from_internet, default_allow=False)


def vnet_open_ports(rules, src_networks, ports):
    """Ports joignables depuis un réseau interne (par défaut : AllowVnetInBound)."""
    return _open_ports(rules, ports, lambda r: _from_network(r, src_networks),
                       default_allow=True)


def _subnet_networks(subnet):
    nets = []
    for prefix in subnet.values.get("address_prefixes") or []:
        try:
            nets.append(ipaddress.ip_network(prefix, strict=False))
        except ValueError:
            pass
    return nets


def build_graph(resources):
    G = nx.MultiDiGraph()
    G.add_node(INTERNET, type="internet")
    by = {r.address: r for r in resources}

    def linked(res, attr, rtype):
        return [a for a in res.refs.get(attr, []) if a in by and by[a].type == rtype]

    # 1. Les nœuds
    for r in resources:
        if r.type in NODE_TYPES:
            node_type = NODE_TYPES[r.type]
            G.add_node(r.address, type=node_type, sensitive=node_type in SENSITIVE)

    vms = [r for r in resources if NODE_TYPES.get(r.type) == "vm"]

    # 2. Appartenance au resource group
    for r in resources:
        if r.type != "azurerm_resource_group" and r.address in G:
            for rg in linked(r, "resource_group_name", "azurerm_resource_group"):
                G.add_edge(rg, r.address, type="contains")

    # 3. VM -> subnet (via la carte réseau) et présence d'une IP publique
    vm_subnet, vm_public = {}, set()
    for vm in vms:
        for nic_addr in linked(vm, "network_interface_ids", "azurerm_network_interface"):
            nic = by[nic_addr]
            for subnet in linked(nic, "ip_configuration", "azurerm_subnet"):
                vm_subnet[vm.address] = subnet
                G.add_edge(vm.address, subnet, type="in_subnet")
            if linked(nic, "ip_configuration", "azurerm_public_ip"):
                vm_public.add(vm.address)

    # 4. Subnet -> NSG (via l'association)
    subnet_nsg = {}
    for assoc in (r for r in resources
                  if r.type == "azurerm_subnet_network_security_group_association"):
        for subnet in linked(assoc, "subnet_id", "azurerm_subnet"):
            for nsg in linked(assoc, "network_security_group_id", "azurerm_network_security_group"):
                subnet_nsg[subnet] = nsg
                G.add_edge(subnet, nsg, type="protected_by")

    # 5. Accessibilité réseau depuis Internet (EF3)
    for vm_addr, subnet in vm_subnet.items():
        nsg = subnet_nsg.get(subnet)
        if vm_addr in vm_public and nsg:
            ports = internet_open_ports(by[nsg].values.get("security_rule") or [])
            if ports:
                G.add_edge(INTERNET, vm_addr, type="exposes", ports=ports, via=nsg)

    # 5b. Mouvement latéral d'une VM à l'autre, à l'intérieur du réseau virtuel
    for src in vms:
        src_subnet = vm_subnet.get(src.address)
        if not src_subnet:
            continue
        src_nets = _subnet_networks(by[src_subnet])
        for dst in vms:
            dst_subnet = vm_subnet.get(dst.address)
            if dst.address == src.address or not dst_subnet:
                continue
            nsg = subnet_nsg.get(dst_subnet)
            rules = (by[nsg].values.get("security_rule") or []) if nsg else []
            ports = vnet_open_ports(rules, src_nets, ADMIN_PORTS[dst.type])
            if ports:
                G.add_edge(src.address, dst.address, type="lateral_network",
                           ports=ports, via=nsg)

    # 6. Identités managées
    identity_of = {}
    for vm in vms:
        identities = vm.values.get("identity") or []
        if any("SystemAssigned" in (i.get("type") or "") for i in identities):
            node_id = f"identity:{vm.address}"
            G.add_node(node_id, type="identity")
            G.add_edge(vm.address, node_id, type="has_identity")
            identity_of[vm.address] = node_id

        # 7. Attributions de rôles (rôles prédéfinis ou personnalisés)
    for ra in (r for r in resources if r.type == "azurerm_role_assignment"):
        role = ra.values.get("role_definition_name")
        edge_type = "has_role"
        custom = linked(ra, "role_definition_id", "azurerm_role_definition")
        if custom:                                   # rôle personnalisé : on lit ses permissions
            role_res = by[custom[0]]
            role = role_res.values.get("name") or role_res.name
            if custom_role_can_assign(role_res):
                edge_type = "can_assign_roles"       # peut s'attribuer n'importe quel rôle
            elif not custom_role_is_broad(role_res):
                continue                             # rôle limité : aucun chemin vers les données
        for vm_addr in (a for a in ra.refs.get("principal_id", []) if a in identity_of):
            for target in (a for a in ra.refs.get("scope", []) if a in G):
                G.add_edge(identity_of[vm_addr], target, type=edge_type, role=role)

    # 8. Accès aux secrets du Key Vault
    for kv in (r for r in resources if r.type == "azurerm_key_vault"):
        for addr in kv.refs.get("access_policy", []):
            if addr in identity_of:
                G.add_edge(identity_of[addr], kv.address, type="can_read_secrets")

    # 8b. Secrets du Key Vault dont la valeur donne accès à un autre actif
    for secret in (r for r in resources if r.type == "azurerm_key_vault_secret"):
        for kv in linked(secret, "key_vault_id", "azurerm_key_vault"):
            for target in (a for a in secret.refs.get("value", []) if a in G and a != kv):
                G.add_edge(kv, target, type="holds_credential",
                           secret=secret.values.get("name"))

          # 9. Stockage public
    for cont in (r for r in resources if r.type == "azurerm_storage_container"):
        if cont.values.get("container_access_type") in ("blob", "container"):
            storages = (linked(cont, "storage_account_name", "azurerm_storage_account")
                        + linked(cont, "storage_account_id", "azurerm_storage_account"))
            for st in dict.fromkeys(storages):   # accepte les deux attributs, sans doublon
                if by[st].values.get("allow_nested_items_to_be_public"):
                    G.add_edge(INTERNET, st, type="public_access",
                               container=cont.values.get("name"))
    return G


if __name__ == "__main__":
    graph = build_graph(load_plan(sys.argv[1]))
    print(f"{graph.number_of_nodes()} noeuds, {graph.number_of_edges()} aretes")
    for u, v, data in graph.edges(data=True):
        extra = {k: val for k, val in data.items() if k != "type"}
        print(f"{u} --[{data['type']}]--> {v} {extra or ''}")