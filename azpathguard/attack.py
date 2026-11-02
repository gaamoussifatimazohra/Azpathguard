"""Association des étapes d'attaque aux techniques MITRE ATT&CK (Cloud / IaaS)."""

TECHNIQUES = {
    "T1133": ("External Remote Services", "Initial Access"),
    "T1552": ("Unsecured Credentials", "Credential Access"),
    "T1552.005": ("Unsecured Credentials: Cloud Instance Metadata API", "Credential Access"),
    "T1078.004": ("Valid Accounts: Cloud Accounts", "Privilege Escalation"),
    "T1098.003": ("Account Manipulation: Additional Cloud Roles", "Privilege Escalation"),
    "T1555.006": ("Credentials from Password Stores: Cloud Secrets Management Stores",
                  "Credential Access"),
    "T1530": ("Data from Cloud Storage", "Collection"),
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1021.001": ("Remote Services: Remote Desktop Protocol", "Lateral Movement"),
    "T1021.004": ("Remote Services: SSH", "Lateral Movement"),
    "T1021.006": ("Remote Services: Windows Remote Management", "Lateral Movement"),
}


def technique_for_edge(edge, target_node):
    """Renvoie l'ID de la technique correspondant à une arête du graphe (ou None)."""
    kind = edge["type"]
    if kind == "exposes":
        return "T1133"          # service d'administration exposé (SSH)
    if kind == "lateral_network":
        ports = edge.get("ports", [])
        if 22 in ports:
            return "T1021.004"  # rebond en SSH
        if 3389 in ports:
            return "T1021.001"  # rebond en bureau à distance
        if 5985 in ports:
            return "T1021.006"  # rebond en WinRM
        return "T1021"
    if kind == "has_identity":
        return "T1552.005"      # vol du jeton d'identité via le service de métadonnées
    if kind == "has_role":
        return "T1078.004"      # utilisation du jeton comme compte cloud valide
    if kind == "can_assign_roles":
        return "T1098.003"      # attribution à soi-même d'un rôle plus puissant
    if kind == "can_read_secrets":
        return "T1555.006"      # lecture des secrets du Key Vault
    if kind == "holds_credential":
        # utilisation d'un identifiant trouvé dans le coffre pour accéder à l'actif suivant
        return "T1530" if target_node.get("type") == "storage" else "T1552"
    if kind == "public_access":
        return "T1530"          # lecture directe d'un stockage public
    if kind == "contains":      # l'action finale dépend de l'actif atteint
        node_type = target_node.get("type")
        if node_type == "keyvault":
            return "T1555.006"
        if node_type == "storage":
            return "T1530"
    return None