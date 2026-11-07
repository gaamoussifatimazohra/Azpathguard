"""Générateur de règles KQL (Microsoft Sentinel) à partir des chemins d'attaque.

Pour chaque technique ATT&CK rencontrée dans les chemins, une règle est produite,
remplie avec les noms réels du plan (resource group, VM, Key Vault, stockage...).
Sorties : <dossier>/kql/<technique>.kql, <dossier>/sentinel_rules.tf, <dossier>/INDEX.md
"""
import re
import sys
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .graph import build_graph
from .parser import load_plan
from .paths import find_paths

PLACEHOLDER = "<A_REMPLACER>"


# --------------------------------------------------------------------------- contexte
class Context:
    """Plan chargé + graphe + chemins, avec quelques aides pour lire les noms Azure."""

    def __init__(self, plan_path):
        resources = load_plan(plan_path)
        self.resources = {r.address: r for r in resources}
        self.G = build_graph(resources)
        self.paths = find_paths(self.G)
        groups = [r for r in resources if r.type == "azurerm_resource_group"]
        self.rg = self.azure_name(groups[0].address) if groups else PLACEHOLDER

    def azure_name(self, address):
        """Nom réel Azure (attribut `name`), sinon le nom Terraform."""
        r = self.resources.get(address)
        if r is not None and r.values.get("name"):
            return r.values["name"]
        return address.split(".")[-1]

    def steps(self, technique):
        """Étapes (sans doublon) de tous les chemins qui utilisent cette technique."""
        seen, out = set(), []
        for p in self.paths:
            for s in p.steps:
                key = (s["from"], s["to"], s["type"])
                if s["technique"] == technique and key not in seen:
                    seen.add(key)
                    out.append(s)
        return out

    def paths_using(self, technique):
        return sum(1 for p in self.paths if any(s["technique"] == technique for s in p.steps))

    def subnet_cidr(self, vm_address):
        """Plage du sous-réseau d'une VM (via l'arête in_subnet)."""
        for _, subnet, data in self.G.out_edges(vm_address, data=True):
            if data["type"] == "in_subnet":
                prefixes = self.resources[subnet].values.get("address_prefixes") or []
                if prefixes:
                    return prefixes[0]
        return "10.0.0.0/8"


def kql_list(items):
    items = sorted(set(items))
    return ", ".join(f'"{i}"' for i in items) if items else f'"{PLACEHOLDER}"'


def fill(template, **values):
    for key, value in values.items():
        template = template.replace(f"<<{key}>>", value)
    return template.strip() + "\n"


# --------------------------------------------------------------------------- modèles KQL
T_NSG = r"""
let ouvertures = AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue in~ ("MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/WRITE", "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE")
| where ActivityStatusValue =~ "Start"
| where ResourceGroup =~ "<<RG>>"
| extend Req = tostring(parse_json(Properties).requestbody)
| where Req matches regex @'sourceAddressPrefix"\s*:\s*"(\*|Internet|0\.0\.0\.0/0)"'
| where Req matches regex @'destinationPortRange"\s*:\s*"(<<PORTS>>|\*)"';
let reussites = AzureActivity
| where TimeGenerated > ago(1h)
| where ActivityStatusValue in~ ("Success", "Succeeded")
| distinct CorrelationId;
ouvertures
| join kind=inner reussites on CorrelationId
| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, ResourceGroup, _ResourceId
"""
T_SSH = r"""
Syslog
| where TimeGenerated > ago(15m)
| where Computer has_any (<<TARGETS>>)
| where Facility in ("auth", "authpriv") and ProcessName == "sshd"
| where SyslogMessage startswith "Accepted"
| extend SrcIp = extract(@"from (\d{1,3}(?:\.\d{1,3}){3})", 1, SyslogMessage)
| where ipv4_is_in_any_range(SrcIp, dynamic([<<SOURCES>>]))
| project TimeGenerated, Computer, SrcIp, SyslogMessage
"""

T_METADATA = r"""
let known_ips = AADManagedIdentitySignInLogs
    | where TimeGenerated between (ago(14d) .. ago(1h))
    | where ServicePrincipalName has_any (<<VMS>>)
    | distinct IPAddress;
AADManagedIdentitySignInLogs
| where TimeGenerated > ago(1h)
| where ServicePrincipalName has_any (<<VMS>>)
| where ResultType == "0"
| where IPAddress !in (known_ips)
| project TimeGenerated, ServicePrincipalName, ServicePrincipalId, IPAddress, ResourceDisplayName
"""

T_CLOUD_ACCOUNT = r"""
let guid = @"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$";
let known_callers = AzureActivity
    | where TimeGenerated between (ago(14d) .. ago(1h))
    | where ResourceGroup =~ "<<RG>>"
    | where Caller matches regex guid
    | distinct Caller;
AzureActivity
| where TimeGenerated > ago(1h)
| where ResourceGroup =~ "<<RG>>"
| where ActivityStatusValue in~ ("Success", "Succeeded")
| where Caller matches regex guid
| where Caller !in (known_callers)
| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, ResourceGroup
"""

T_RBAC = r"""
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue =~ "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE"
| where ActivityStatusValue in~ ("Success", "Succeeded")
| where ResourceGroup =~ "<<RG>>" or isempty(ResourceGroup)
| extend Req = tostring(parse_json(Properties).requestbody)
// Owner, Contributor, User Access Administrator
| where Req has_any ("8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "b24988ac-6180-42a0-ab88-20f7382dd24c", "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9")
| project TimeGenerated, Caller, CallerIpAddress, ResourceGroup, Req
"""

T_KEYVAULT = r"""
let allowed_callers = dynamic([]);   // identifiants d'objet autorisés à lire les secrets
AzureDiagnostics
| where TimeGenerated > ago(1h)
| where ResourceProvider == "MICROSOFT.KEYVAULT" and ResourceType == "VAULTS"
| where Resource has_any (<<VAULTS>>)
| where OperationName in ("SecretGet", "SecretList")
| where ResultType == "Success"
| where identity_claim_oid_g !in (allowed_callers)
| project TimeGenerated, Resource, OperationName, CallerIPAddress, identity_claim_oid_g, requestUri_s
"""

T_BLOB = r"""
StorageBlobLogs
| where TimeGenerated > ago(1h)
| where AccountName in~ (<<ACCOUNTS>>)
| where AuthenticationType =~ "Anonymous"
| where OperationName in ("GetBlob", "ListBlobs")
| where StatusText =~ "Success"
| project TimeGenerated, AccountName, OperationName, CallerIpAddress, Uri
"""


# --------------------------------------------------------------------------- règles
@dataclass
class Rule:
    technique: str
    title: str
    description: str
    tactics: list
    severity: str
    frequency: str
    period: str
    build: Callable


def _nsg(ctx, steps):
    ports = {p for s in steps for p in re.findall(r"\d+", s["detail"] or "")}
    ports = sorted(ports, key=int) or ["22", "3389"]
    return fill(T_NSG, RG=ctx.rg, PORTS="|".join(ports))


def _ssh(ctx, steps):
    targets = [ctx.azure_name(s["to"]) for s in steps]
    sources = [ctx.subnet_cidr(s["from"]) for s in steps]
    return fill(T_SSH, TARGETS=kql_list(targets), SOURCES=kql_list(sources))


def _metadata(ctx, steps):
    return fill(T_METADATA, VMS=kql_list(ctx.azure_name(s["from"]) for s in steps))


def _cloud_account(ctx, steps):
    return fill(T_CLOUD_ACCOUNT, RG=ctx.rg)


def _rbac(ctx, steps):
    return fill(T_RBAC, RG=ctx.rg)


def _keyvault(ctx, steps):
    return fill(T_KEYVAULT, VAULTS=kql_list(ctx.azure_name(s["to"]) for s in steps))


def _blob(ctx, steps):
    return fill(T_BLOB, ACCOUNTS=kql_list(ctx.azure_name(s["to"]) for s in steps))


RULES = [
    Rule("T1133", "Port d'administration ouvert à Internet sur un NSG",
         "Un NSG autorise un port d'administration depuis Internet (T1133).",
         ["InitialAccess"], "High", "PT5M", "PT1H", _nsg),
    Rule("T1021.004", "Connexion SSH latérale entre machines virtuelles",
         "Connexion SSH réussie sur une VM depuis le sous-réseau d'une autre VM (T1021.004).",
         ["LateralMovement"], "Medium", "PT5M", "PT1H", _ssh),
    Rule("T1552.005", "Identité managée utilisée depuis une adresse inhabituelle",
         "Une identité managée s'authentifie depuis une IP jamais vue : jeton du service de metadonnees possiblement vole (T1552.005).",
         ["CredentialAccess"], "High", "PT15M", "P14D", _metadata),
    Rule("T1078.004", "Identité de service qui agit pour la première fois sur le resource group",
         "Un compte de service ou une identité managée effectue une opération sur le resource group alors qu'il ne l'avait jamais fait (T1078.004).",
         ["PrivilegeEscalation"], "Medium", "PT15M", "P14D", _cloud_account),
    Rule("T1098.003", "Attribution d'un rôle à privilèges élevés",
         "Une attribution de rôle Owner, Contributor ou User Access Administrator est créée (T1098.003).",
         ["PrivilegeEscalation", "Persistence"], "High", "PT5M", "PT1H", _rbac),
    Rule("T1555.006", "Lecture de secrets dans le Key Vault",
         "Lecture ou liste de secrets du Key Vault par une identité hors liste autorisée (T1555.006).",
         ["CredentialAccess"], "High", "PT5M", "PT1H", _keyvault),
    Rule("T1530", "Lecture anonyme du compte de stockage",
         "Lecture ou liste de blobs sans authentification sur le compte de stockage (T1530).",
         ["Collection"], "High", "PT5M", "PT1H", _blob),
]


# --------------------------------------------------------------------------- génération
def _slug(technique):
    return technique.replace(".", "_")


def _terraform(rule, query):
    body = textwrap.indent(query.rstrip(), "    ")
    base = rule.technique.split(".")[0]     # le provider attend l'identifiant de la technique parente
    tactics = ", ".join(f'"{t}"' for t in rule.tactics)
    return f'''resource "azurerm_sentinel_alert_rule_scheduled" "azpathguard_{_slug(rule.technique).lower()}" {{
  name                       = "azpathguard-{_slug(rule.technique).lower()}"
  log_analytics_workspace_id = var.workspace_id
  display_name               = "AzPathGuard {rule.technique} - {rule.title}"
  description                = "{rule.description}"
  severity                   = "{rule.severity}"
  enabled                    = true
  query_frequency            = "{rule.frequency}"
  query_period               = "{rule.period}"
  trigger_operator           = "GreaterThan"
  trigger_threshold          = 0
  tactics                    = [{tactics}]
  techniques                 = ["{base}"]
  query                      = <<-EOT
{body}
  EOT
}}
'''


def generate(plan_path, out_dir, include_all=False):
    """Écrit les règles ; retourne la liste [(règle, requête, nb de chemins)]."""
    ctx = Context(plan_path)
    out = Path(out_dir)
    (out / "kql").mkdir(parents=True, exist_ok=True)

    produced = []
    for rule in RULES:
        steps = ctx.steps(rule.technique)
        if not steps and not include_all:
            continue
        produced.append((rule, rule.build(ctx, steps), ctx.paths_using(rule.technique)))

    for rule, query, _ in produced:
        header = f"// AzPathGuard {rule.technique} - {rule.title}\n"
        (out / "kql" / f"{_slug(rule.technique)}.kql").write_text(header + query, encoding="utf-8")

    tf = ['variable "workspace_id" {',
          '  description = "ID du workspace Log Analytics relié à Microsoft Sentinel"',
          "  type        = string", "}", ""]
    tf += [_terraform(rule, query) for rule, query, _ in produced]
    (out / "sentinel_rules.tf").write_text("\n".join(tf), encoding="utf-8")

    index = ["| Règle | Technique | Tactique | Sévérité | Chemins concernés | Fichier |",
             "|---|---|---|---|---:|---|"]
    for rule, _, n in produced:
        index.append(f"| {rule.title} | {rule.technique} | {', '.join(rule.tactics)} | "
                     f"{rule.severity} | {n} | kql/{_slug(rule.technique)}.kql |")
    (out / "INDEX.md").write_text("\n".join(index) + "\n", encoding="utf-8")
    return produced


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    done = generate(args[0], args[1], include_all="--all" in sys.argv)
    print(f"{len(done)} règle(s) générée(s) dans {args[1]}")
    for rule, _, n in done:
        print(f"  {rule.technique:<10} {rule.severity:<7} {n} chemin(s)  {rule.title}")