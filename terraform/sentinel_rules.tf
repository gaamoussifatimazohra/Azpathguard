resource "azurerm_sentinel_alert_rule_scheduled" "azpathguard_t1133" {
  name                       = "azpathguard-t1133"
  log_analytics_workspace_id = azurerm_sentinel_log_analytics_workspace_onboarding.sentinel.workspace_id
  display_name               = "AzPathGuard T1133 - Port d'administration ouvert à Internet sur un NSG"
  description                = "Un NSG autorise un port d'administration depuis Internet (T1133)."
  severity                   = "High"
  enabled                    = true
  query_frequency            = "PT5M"
  query_period               = "PT1H"
  trigger_operator           = "GreaterThan"
  trigger_threshold          = 0
  tactics                    = ["InitialAccess"]
  techniques                 = ["T1133"]
  query                      = <<-EOT
    let ouvertures = AzureActivity
    | where TimeGenerated > ago(1h)
    | where OperationNameValue in~ ("MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/WRITE", "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE")
    | where ActivityStatusValue =~ "Start"
    | where ResourceGroup =~ "rg-azpathguard-lab"
    | extend Req = tostring(parse_json(Properties).requestbody)
    | where Req matches regex @'sourceAddressPrefix"\s*:\s*"(\*|Internet|0\.0\.0\.0/0)"'
    | where Req matches regex @'destinationPortRange"\s*:\s*"(22|\*)"';
    let reussites = AzureActivity
    | where TimeGenerated > ago(1h)
    | where ActivityStatusValue in~ ("Success", "Succeeded")
    | distinct CorrelationId;
    ouvertures
    | join kind=inner reussites on CorrelationId
    | project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, ResourceGroup, _ResourceId
  EOT
}

resource "azurerm_sentinel_alert_rule_scheduled" "azpathguard_t1021_004" {
  name                       = "azpathguard-t1021_004"
  log_analytics_workspace_id = azurerm_sentinel_log_analytics_workspace_onboarding.sentinel.workspace_id
  display_name               = "AzPathGuard T1021.004 - Connexion SSH latérale entre machines virtuelles"
  description                = "Connexion SSH réussie sur une VM depuis le sous-réseau d'une autre VM (T1021.004)."
  severity                   = "Medium"
  enabled                    = true
  query_frequency            = "PT5M"
  query_period               = "PT1H"
  trigger_operator           = "GreaterThan"
  trigger_threshold          = 0
  tactics                    = ["LateralMovement"]
  techniques                 = ["T1021"]
  query                      = <<-EOT
    Syslog
    | where TimeGenerated > ago(15m)
    | where Computer has_any ("vm-app")
    | where Facility in ("auth", "authpriv") and ProcessName == "sshd"
    | where SyslogMessage startswith "Accepted"
    | extend SrcIp = extract(@"from (\d{1,3}(?:\.\d{1,3}){3})", 1, SyslogMessage)
    | where ipv4_is_in_any_range(SrcIp, dynamic(["10.0.1.0/24"]))
    | project TimeGenerated, Computer, SrcIp, SyslogMessage
  EOT
}

resource "azurerm_sentinel_alert_rule_scheduled" "azpathguard_t1552_005" {
  name                       = "azpathguard-t1552_005"
  log_analytics_workspace_id = azurerm_sentinel_log_analytics_workspace_onboarding.sentinel.workspace_id
  display_name               = "AzPathGuard T1552.005 - Identité managée utilisée depuis une adresse inhabituelle"
  description                = "Une identité managée s'authentifie depuis une IP jamais vue : jeton du service de metadonnees possiblement vole (T1552.005)."
  severity                   = "High"
  enabled                    = true
  query_frequency            = "PT1H"
  query_period               = "P14D"
  trigger_operator           = "GreaterThan"
  trigger_threshold          = 0
  tactics                    = ["CredentialAccess"]
  techniques                 = ["T1552"]
  query                      = <<-EOT
    let known_ips = AADManagedIdentitySignInLogs
        | where TimeGenerated between (ago(14d) .. ago(1h))
        | where ServicePrincipalName has_any ("vm-app")
        | distinct IPAddress;
    AADManagedIdentitySignInLogs
    | where TimeGenerated > ago(1h)
    | where ServicePrincipalName has_any ("vm-app")
    | where ResultType == "0"
    | where IPAddress !in (known_ips)
    | project TimeGenerated, ServicePrincipalName, ServicePrincipalId, IPAddress, ResourceDisplayName
  EOT
}

resource "azurerm_sentinel_alert_rule_scheduled" "azpathguard_t1078_004" {
  name                       = "azpathguard-t1078_004"
  log_analytics_workspace_id = azurerm_sentinel_log_analytics_workspace_onboarding.sentinel.workspace_id
  display_name               = "AzPathGuard T1078.004 - Identité de service qui agit pour la première fois sur le resource group"
  description                = "Un compte de service ou une identité managée effectue une opération sur le resource group alors qu'il ne l'avait jamais fait (T1078.004)."
  severity                   = "Medium"
  enabled                    = true
  query_frequency            = "PT1H"
  query_period               = "P14D"
  trigger_operator           = "GreaterThan"
  trigger_threshold          = 0
  tactics                    = ["PrivilegeEscalation"]
  techniques                 = ["T1078"]
  query                      = <<-EOT
    let guid = @"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$";
    let known_callers = AzureActivity
        | where TimeGenerated between (ago(14d) .. ago(1h))
        | where ResourceGroup =~ "rg-azpathguard-lab"
        | where Caller matches regex guid
        | distinct Caller;
    AzureActivity
    | where TimeGenerated > ago(1h)
    | where ResourceGroup =~ "rg-azpathguard-lab"
    | where ActivityStatusValue in~ ("Success", "Succeeded")
    | where Caller matches regex guid
    | where Caller !in (known_callers)
    | project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, ResourceGroup
  EOT
}

resource "azurerm_sentinel_alert_rule_scheduled" "azpathguard_t1555_006" {
  name                       = "azpathguard-t1555_006"
  log_analytics_workspace_id = azurerm_sentinel_log_analytics_workspace_onboarding.sentinel.workspace_id
  display_name               = "AzPathGuard T1555.006 - Lecture de secrets dans le Key Vault"
  description                = "Lecture ou liste de secrets du Key Vault par une identité hors liste autorisée (T1555.006)."
  severity                   = "High"
  enabled                    = true
  query_frequency            = "PT5M"
  query_period               = "PT1H"
  trigger_operator           = "GreaterThan"
  trigger_threshold          = 0
  tactics                    = ["CredentialAccess"]
  techniques                 = ["T1555"]
  query                      = <<-EOT
    let allowed_callers = dynamic([]);   // identifiants d'objet autorisés à lire les secrets
    AzureDiagnostics
    | where TimeGenerated > ago(1h)
    | where ResourceProvider == "MICROSOFT.KEYVAULT" and ResourceType == "VAULTS"
    | where Resource has_any ("kv-azpg-1eb65r")
    | where OperationName in ("SecretGet", "SecretList")
    | where ResultType == "Success"
    | where identity_claim_oid_g !in (allowed_callers)
    | project TimeGenerated, Resource, OperationName, CallerIPAddress, identity_claim_oid_g, requestUri_s
  EOT
}

resource "azurerm_sentinel_alert_rule_scheduled" "azpathguard_t1530" {
  name                       = "azpathguard-t1530"
  log_analytics_workspace_id = azurerm_sentinel_log_analytics_workspace_onboarding.sentinel.workspace_id
  display_name               = "AzPathGuard T1530 - Lecture anonyme du compte de stockage"
  description                = "Lecture ou liste de blobs sans authentification sur le compte de stockage (T1530)."
  severity                   = "High"
  enabled                    = true
  query_frequency            = "PT5M"
  query_period               = "PT1H"
  trigger_operator           = "GreaterThan"
  trigger_threshold          = 0
  tactics                    = ["Collection"]
  techniques                 = ["T1530"]
  query                      = <<-EOT
    StorageBlobLogs
    | where TimeGenerated > ago(1h)
    | where AccountName in~ ("stazpg1eb65r")
    | where AuthenticationType =~ "Anonymous"
    | where OperationName in ("GetBlob", "ListBlobs")
    | where StatusText =~ "Success"
    | project TimeGenerated, AccountName, OperationName, CallerIpAddress, Uri
  EOT
}
