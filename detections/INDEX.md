| Règle | Technique | Tactique | Sévérité | Chemins concernés | Fichier |
|---|---|---|---|---:|---|
| Port d'administration ouvert à Internet sur un NSG | T1133 | InitialAccess | High | 3 | kql/T1133.kql |
| Connexion SSH latérale entre machines virtuelles | T1021.004 | LateralMovement | Medium | 3 | kql/T1021_004.kql |
| Identité managée utilisée depuis une adresse inhabituelle | T1552.005 | CredentialAccess | High | 3 | kql/T1552_005.kql |
| Identité de service qui agit pour la première fois sur le resource group | T1078.004 | PrivilegeEscalation | Medium | 4 | kql/T1078_004.kql |
| Lecture de secrets dans le Key Vault | T1555.006 | CredentialAccess | High | 4 | kql/T1555_006.kql |
| Lecture anonyme du compte de stockage | T1530 | Collection | High | 2 | kql/T1530.kql |
