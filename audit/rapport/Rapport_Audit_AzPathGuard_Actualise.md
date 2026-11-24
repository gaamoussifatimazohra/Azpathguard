# Audit de sécurité AzPathGuard

**Omaima Alma**  
ENSA Kénitra · Génie des Réseaux et Systèmes de Télécommunications  
Projet réalisé avec Fatimazahra  
Édition actualisée du 18 novembre 2026 - constat après déploiement

## Synthèse

L’audit combine les contrôles de configuration, les observations Azure, l’analyse de chemins et le suivi des risques. Checkov a été réexécuté localement sur les mêmes fichiers Terraform : 31 PASS / 21 FAIL pour la configuration initiale et 33 PASS / 19 FAIL pour la configuration durcie. Les rapports de plans AzPathGuard archivés présentent sept chemins puis un chemin résiduel ; ces valeurs n’ont pas été recalculées après application.

Le déploiement durci a été annoncé par l’utilisatrice le 18 novembre. Le portail confirme SSH limité à 203.0.113.0/24, l’accès anonyme au stockage désactivé et le conteneur privé. La plage SSH est une plage documentaire à remplacer par un CIDR d’administration réel.

Les deux scans Prowler 5.48.0 sont disponibles. Le rapport initial global comporte 18 PASS et 67 FAIL ; le rapport durci global comporte 20 PASS et 66 FAIL. Le filtrage strict par identifiant de ressource donne 32 résultats initiaux du lab (15 PASS, 17 FAIL) et 33 après (17 PASS, 16 FAIL). Sur les 32 paires communes, deux contrôles passent de FAIL à PASS et aucun de PASS à FAIL. Un contrôle Key Vault supplémentaire échoué apparaît uniquement après. Les totaux globaux ne sont pas attribués au seul lab.

Les correctifs logiciels sont validés par 127 tests locaux. Les captures actuelles couvrent la configuration, deux vues IAM et cinq tables de journaux sur 24 heures. Le registre existant est considéré validé conformément à la confirmation de l’utilisatrice. Les constats ouverts restent explicites, en particulier deux tables sans événement et le CIDR SSH d’exemple.

## 1 Objectif et périmètre

La question de l’audit est : que montrent les contrôles classiques sur l’infrastructure du projet, et quelles informations supplémentaires apporte l’analyse des chemins ? Checkov examine le code Terraform. Prowler observe les configurations Azure via les API cloud. AzPathGuard exploite les relations du plan pour calculer des chemins potentiels vers le Storage Account et le Key Vault.

Le périmètre fonctionnel du lab comprend le groupe rg-azpathguard-lab, ses machines web et applicative, les NSG, l’identité managée, les permissions, le stockage, le Key Vault et les journaux associés. Les ressources d’autres groupes présentes dans le rapport Prowler sont exclues des chiffres propres au lab. Les contrôles globaux du tenant ou de l’abonnement sont présentés séparément.

L’audit est réalisé en lecture seule. Aucun apply, destroy, import ou changement IAM n’a été effectué par l’assistant. Le scan Prowler durci a été exécuté dans le terminal habituel de l’utilisatrice après un blocage local de session rencontré par l’assistant. Les lectures du portail et les requêtes KQL ne modifient pas les ressources. Les correctifs sont préparés sur une copie de travail, sans fusion de branches GitHub.

## 2 Méthode et niveau de preuve

| Pièce | Nature | Ce qu’elle permet d’établir |
|---|---|---|
| JSON Checkov réexécutés | Exécution locale | Contrôles et différences sur le même Terraform |
| Rapport Prowler OCSF original | Archive du 6 novembre | Résultats historiques et périmètres de ressources |
| Rapports AzPathGuard | Archives de plans analysés | Sept chemins puis un, dans le modèle |
| Matrice des journaux | Archive du 7 novembre | État de collecte déclaré à cette date |
| CSV de traçabilité | Archive recomptée | 91 modifications et deux acteurs pseudonymisés |
| Sorties pytest et CLI | Exécution locale | Comportement des corrections et cas de régression |
| Capture Azure d’origine | Image du rapport technique | Résultat historique visible, sans preuve d’état actuel |

Les empreintes SHA256 sont conservées pour les pièces livrées. Les rapports cloud bruts, identifiants de session et informations de tenant ne sont pas incorporés au dossier destiné au partage. Les figures documentaires sont des restitutions des données vérifiées, et sont distinguées de la capture Azure originale non retouchée.

## 3 Environnement et configuration des outils

Le poste utilise Windows et Python 3.12.4. Checkov 3.4.3 est présent dans venv-azpathguard et Prowler 5.48.0 dans venv-prowler. Le lancement par chemin d’exécutable permet d’utiliser le bon environnement sans modifier la politique d’exécution PowerShell. La procédure détaillée d’installation, de sélection des paramètres et de conservation des résultats est fournie dans le guide de configuration.

Les tests ont été exécutés avec NetworkX 2.6.3, pytest 9.2.0 et PyYAML 6.0.3. Le gel des dépendances fourni par le projet reste distinct de cet environnement effectivement observé : sa réinstallation exacte n’a pas été démontrée. La version PyYAML a été explicitée pour le nouveau contrôle strict du registre.

Pour le scan .tf, Checkov n’a pas besoin d’une connexion Azure. Le YAML définit le dossier, le framework Terraform, l’absence de téléchargement des guides et la sortie JSON [S1]. Prowler utilise ici le mode --az-cli-auth, qui dépend de la session Azure CLI et des autorisations sur le périmètre choisi [S2]. Les droits réellement attribués ne peuvent pas être déduits de la seule installation de l’outil.

![Configuration Checkov](figures/10_configuration.png)

*Figure 1. Configuration locale réellement appliquée aux scans.*

## 4 Audit du Terraform avec Checkov

### 4.1 Protocole

Les mêmes neuf fichiers .tf de la version master fournie ont été copiés dans un dossier de scan. Aucun fichier d’état, tfvars sensible ou plan réel n’y a été ajouté. La première exécution utilise la valeur par défaut hardened = false ; la seconde ajoute le fichier contenant hardened = true. Checkov compte 30 ressources dans chacun de ces scans.

Les anciens exports présents dans les branches portent sur 13 ou 23 ressources. Ils sont conservés comme historiques et ne sont pas utilisés comme les deux états d’un même benchmark. Le résultat actuel reproduit les totaux 31/21 puis 33/19 indiqués dans le chapitre, avec le périmètre de 30 ressources explicitement documenté.

### 4.2 Résultats et interprétation

![Résultats Checkov](figures/01_checkov.png)

*Figure 2. Deux contrôles supplémentaires réussissent sur la configuration durcie.*

Les contrôles retirés des échecs sont CKV_AZURE_10 sur l’exposition SSH du NSG web et CKV_AZURE_34 sur le caractère public du conteneur. Aucun nouvel échec n’est observé. Les 19 échecs restants ne sont pas ignorés : ils portent sur des mesures non traitées par ce durcissement et sur des situations dont l’évaluation doit être qualifiée. Une expression Terraform non correctement résolue peut produire un constat à vérifier ; l’hypothèse de faux positif ne vaut pas validation automatique.

Le code de sortie 1 correspond ici à la présence de contrôles échoués, pas à une installation défectueuse. Les scans portent sur les .tf : il s’agit d’un écart assumé au cahier des charges EA1, qui demandait les plans JSON. Le mode terraform_plan n’a pas été revalidé pendant cette finalisation.

## 5 Audit Azure avec Prowler

### 5.1 Rapport d’origine et périmètre réel

Le rapport OCSF, ses sorties HTML/CSV et le fichier de conformité CIS Azure 6.0 ont été retrouvés dans le projet local. Les métadonnées de l’OCSF identifient Prowler 5.48.0. Le fichier contient 85 résultats de contrôles sur 62 identifiants de contrôles distincts : 18 PASS et 67 FAIL. Les FAIL globaux se répartissent en 37 High, 28 Medium et 2 Low.

Ce rapport ne porte pas uniquement sur les ressources du lab. Les identifiants de ressources sont utilisés pour distinguer quatre classes. Le reclassement est un traitement local du rapport historique, pas un nouveau scan.

![Périmètres Prowler](figures/02_prowler_perimetre.png)

*Figure 3. Reclassement historique du 17 novembre. Le filtrage UID affiné exclut un diagnostic PASS d’abonnement lié au workspace : 32 résultats du lab au lieu de 33 ; voir sections 5.2 et 13.6.*

### 5.2 Résultats attribuables aux ressources du lab

Le filtrage est désormais fondé sur le champ UID de la ressource contrôlée, contenant exactement le groupe rg-azpathguard-lab. La première sélection de 33 lignes examinait l’ensemble des données du résultat : elle incluait un diagnostic d’abonnement PASS dont les paramètres mentionnaient le workspace du lab. Ce diagnostic ne porte pas sur une ressource située dans ce groupe et est désormais présenté hors du benchmark des ressources du lab.

Le périmètre initial affiné comprend 32 résultats : 15 PASS et 17 FAIL, dont 8 High, 8 Medium et 1 Low. Les familles de contrôles échoués sont le stockage (12), le Key Vault (3) et le réseau (2). Le rapport durci comprend 33 résultats du lab : 17 PASS et 16 FAIL. Les contrôles globaux du tenant et de l’abonnement sont conservés comme contexte, sans les confondre avec ce benchmark.

Les 32 paires contrôle/ressource communes présentent 15 PASS stables, 15 FAIL stables et deux transitions FAIL vers PASS. Les corrections sont network_ssh_internet_access_restricted et storage_blob_public_access_level_is_disabled. Aucun PASS vers FAIL n’est observé sur ces paires. Le contrôle supplémentaire keyvault_non_rbac_secret_expiration_set est FAIL après durcissement ; comme il ne figurait pas avant, il n’est pas présenté comme une régression démontrée. La comparaison détaillée figure en section 13.6.

Un contrôle échoué n’établit pas, à lui seul, une possibilité d’exploitation. Une absence de résultat ne vaut pas conformité.

## 6 Comparaison des outils et analyse d’un constat

Les outils sont complémentaires, mais leurs unités diffèrent. Les contrôles Checkov et les résultats Prowler portent sur des configurations ; AzPathGuard compte des parcours dans un graphe. Ils ne doivent ni être additionnés, ni être utilisés comme une mesure de supériorité basée sur leurs seuls volumes.

![Comparaison corrigée](figures/03_comparaison.png)

*Figure 4. Comparaison historique du 17 novembre : résultats rattachés au lab. Cette figure ne représente pas un nouveau scan Prowler après application.*

### 6.1 Exemple du SSH exposé

Checkov signale CKV_AZURE_10 et Prowler signale network_ssh_internet_access_restricted dans les résultats du lab. AzPathGuard utilise l’exposition SSH comme une condition de point d’entrée, puis la relie à l’accès réseau interne et aux permissions de l’identité applicative. La restriction du SSH externe coupe les chemins concernés depuis Internet dans le plan durci.

Cette analyse repose sur des hypothèses : une joignabilité SSH ne prouve pas une compromission, et le mouvement latéral suppose un moyen d’authentification ou d’exploitation. Les droits effectifs sur les plans de contrôle et de données doivent aussi être explicités pour interpréter les transitions liées aux rôles. Un rôle large ne constitue pas une preuve de lecture directe de toute donnée.

### 6.2 Cas du rôle Contributor

Dans les scans retenus, l’attribution Contributor de l’identité de vm-app n’est pas signalée comme le défaut discuté dans les chemins du modèle. Cette observation concerne les contrôles exécutés, pas une incapacité universelle de Checkov ou Prowler. Le modèle apporte le contexte de propagation des permissions. Sa portée et ses simplifications doivent rester visibles.

## 7 Couverture et qualité des journaux

La matrice historique couvre six règles et cinq tables distinctes. AzureActivity alimente deux règles. Trois tables disposent de données et deux sont vides ; quatre règles sur six disposent donc d’une table alimentée dans cette mesure. Ce rapport décrit la disponibilité des sources, pas un taux de détection des attaques.

![Couverture historique](figures/04_journaux.png)

*Figure 5. Mesure historique du 7 novembre 2026. La nouvelle mesure du 18 novembre est présentée dans la section 13.*

Syslog nécessite une collecte Linux adaptée ; AADManagedIdentitySignInLogs nécessite la collecte des journaux d’identités managées. Une table alimentée doit contenir les opérations, les champs et les ressources attendus. La synchronisation locale des règles avec la master fournie corrige l’écart des quatre fichiers qui ciblaient encore des noms d’exemple. Elle n’atteste pas la version actuellement déployée dans Sentinel.

Le script corrigé ajoute une fenêtre explicite et distingue PRESENTE, VIDE, ABSENTE et ERREUR. Une erreur de session, d’autorisation ou de format n’est plus assimilée à une absence de table. Les CSV sont produits avec le module csv, afin de conserver correctement les messages contenant des virgules ou sauts de ligne.

![États de collecte](figures/09_erreurs_collecte.png)

*Figure 6. Sémantique du script corrigé, validée par des tests de réponses simulées.*

### 7.1 Capture Azure historique retrouvée

![Capture Azure originale](figures/11_capture_azure_historique.png)

*Figure 7. Capture originale extraite du rapport technique, figure 102, conservée sans retouche. Elle montre 11 lignes StorageBlobLogs, 10 AzureDiagnostics et 75 AzureActivity le 6 novembre. La légende du rapport technique indiquait 15 pour AzureActivity ; l’image affiche 75. Cette observation est distincte de la matrice du 7 novembre.*

## 8 Traçabilité et attribution des actions

Le CSV historique comporte 91 écritures ou suppressions retenues. Le recomptage confirme 89 opérations sous compte-projet et 2 sous identite-1, du 5 au 7 novembre 2026 UTC. Le partage du compte principal limite l’attribution individuelle ; il ne permet pas d’affirmer quelle personne a exécuté chaque action.

![Traçabilité](figures/05_tracabilite.png)

*Figure 8. Volumes vérifiés dans le CSV ; les acteurs sont pseudonymisés.*

Le chiffre de 589 événements lus figurait dans le chapitre fourni, mais l’export brut disponible ne contient que 50 événements. Ce total n’est donc pas repris comme un volume indépendamment vérifié. Le nouveau script exporte le nombre lu, la fenêtre, le plafond et le statut des opérations. Il signale une exhaustivité non garantie lorsque le plafond est atteint. Le mode de rejeu local est étiqueté comme archive.

Les recommandations sont de séparer l’identité d’audit de l’identité de déploiement et de conserver la provenance des extractions. Les corrections n’ont créé aucun compte et n’ont modifié aucun rôle Azure.

## 9 Registre des risques et risque résiduel

Les quatre risques existants sont considérés validés, conformément à la confirmation de l’utilisatrice. Les descriptions, justifications, responsables et dates au 31 décembre 2026 sont conservés. Les risques concernent le SSH exposé, l’accès public au stockage, les protections du Key Vault et le rôle Contributor.

Le contrôle strict refuse un fichier absent, un registre vide, des champs obligatoires manquants, une date invalide et les doublons. Une date d’expiration est incluse : le risque devient expiré le lendemain de l’échéance. Les contrôles ne modifient pas les données du registre.

![Contrôle du registre](figures/06_registre.png)

*Figure 9. Le contrôle après échéance est un rejeu de test, pas une modification de la décision d’acceptation.*

L’option --risk-register est intégrée à la CLI. Elle valide le registre, signale les expirations et affiche les liens documentaires explicites. Elle ne neutralise pas la criticité ni le seuil de blocage. Une erreur de registre renvoie 2 ; une expiration renvoie 1.

Le plan durci conserve l’accès fonctionnel de l’identité de vm-app au Key Vault, score interne 70 et technique T1555.006. La surveillance des lectures ne supprime pas cet accès. Le risque résiduel est documenté séparément ; aucun nouveau responsable, signature ou terme d’acceptation distinct n’est inventé. Le lien RISK-003 au Key Vault est un lien de contexte, pas une exemption de tous les chemins vers cet actif.

![Registre et CI](figures/08_registre_ci.png)

*Figure 10. Rejeu local sur fixture : la présence d’un registre valide n’efface pas le chemin critique.*

## 10 Corrections et vérification logicielle

| Composant | Correction réalisée |
|---|---|
| Comparaison | En-têtes réels 7/1, deux états, gravité inconnue, périmètre Prowler et preuves manquantes |
| Couverture | Erreurs distinctes des absences, fenêtre explicite, formats de réponse, CSV fiable |
| Traçabilité | Statuts, plafond, métadonnées, rejeu distinct et commande sans shell |
| Registre | YAML strict, champs/date/doublons, chemin par défaut et non-mutation |
| CLI | Option --risk-register, liens documentaires et conservation du blocage |
| Règles KQL | Alignement local sur les fichiers master fournis |
| Documentation | README reproductible et limites explicites |

![Tests](figures/07_tests.png)

*Figure 11. Preuve historique de 116 tests au 17 novembre ; onze tests supplémentaires de comparaison Prowler portent la suite à 127 tests au 18 novembre (sortie jointe).*

Les 51 cas supplémentaires par rapport aux 76 tests initiaux couvrent les défauts constatés. Onze nouveaux cas vérifient le rapprochement Prowler par contrôle et ressource, les doublons, les changements de version et les ressources absentes. Les tests de collecte utilisent des réponses simulées ; ils ne prouvent pas la collecte actuelle. Le résultat n’est pas une mesure de couverture du code à 80 %. La copie de travail et les correctifs sont livrés pour intégration, sans modification du dépôt d’origine.

## 11 Bilan au regard des exigences

| Exigence | État démontré | Limite restante |
|---|---|---|
| EA1 Checkov | Deux états réexécutés, JSON et différences conservés | Analyse .tf au lieu des plans JSON |
| EA2 Prowler | Deux scans OCSF, ressources du lab isolées et 32 paires communes | Un contrôle supplémentaire après ; contexte global séparé |
| EA3 Comparaison | Script corrigé, résultats des deux états | Interprétation contextuelle des parcours |
| EA4 Journaux | Historique et mesure actuelle de cinq tables sur 24 h | Deux tables sans événement ; causes non démontrées |
| EA5 Traçabilité | 91 lignes recomptées, export amélioré | Total brut 589 non reproduit |
| EA6 Risques | Registre validé, contrôle strict et intégration CLI | Liens documentaires sans exceptions CI automatiques |
| EA7 Rapport | Rapport actualisé, captures réelles et provenance | Recommandations et limites conservées ; GitHub non publié |

Les deux scans Prowler sont disponibles et rapprochés sur les mêmes ressources. Le second suit le déploiement annoncé et les changements de paramètres constatés dans Azure. Les analyses de plans et les audits de l’environnement déployé restent des preuves de nature différente.

## 12 Conclusion et recommandations

L’audit établit deux corrections cohérentes entre le code et les observations Azure : restriction du SSH externe et suppression de l’accès anonyme aux blobs. Checkov gagne deux contrôles réussis. Prowler confirme deux transitions FAIL vers PASS sur les 32 mêmes paires contrôle/ressource : 17 échecs deviennent 15 sur ce périmètre constant. Le second rapport comporte aussi un contrôle Key Vault supplémentaire échoué, soit 16 échecs au total sur ses 33 résultats du lab.

Le portail n’affiche aucune attribution de rôle pour vm-app dans les deux vues consultées. Cela renforce le constat de retrait d’une attribution Contributor visible, sans prouver l’absence de tous droits possibles ou de politiques d’accès Key Vault. Le résultat de chemins résiduels reste celui du modèle archivé jusqu’à une nouvelle analyse du plan correspondant au déploiement réel.

Les recommandations prioritaires sont de remplacer le CIDR SSH d’exemple par une plage d’administration réelle, vérifier les collectes Linux et Entra ID, traiter les contrôles Key Vault et stockage restant échoués et conserver des identités distinctes pour l’audit et le déploiement. Les tables Syslog et AADManagedIdentitySignInLogs sont interrogeables mais sans événement sur 24 heures : leur cause reste à diagnostiquer.

Le registre demeure validé selon la confirmation de l’utilisatrice ; aucune nouvelle signature ou acceptation n’est inventée. Les fichiers préparés pour GitHub excluent les rapports cloud bruts et l’état Terraform. Leur intégration doit préserver les changements récents de la binôme. Aucun push ni merge n’a été effectué.

## 13 Vérification après déploiement du 18 novembre 2026

### 13.1 État de configuration constaté

Le déploiement a été effectué par la binôme, selon la déclaration de l’utilisatrice. Les captures suivantes sont des lectures du portail Azure après actualisation. Elles attestent les paramètres affichés, sans constituer un test d’exploitation ou de connexion. Les captures avant ont été conservées avant l’annonce du durcissement ; aucun retour à une configuration vulnérable n’a été effectué.

| Objet | Avant conservé | Après constaté | Interprétation |
|---|---|---|---|
| NSG web / SSH | Toute source, TCP 22, priorité 100 | 203.0.113.0/24, TCP 22, priorité 100 | Exposition réduite ; CIDR d’exemple à remplacer par une plage d’administration réelle |
| Compte de stockage | Accès anonyme activé | Accès anonyme désactivé | Les lectures anonymes sont interdites au niveau du compte |
| Conteneur | Ancien accès public attesté historiquement | Privé | Le conteneur ne permet plus l’accès anonyme configuré auparavant |
| Identité de vm-app | Identité du projet | Toujours activée | L’activation n’atteste pas un rôle RBAC |

![NSG avant](captures/avant/01_AVANT_NSG_SSH.jpg)

*Figure 12. Avant : règle allow-ssh-internet depuis n’importe quelle source.*

![NSG après](captures/apres/01_nsg_ssh_admin.jpg)

*Figure 13. Après : règle allow-ssh-admin limitée à 203.0.113.0/24. Cette plage est documentaire, pas une adresse d’administrateur vérifiée.*

![Compte de stockage avant](captures/avant/02_AVANT_Stockage_Anonyme.jpg)

*Figure 14. Avant : accès anonyme activé au niveau du compte de stockage.*

![Compte de stockage après](captures/apres/02_stockage_anonyme_desactive.jpg)

*Figure 15. Après : accès anonyme aux objets blob désactivé.*

![Conteneur privé](captures/apres/03_stockage_conteneur_prive.jpg)

*Figure 16. Après : conteneur donnees-sensibles privé. La date de dernière modification affichée est le 18 novembre 2026 à 00:54:16.*

### 13.2 Vérification des permissions de vm-app

L’identité managée affectée par le système reste activée. Dans la page IAM du groupe rg-azpathguard-lab, le filtre vm-app ne retourne aucune attribution. La page de rôles ouverte depuis l’identité du principal ne retourne pas non plus d’attribution dans l’abonnement sélectionné. Ces deux lectures convergent vers l’absence d’une attribution Contributor visible pour cette identité dans le périmètre consulté.

La formulation retenue reste « aucune attribution affichée ». Azure précise que les attributions non lisibles peuvent ne pas apparaître. Cette observation n’est pas une preuve universelle d’absence de droits : elle ne couvre pas les autorisations Key Vault par politiques d’accès, les autres identités, ni tout mécanisme d’autorisation non affiché. Le rapport historique de chemins conserve donc son statut de résultat de modèle, sans réévaluation automatique du risque résiduel.

![Identité système activée](captures/apres/04_vm_app_identite_active.jpg)

*Figure 17. Identité managée système de vm-app activée.*

![Filtre IAM du groupe](captures/apres/05_IAM_RG_vm_app_aucun_resultat.jpg)

*Figure 18. Page IAM du groupe, recherche vm-app : aucun résultat affiché.*

![Rôles du principal](captures/apres/05b_roles_principal_aucune_attribution.jpg)

*Figure 19. Page des attributions ouverte depuis l’identité de vm-app : aucune attribution trouvée pour l’abonnement sélectionné, avec la réserve de visibilité signalée par Azure.*

### 13.3 Couverture actuelle des journaux

Une requête KQL a interrogé séparément les cinq tables sur la même fenêtre glissante de 24 heures, puis réuni leurs agrégats. Toutes les tables sont interrogeables : une table vide n’a pas été confondue avec une table absente ou un refus d’accès. Les valeurs sont celles de la mesure datée du 18 novembre, pas des compteurs permanents.

| Table | Événements sur 24 h | Dernier événement UTC | État |
|---|---:|---|---|
| AADManagedIdentitySignInLogs | 0 | Aucun sur la fenêtre | VIDE |
| AzureActivity | 57 | 18/11/2026 01:04:12.153 | PRESENTE |
| AzureDiagnostics | 21 | 18/11/2026 01:04:13.679 | PRESENTE |
| StorageBlobLogs | 63 | 18/11/2026 09:51:03.761 | PRESENTE |
| Syslog | 0 | Aucun sur la fenêtre | VIDE |

![Couverture actuelle](captures/apres/06_couverture_5_tables_24h.jpg)

*Figure 20. Résultat réel de la requête : trois tables alimentées et deux sans événement sur 24 heures.*

Ces zéros ne suffisent pas à déterminer la cause : absence d’activité correspondante, collecte non configurée, association de règle de collecte, agent ou diagnostic Entra ID doivent être distingués. L’augmentation de StorageBlobLogs n’est pas présentée comme un gain de sécurité, car les consultations d’audit peuvent elles-mêmes générer des événements.

### 13.4 Nouveau scan Prowler après durcissement

La version Prowler 5.48.0 est identifiée dans les métadonnées des deux rapports. Le scan utilise --az-cli-auth, l’abonnement autorisé, --azure-resource-group rg-azpathguard-lab, le référentiel cis_6.0_azure et les formats JSON OCSF, CSV et HTML. Le paramètre de groupe n’empêche pas tous les contrôles globaux d’apparaître : le rapport est donc filtré localement par UID de ressource avant comparaison.

Une première tentative depuis l’environnement d’assistance s’est arrêtée avant les contrôles, car Azure CLI ne pouvait pas écrire son fichier de session az.sess. L’utilisatrice a ensuite exécuté la même commande depuis son terminal habituel avec PYTHONIOENCODING=utf-8 et --no-banner. La sortie fournie annonce 87 contrôles exécutés et un scan terminé. Le fichier OCSF contient 86 résultats : 20 PASS et 66 FAIL, répartis globalement en 35 High, 29 Medium et 2 Low pour les échecs. Le nombre de contrôles exécutés et le nombre de résultats ne sont pas des unités interchangeables.

L’OCSF durci est importé et comparé au rapport initial historique. Aucun message d’erreur de collecte n’apparaît dans la sortie fournie ; cela ne démontre pas une couverture universelle de tous les services du tenant. Les rapports bruts restent privés et exclus de GitHub.

Le script compare_prowler.py rapproche les paires identifiant de contrôle / UID de ressource après normalisation. Les doublons et les états inconnus provoquent un arrêt explicite. Une ligne absente n’est jamais considérée comme corrigée, et les états MANUAL ou MUTED ne deviennent pas PASS. Les identifiants de ressources dans les tableaux partagés sont remplacés par des pseudonymes stables.

### 13.5 Bilan de la clôture documentaire

| Action | État |
|---|---|
| Captures de configuration avant/après | Conservées et intégrées |
| Identité et rôles visibles de vm-app | Identité et deux vues IAM capturées ; limites explicites |
| Couverture actuelle des cinq tables | Mesurée sur 24 heures ; trois alimentées et deux vides |
| Correctifs et comparaison robuste | 127 tests passent, dont onze nouveaux cas Prowler |
| Scan Prowler durci | Terminé dans le terminal utilisateur ; OCSF importé |
| Comparaison Prowler | 32 paires communes ; deux FAIL vers PASS, aucun PASS vers FAIL |
| Contrôle supplémentaire après | Une ligne Key Vault FAIL, non comparable à l’état initial |
| CIDR SSH réel et collecte des tables vides | Recommandations ouvertes, non modifiées par l’auditeur |
| Intégration GitHub | Surcouche et patch préparés ; aucun push ni merge |

La clôture documentaire ne signifie pas que tous les contrôles de sécurité sont conformes. Les risques résiduels, la plage SSH d’exemple, les sources de journaux vides et les limites de preuve restent visibles. La trace détaillée de 91 modifications demeure historique ; elle n’est pas présentée comme une nouvelle extraction du 18 novembre.

### 13.6 Nouveau résultat Prowler importé

Prowler: comparaison sur le même laboratoire

| État | Résultats rattachés au lab | PASS | FAIL |
|---|---:|---:|---:|
| Initial historique | 32 | 15 | 17 |
| Après durcissement | 33 | 17 | 16 |

Paires contrôle/ressource communes : 32.
Uniquement avant : 0 ; uniquement après : 1.

| Transition sur les paires communes | Nombre |
|---|---:|
| FAIL->FAIL | 15 |
| FAIL->PASS | 2 |
| PASS->PASS | 15 |

## Détail pseudonymisé

| Contrôle | Ressource | Avant | Après |
|---|---|---|---|
| keyvault_logging_enabled | resource-295e65a99a51 | PASS | PASS |
| keyvault_private_endpoints | resource-295e65a99a51 | FAIL | FAIL |
| keyvault_rbac_enabled | resource-295e65a99a51 | FAIL | FAIL |
| keyvault_recoverable | resource-295e65a99a51 | FAIL | FAIL |
| network_http_internet_access_restricted | resource-a4189182fcb8 | PASS | PASS |
| network_http_internet_access_restricted | resource-bdf00ccda3a8 | PASS | PASS |
| network_rdp_internet_access_restricted | resource-a4189182fcb8 | PASS | PASS |
| network_rdp_internet_access_restricted | resource-bdf00ccda3a8 | PASS | PASS |
| network_ssh_internet_access_restricted | resource-a4189182fcb8 | PASS | PASS |
| network_ssh_internet_access_restricted | resource-bdf00ccda3a8 | FAIL | PASS |
| network_subnet_nsg_associated | resource-a2bb7da16aed | PASS | PASS |
| network_subnet_nsg_associated | resource-38d1a74908b1 | PASS | PASS |
| network_udp_internet_access_restricted | resource-a4189182fcb8 | PASS | PASS |
| network_udp_internet_access_restricted | resource-bdf00ccda3a8 | PASS | PASS |
| network_vnet_ddos_protection_enabled | resource-165929f914d1 | FAIL | FAIL |
| storage_account_key_access_disabled | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_account_public_network_access_disabled | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_blob_public_access_level_is_disabled | resource-58d9d6c497e9 | FAIL | PASS |
| storage_blob_versioning_is_enabled | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_cross_tenant_replication_disabled | resource-58d9d6c497e9 | PASS | PASS |
| storage_default_network_access_rule_is_denied | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_default_to_entra_authorization_enabled | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_ensure_azure_services_are_trusted_to_access_is_enabled | resource-58d9d6c497e9 | PASS | PASS |
| storage_ensure_file_shares_soft_delete_is_enabled | resource-0256b8244465 | PASS | PASS |
| storage_ensure_minimum_tls_version_12 | resource-58d9d6c497e9 | PASS | PASS |
| storage_ensure_private_endpoints_in_storage_accounts | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_ensure_soft_delete_is_enabled | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_geo_redundant_enabled | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_infrastructure_encryption_is_enabled | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_key_rotation_90_days | resource-58d9d6c497e9 | FAIL | FAIL |
| storage_secure_transfer_required_is_enabled | resource-58d9d6c497e9 | PASS | PASS |
| storage_smb_channel_encryption_with_secure_algorithm | resource-0256b8244465 | FAIL | FAIL |

Une ligne absente du second scan n’est jamais considérée comme corrigée. Vérifier les erreurs de collecte et les droits avant d’interpréter les écarts.

Le tableau importé constitue la comparaison actuelle. Les métadonnées de provenance conservent les empreintes des deux sources ; les données cloud brutes ne sont pas incluses dans le dossier GitHub.

## Annexes techniques

### A Exécuter les vérifications locales

Depuis la racine de la copie corrigée :

```powershell
python -m pytest -q tests audit/scripts
python audit/scripts/check_expiry.py --today 2026-11-17
python -m azpathguard tests/fixtures/plan_hardened.json `
  --entry internet --risk-register audit/risk-register/risks.yaml
```

Le README décrit les paramètres des scans et les codes de sortie. Les noms entre chevrons doivent être remplacés dans les commandes cloud sans publier les valeurs sensibles.

### B Suivi des preuves cloud

1. Groupe du lab accessible dans le portail : vérifié.
2. Attributions IAM effectives et portée des permissions d’audit.
3. Couverture de cinq tables sur 24 heures : mesure datée conservée en section 13.
4. Version réellement déployée des règles Sentinel.
5. Nouvelle extraction de traçabilité, avec nombre d’événements et plafond.

Les captures doivent masquer les identifiants, e-mails, IP publiques et valeurs sensibles. Les images exposant ces données dans le rapport technique n’ont pas été reprises. La capture originale sélectionnée ne montre pas ces identifiants.

### C Sources

- [S1] Checkov, CLI Command Reference : https://www.checkov.io/2.Basics/CLI%20Command%20Reference.html
- [S2] Prowler, Azure Authentication : https://docs.prowler.com/user-guide/providers/azure/authentication
- [S3] Prowler, Azure Resource Group Scope : https://docs.prowler.com/user-guide/providers/azure/resource-groups
- Cahier des charges Partie Audit AzPathGuard, quatre pages, fourni avec le projet.
- Rapport_AzPathGuard.docx et chapitre Audit fournis ; les chiffres ont été recoupés avec les pièces disponibles.
- JSON Checkov réexécutés ; rapport Prowler OCSF original ; matrice et CSV historiques ; rapports de chemins et sorties de tests.

Les empreintes des pièces livrées et les légendes des figures sont incluses dans le dossier de preuves.
