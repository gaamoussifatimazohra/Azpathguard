# Audit AzPathGuard vérifié

Cette copie réunit master et les scripts d'audit corrigés. Elle n'est pas fusionnée sur GitHub et ne modifie aucun déploiement. Les résultats historiques et les réexécutions locales restent datés et distincts.

[Rapport d’audit actualisé (Markdown)](rapport/Rapport_Audit_AzPathGuard_Actualise.md) · [Rapport PDF](rapport/Rapport_Audit_AzPathGuard_Actualise.pdf) · [Risque résiduel](risk-register/risque_residuel.md)

## Installation

Les versions cibles sont dans requirements.txt, complété par PyYAML 6.0.3. L'environnement réellement vérifié comporte Python 3.12.4, NetworkX 2.6.3, pytest 9.2.0 et PyYAML 6.0.3. NetworkX est différent du gel cible : ne pas présenter cette vérification comme une réinstallation exacte du requirements.txt. Checkov 3.4.3 et Prowler 5.48.0 sont dans des venv séparés.

## EA1 Checkov

Scanner la même copie des fichiers .tf dans les deux états. Les réexécutions donnent 31/21 puis 33/19 sur 30 ressources comptées par scan. Les anciens scans à 13 ou 23 ressources sont distincts.

```powershell
checkov --config-file checkov-config.yaml
checkov --config-file checkov-config.yaml --var-file hard.tfvars
```

Les configurations et extraits sont dans le dossier de preuves livré. Le code 1 signifie ici des contrôles échoués. L'utilisation des .tf au lieu des plans JSON est un écart documenté au cahier des charges.

## EA2 Prowler

Le rejeu local des deux exports archivés Prowler 5.48.0 confirme les résultats du périmètre du lab. Avant durcissement, 15 PASS et 17 FAIL sur 32 résultats. Après, 17 PASS et 16 FAIL sur 33 résultats. Sur les 32 paires contrôle–ressource communes, deux contrôles passent de FAIL à PASS. Un contrôle en échec apparaît uniquement après.

[Comparatif pseudonymisé](rapport/preuves/prowler_avant_apres.md) · [Configuration et procédure](rapport/Configuration_Checkov_Prowler.md)

Cette vérification s'appuie sur les exports archivés. Les exports bruts restent hors Git.

## EA3 Comparaison

Depuis la racine du projet :

```powershell
python audit/scripts/build_comparison.py `
  --checkov-vuln <JSON_INITIAL> `
  --checkov-hardened <JSON_DURCI> `
  --prowler-vuln <OCSF_ORIGINAL> `
  --prowler-resource-group rg-azpathguard-lab `
  --docs-dir docs --output-dir audit/results
```

Les sorties comparison_verified.json et .md incluent les deux états, 7 puis 1 chemin, les gravités non renseignées et les preuves manquantes. Les unités ne sont pas additionnées. Les empreintes des sources sont conservées. Le filtrage local du rapport OCSF n'est pas un nouveau scan Azure.

## EA4 Journaux

```powershell
python audit/scripts/log_coverage.py `
  --workspace-id <WORKSPACE_ID> --hours 24 `
  --detections-dir detections/kql --output-dir audit/log-coverage
```

Statuts PRESENTE, VIDE, ABSENTE et ERREUR. Une erreur de connexion, de droits ou de schéma n'est jamais assimilée à une table absente. Les règles non résolues restent en erreur. Codes : 0 toutes alimentées, 1 lacunes, 2 erreur. Le parseur statique reste limité aux formes de requêtes couvertes ; les exports historiques ne sont pas présentés comme actuels.

## EA5 Traçabilité

```powershell
python audit/scripts/activity_log.py `
  --resource-group rg-azpathguard-lab --days 10 --max-events 1000 `
  --output audit/results/traceabilite.csv
```

Écritures/suppressions réussies uniquement, statut dans le CSV, acteurs pseudonymisés et fichier metadata contenant fenêtre, plafond et avertissement d'exhaustivité. --input permet un rejeu local étiqueté comme archive. Les 91 lignes du CSV historique sont vérifiées ; les 589 événements annoncés ne sont pas reproductibles depuis le seul export brut de 50 événements.

## EA6 Registre

Le registre des quatre risques est déclaré validé conformément à la confirmation d'Omaima. Responsables, justifications et dates sont conservés. Les champs path_* créent des liens documentaires explicites ; ils ne constituent pas des exceptions au contrôle CI.

```powershell
python audit/scripts/check_expiry.py --today 2026-11-17
python -m azpathguard tests/fixtures/plan_vulnerable.json `
  --risk-register audit/risk-register/risks.yaml
```

Dates invalides, fichier absent, registre vide ou identifiants dupliqués : code 2. Risque expiré : code 1. L'échéance est incluse. L'option --risk-register affiche les liens et bloque sur expiration, sans supprimer les chemins ni abaisser leur criticité. Le risque résiduel Key Vault est documenté séparément, sans inventer de nouvelle date d'acceptation.

## Tests

```powershell
python -m pytest -q tests audit/scripts
```

Tests ajoutés : comptage réel, multi-formats, gravité absente, périmètre Prowler, absence de données, réponses Azure, CSV, anonymisation, registre invalide et conservation du seuil CI. Les réponses cloud sont simulées dans les tests, sans attester un état Azure actuel.

## Sécurité et état de finalisation

Ne pas utiliser apply, destroy, import, modification IAM, consentement Graph ou copie de jetons pour produire une preuve. Les commandes Azure des scripts passent par une liste de lecture seule, sans shell=True. Ne pas commiter les fichiers state, tfvars sensibles, plans réels et résultats OCSF bruts. Les captures Azure du 18 novembre sont archivées dans le rapport. Le rejeu local ne vérifie pas l’état actuel du portail. Le blocage local constaté porte sur l'écriture du fichier Azure CLI az.sess, sans preuve d'absence de connexion du compte.
