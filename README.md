# AzPathGuard

![CI](https://github.com/gaamoussifatimazohra/AzPathGuard/actions/workflows/azpathguard.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.12-blue)
![Terraform](https://img.shields.io/badge/IaC-Terraform-7B42BC)
![Azure](https://img.shields.io/badge/cloud-Azure-0078D4)

**Analyse proactive des chemins d'attaque dans Azure à partir d'Infrastructure as Code :
blocage en CI et génération automatique de règles de détection.**


## Le problème

Une seule mauvaise configuration (port ouvert, rôle trop large, secret exposé) peut ouvrir un
chemin complet jusqu'aux données sensibles. Les outils existants détectent surtout des erreurs
isolées, ou analysent les chemins d'attaque *après* le déploiement.

**AzPathGuard agit avant le déploiement** : il transforme un plan Terraform en graphe d'attaque,
bloque les chemins critiques dans la CI et génère les règles de détection pour ceux qui restent.

## Comment ça marche

![Architecture fonctionnelle d'AzPathGuard](docs/img/architecture-azpathguard.png)

## Le laboratoire Azure

L'outil est validé sur une infrastructure Azure réelle déployée par Terraform (région Sweden Central) :
deux VM, deux NSG, un compte de stockage, un Key Vault, Log Analytics et Microsoft Sentinel.

![Architecture du laboratoire Azure](docs/img/architecture-lab.png)

Le graphe d'attaque calculé sur le plan Terraform réel de la version vulnérable :

![Graphe d'attaque du plan vulnérable](docs/img/graphe-vulnerable.png)

## Résultats

Mesurés sur les **plans Terraform réels** (vulnérable puis durci) :

| Indicateur | Vulnérable | Durci |
|---|---|---|
| Chemins d'attaque | 7 | 1 (−86 %) |
| Chemins depuis Internet | 4 | 0 |
| Chemins depuis une identité compromise | 3 | 1 |
| Chemins CRITICAL | 7 | 1 |
| Actifs sensibles atteints | 2 | 1 |

![Tableau avant/après](docs/img/avant-apres.png)

Le chemin résiduel (identité de `vm-app` → Key Vault, T1555.006) correspond à un accès fonctionnel
de l'application. Il est justifié et surveillé par une règle Sentinel validée par une attaque rejouée.

> Le durcissement a été appliqué sur Azure par Terraform (0 ajout, 4 modifications, 1 suppression).
> Les chemins n'ont pas été recalculés depuis l'état déployé : la comparaison 7 → 1 porte sur les plans.

Rapport des 7 chemins CRITICAL du plan vulnérable (code de sortie 1) :

![Rapport des chemins](docs/img/rapport-chemins.png)

## Fonctionnalités

- Lecture d'un plan Terraform au format JSON (`terraform show -json`)
- Graphe avec plusieurs types de nœuds et d'arêtes (réseau, NSG, VM, identité, rôles, Storage, Key Vault)
- Accessibilité réseau déduite des règles NSG (priorités, Deny, plages de ports)
- Scénarios : exposition depuis Internet, mouvement latéral (T1021.004), élévation de privilèges RBAC
  (T1098.003), rebond via un secret Key Vault
- Score par chemin (exposition, privilège, brièveté) et technique MITRE ATT&CK associée
- Rapport classé et schéma Graphviz
- Garde-fou CI : code de sortie 1 au-dessus d'un seuil de criticité
- Génération de 6 règles KQL, déployables dans Microsoft Sentinel par Terraform

## Installation

Prérequis : Python 3.12 et [Graphviz](https://graphviz.org/download/) (pour le schéma PNG).

```bash
git clone https://github.com/gaamoussifatimazohra/AzPathGuard.git
cd AzPathGuard
python -m venv .venv
.venv\Scripts\activate        # Windows (Linux/macOS : source .venv/bin/activate)
pip install -r requirements.txt
python -m pytest -q
```

## Utilisation

**1. Analyser un plan**
```bash
python -m azpathguard plan.json --fail-on HIGH --entry internet --report out/graph
```
- `--fail-on HIGH` : code de sortie 1 si un chemin HIGH ou CRITICAL existe (0 sinon, 2 en cas d'erreur)
- `--entry internet` : seulement les chemins partant d'Internet (par défaut : tous les points d'entrée)
- `--max-hops` : nombre maximal de sauts d'un chemin (6 par défaut)
- `--report` : écrit le rapport texte, le fichier DOT et l'image PNG

**2. Comparer avant / après durcissement**
```bash
python -m azpathguard.compare plan_vulnerable.json plan_durci.json
```

**3. Générer les règles KQL**
```bash
python -m azpathguard.kql plan.json detections
```

**4. Produire un plan depuis Terraform**
```bash
cd terraform
terraform init
terraform plan -out=tfplan
terraform show -json tfplan > ../plan.json
```
Version durcie : `terraform plan -var="hardened=true"`.
Un fichier `terraform.tfvars` (non versionné) doit définir l'abonnement Azure et `budget_email`.

## Règles de détection générées

Six règles KQL (dossier [`detections/`](detections/)) couvrent les techniques MITRE ATT&CK :
T1021.004, T1078.004, T1133, T1530, T1552.005, T1555.006. Elles sont déployées dans Sentinel
par Terraform (`detections/sentinel_rules.tf`).

**Trois règles sont validées par une attaque rejouée** sur le laboratoire :

| Technique | Attaque rejouée | Source |
|---|---|---|
| T1530 | Lecture anonyme d'un blob public | StorageBlobLogs |
| T1555.006 | Lecture d'un secret Key Vault | AzureDiagnostics |
| T1133 | Création d'une règle NSG SSH ouverte à `*` | AzureActivity |

![T1530 détectée](docs/img/kql-t1530.png)
![T1555.006 détectée](docs/img/kql-t1555.png)
![T1133 détectée](docs/img/kql-t1133.png)

La validation de T1133 a révélé un défaut du générateur : le corps de la requête figure dans
l'événement `Start` du journal d'activité, pas dans `Success`. Le modèle a été corrigé
(Start + jointure sur `CorrelationId`).

## Audit de sécurité du laboratoire

L'audit porte sur sept axes : audit du code (Checkov), audit Azure (Prowler, CIS Azure 6.0),
comparaison avec AzPathGuard, couverture des journaux, traçabilité des actions, registre des risques
et recommandations.

### Checkov et Prowler, avant et après durcissement

| Outil | Périmètre | Avant durcissement | Après durcissement |
|---|---|---|---|
| Checkov 3.4.3 | 23 ressources Terraform | 31 PASS / 21 FAIL | 33 PASS / 19 FAIL |
| Prowler 5.48.0 | 32 paires contrôle–ressource | 15 PASS / 17 FAIL | 17 PASS / 15 FAIL |

![Résumé Checkov](docs/img/checkov-resume.png)

Deux contrôles passent de FAIL à PASS dans les deux outils : SSH ouvert à Internet (`nsg-web`)
et accès public aux blobs. Le durcissement a été appliqué sur Azure par Terraform (0 ajout,
4 modifications, 1 suppression) et vérifié dans le portail : SSH limité à une plage, accès anonyme
désactivé, conteneur privé, rôle Contributor de `vm-app` retiré.

### Complémentarité avec AzPathGuard

Checkov et Prowler signalent des défauts isolés. AzPathGuard montre quels défauts s'enchaînent en un
chemin complet vers les données. Les compteurs des trois outils mesurent des objets différents et ne
s'additionnent pas.

### Couverture des journaux

Les six règles KQL reposent sur cinq tables. Mesure sur 24 heures après durcissement :
`AzureActivity` (57 événements), `AzureDiagnostics` (21) et `StorageBlobLogs` (63) sont alimentées ;
`Syslog` et `AADManagedIdentitySignInLogs` sont vides. Une table alimentée prouve que la source
existe, pas que la règle détecte correctement.

### Traçabilité et registre des risques

- Export historique pseudonymisé de 91 opérations d'écriture ou de suppression du journal d'activité,
  avec chronologie. Le compte du projet étant partagé, le journal ne permet pas d'attribuer chaque
  action à une personne : une identité d'audit distincte est recommandée.
- Registre de 4 risques acceptés (exposition SSH, stockage public, protections Key Vault, rôle
  Contributor), chacun avec un responsable et une échéance au 31/12/2026.

### Recommandations

Remplacer le CIDR SSH d'exemple, diagnostiquer les deux tables vides, qualifier les échecs
persistants (Key Vault, stockage) un par un, séparer les identités d'audit et de déploiement,
puis recalculer les chemins depuis le plan du déploiement courant.

## Intégration continue

Le workflow GitHub Actions comporte trois jobs :
1. **Tests unitaires** (pytest, 71 tests)
2. **Analyse du plan durci** : échoue si un chemin HIGH ou CRITICAL est détecté depuis Internet
3. **Le garde-fou bloque le plan vulnérable** : vérifie que ce plan est refusé (code 1)

![CI : blocage du plan vulnérable](docs/img/ci-blocage.png)
![CI entièrement verte](docs/img/ci-verte.png)

La CI analyse des plans de référence (`tests/fixtures/`). L'analyse du vrai plan se fait en local.

## Structure du projet

```
azpathguard/    # outil d'analyse (parser, graphe, chemins, ATT&CK, rapport, KQL)
terraform/      # infrastructure Azure (version vulnérable et version durcie)
detections/     # règles KQL générées et règles Sentinel en Terraform
docs/           # rapports, schémas, tableaux avant/après
tests/          # tests unitaires et plans de référence
.github/        # pipeline GitHub Actions
```


## Sécurité

- Aucun secret dans le dépôt (`terraform.tfvars`, `*.tfstate` et plans réels sont ignorés par git)
- Accès SSH par clé uniquement (`disable_password_authentication = true`)
- Budget Azure avec alertes, déployé par Terraform
- Les attaques ont été rejouées uniquement sur l'environnement de test créé pour ce projet

## LinkedIn

[LinkedIn Fatimazahra](https://www.linkedin.com/in/fatimazohra-g-790a90265)