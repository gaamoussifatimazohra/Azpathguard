# Installation, configuration et exécution des outils d’audit

## Nature des preuves

Les outils étaient déjà installés sur le poste. Les versions vérifiées sont Checkov 3.4.3, Prowler 5.48.0 et Python 3.12.4. Les commandes d’installation ci-dessous sont une procédure reproductible : elles ne sont pas présentées comme une nouvelle installation filmée ou capturée intégralement. Les captures du portail sont dans captures ; les figures de configuration et de résultats sont des restitutions documentaires, dans figures.

## 1. Préparer des environnements séparés sous Windows

Dans un nouveau dossier de travail, sans remplacer les environnements existants :

```cmd
python -m venv .venv-checkov
.venv-checkov\Scripts\python.exe -m pip install checkov==3.4.3
.venv-checkov\Scripts\checkov.exe --version

python -m venv .venv-prowler
.venv-prowler\Scripts\python.exe -m pip install prowler==5.48.0
.venv-prowler\Scripts\prowler.exe --version
```

L’appel par chemin complet évite d’avoir à changer la politique d’exécution PowerShell. Dans l’audit réalisé, les environnements existants venv-azpathguard et venv-prowler ont été utilisés.

## 2. Configurer Checkov pour le benchmark local

Les scans vérifiés utilisent les mêmes neuf fichiers .tf issus de l’archive initiale du projet, copiés dans terraform_scan, sans état Terraform ni tfvars réel. Les résultats ne sont pas prétendus provenir du dernier code de la binôme récupéré sur GitHub après durcissement.

Fichier checkov-config.yaml :

```yaml
directory:
  - terraform_scan
framework:
  - terraform
skip-download: true
output: json
```

Fichier hard.tfvars, limité à ce paramètre non sensible :

```hcl
hardened = true
```

Depuis le dossier contenant cette configuration :

```cmd
.venv-checkov\Scripts\checkov.exe --config-file checkov-config.yaml > checkov_initial.json
.venv-checkov\Scripts\checkov.exe --config-file checkov-config.yaml --var-file hard.tfvars > checkov_durci.json
```

Le premier scan utilise hardened=false par défaut dans cette source archivée. Le second utilise hardened=true. Résultats vérifiés : 31 PASS / 21 FAIL, puis 33 PASS / 19 FAIL, pour 30 ressources dans les deux cas. Deux contrôles sortent des échecs : CKV_AZURE_10 et CKV_AZURE_34. Un code de sortie 1 avec des contrôles échoués ne signifie pas nécessairement une panne de l’outil.

Ces commandes analysent le code .tf. L’écart avec l’exigence d’analyse des plans JSON est explicitement conservé dans le rapport.

## 3. Préparer la connexion Azure pour Prowler

Dans le terminal habituel de l’utilisatrice :

```cmd
az login
az account show --query "{Abonnement:name,Etat:state}" -o table
```

Vérifier l’abonnement autorisé avant le scan. Aucun nouveau rôle ou compte ne doit être créé pour la seule capture. L’audit utilise la session existante ; il ne prouve pas que ses droits correspondent au minimum nécessaire. Le message local az.sess rencontré par l’assistant est distinct d’un refus RBAC Azure.

## 4. Exécuter le scan après durcissement

Le groupe du lab est rg-azpathguard-lab. Dans la commande ci-dessous, remplacer SUBSCRIPTION_ID par l’abonnement autorisé et choisir le chemin de l’environnement installé. Ne pas ajouter --fixer, --push-to-cloud ni une option de validation de secrets.

```cmd
set PYTHONIOENCODING=utf-8
.venv-prowler\Scripts\prowler.exe azure --az-cli-auth --subscription-id SUBSCRIPTION_ID --azure-resource-group rg-azpathguard-lab --compliance cis_6.0_azure --output-formats json-ocsf csv html --output-filename prowler_hardened --output-directory audit\prowler\raw\hardened --no-color --no-banner
```

L’exécution réelle du 18 novembre, faite dans le terminal habituel de l’utilisatrice, est terminée : 87 contrôles exécutés et 86 résultats OCSF, avec 20 PASS et 66 FAIL au niveau global. Les résultats contiennent encore des contrôles globaux malgré le paramètre de groupe ; il faut les séparer du benchmark du lab.

Le rapport OCSF durci contient 33 résultats directement associés à des UID de ressources du lab : 17 PASS et 16 FAIL. Les formats CSV et HTML et le CSV CIS ont également été produits. Un code de sortie 3 Prowler peut signaler des contrôles échoués ; vérifier le message de fin et les fichiers avant de parler d’échec d’exécution.

## 5. Comparer le même périmètre

```cmd
python audit\scripts\compare_prowler.py --before audit\prowler\raw\vuln\initial.ocsf.json --after audit\prowler\raw\hardened\prowler_hardened.ocsf.json --resource-group rg-azpathguard-lab --output-dir audit\rapport\preuves\prowler
```

Sur les 32 paires communes : 15 PASS stables, 15 FAIL stables et deux FAIL vers PASS. Les deux corrections sont le SSH exposé et l’accès anonyme aux blobs. Une ligne Key Vault FAIL est uniquement présente après et n’est pas transformée en régression démontrée. Aucune ligne absente n’est transformée en PASS.

## 6. Captures et GitHub

- Les captures du portail sont conservées dans leur résolution native ; le bandeau contenant l’adresse du compte est exclu par recadrage au moment de la capture.
- Le nouveau scan utilisateur est prouvé par son OCSF et la sortie transmise, et non par une fausse capture de terminal reconstruite.
- Les figures Checkov/Prowler sont des tableaux de données vérifiées ; elles sont étiquetées comme documentaires.
- Les fichiers bruts Prowler, les états Terraform, tfvars réels, clés et journaux contenant des données personnelles ne doivent pas être versionnés.
- Les résumés pseudonymisés, le code, les tests et les captures revues peuvent être intégrés sur une branche d’audit après examen des différences.
