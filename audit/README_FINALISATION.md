# Finalisation de la partie audit

Ce dossier est une surcouche à intégrer au dépôt existant après revue, pas un nouveau déploiement Azure.

## Contenu vérifié
- Rapport actualisé et captures réelles du portail, sans bandeau du compte.
- Résultats locaux Checkov et historiques Prowler explicitement datés.
- Scripts d’audit fiabilisés, registre strict, CLI et onze tests supplémentaires de comparaison Prowler.
- Suite locale : 127 tests réussis. Les tests de réponses cloud sont simulés.
- Les figures du dossier figures sont documentaires ; celles de captures sont de vraies captures du portail.

## Prowler durci
Le scan durci est terminé dans le terminal utilisateur et les résultats OCSF sont importés. Sur 32 paires communes, les FAIL passent de 17 à 15. Le second scan contient une ligne Key Vault FAIL supplémentaire, soit 16 FAIL au total sur 33 résultats du lab. Les preuves détaillées sont dans audit/rapport/preuves/prowler_avant_apres.
Conserver les rapports bruts sous audit/prowler/raw (ignoré par Git).

```powershell
python audit/scripts/compare_prowler.py --before audit/prowler/raw/vuln/initial.ocsf.json --after audit/prowler/raw/hardened/durci.ocsf.json --resource-group rg-azpathguard-lab --output-dir audit/rapport/preuves/prowler
```

Le rapprochement s’effectue sur les paires contrôle/ressource. Une ligne absente ne vaut pas PASS. Les résumés générés sont pseudonymisés. Consulter les erreurs de collecte du scan avant toute conclusion.

## Intégration GitHub
1. Dans le dépôt de travail habituel : git status. Conserver les changements non enregistrés.
2. Récupérer la branche utilisée par la binôme ; ne pas écraser ses changements du durcissement.
3. Créer une branche audit-finalisation-20261118 depuis cette base.
4. Examiner le patch, puis utiliser git apply --check correctifs_audit.patch. Si ce contrôle échoue, résoudre les différences manuellement ; ne pas forcer.
5. Copier audit/rapport depuis cette surcouche. Comparer .gitignore avec celui du dépôt et conserver les protections existantes.
6. Exécuter python -m pytest -q tests audit/scripts dans l’environnement du projet.
7. Examiner git diff et git diff --cached --check. Ajouter uniquement les fichiers revus ; éviter git add .
8. Vérifier qu’aucun état Terraform, tfvars réel, plan binaire, rapport cloud brut, clé ou journal personnel n’est suivi.
9. Créer le commit, pousser la branche et ouvrir une pull request. Ne pas fusionner automatiquement sur master.

Le patch logiciel est basé sur les archives initiales fournies. Son application sur une branche modifiée depuis doit être revue. Il ne contient pas de changement Terraform à déployer. Aucun push ou merge n’a été effectué par l’assistant.

Les fichiers historique_20261117 conservent leur statut historique même si leur nom contient « verification_finale ». La preuve de tests actuelle est preuves/tests_verifies.txt.
