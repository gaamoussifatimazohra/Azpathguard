# AzPathGuard

AzPathGuard analyse des plans Terraform Azure au format JSON. Il construit un graphe de ressources et d’identités, puis signale les chemins de risque détectés par ses règles.

## Audit de sécurité

Le [guide de l’audit](audit/README.md) donne accès au rapport final, aux procédures Checkov et Prowler, aux preuves de couverture des journaux et au registre des risques.

Le [workflow GitHub Actions](.github/workflows/azpathguard.yml) lance les tests et vérifie le seuil HIGH pour les chemins depuis Internet sur les plans d’exemple. La [comparaison des plans Terraform réels](docs/avant_apres_reel.md) détaille les résultats avant et après durcissement.
