# AzPathGuard

AzPathGuard analyse des plans Terraform Azure au format JSON. Il construit un graphe à partir des ressources et de leurs relations, puis signale les chemins de risque identifiés par ses règles. Les résultats aident à prioriser le durcissement de l’infrastructure.

## Audit de sécurité

### Analyse d’un plan

Avec Python 3.12, depuis la racine du dépôt, installez les dépendances et analysez le plan d’exemple durci. Graphviz permet de générer le schéma PNG.

```sh
python -m pip install -r requirements.txt
python -m azpathguard tests/fixtures/plan_hardened.json --fail-on HIGH --entry internet --report out/graph
```

Pour auditer votre infrastructure Azure, fournissez le JSON d’un plan Terraform existant exporté avec `terraform show -json`. Utilisez `--entry all` pour inclure les chemins qui partent d’une identité. Avec un seuil `HIGH`, le code de sortie vaut `1` si un résultat atteint le niveau HIGH ou CRITICAL dans le périmètre choisi, `0` si aucun résultat n’atteint ce seuil et `2` en cas d’erreur d’utilisation ou de lecture du plan.

### Contrôles dans GitHub Actions

Le [workflow AzPathGuard](.github/workflows/azpathguard.yml) se déclenche sur les pull requests et les pushs vers `master` ou `main`. Il exécute les tests unitaires, analyse le plan d’exemple durci avec le seuil HIGH pour les chemins depuis Internet et vérifie que le plan d’exemple à risque est bien refusé. Il publie un tableau avant/après dans le résumé d’exécution et les rapports dans l’artefact `azpathguard-report`.

Le workflow utilise les plans JSON de `tests/fixtures/`. Les résultats ci-dessous proviennent d’une comparaison documentée sur des plans Terraform réels.

### Résultats avant et après durcissement

| Indicateur | Avant | Après |
| --- | ---: | ---: |
| Chemins détectés au total | 7 | 1 |
| Chemins depuis Internet | 4 | 0 |
| Chemins depuis une identité compromise | 3 | 1 |
| Chemins classés CRITICAL | 7 | 1 |

Après durcissement, l’analyse relève encore un chemin critique depuis une identité compromise. Le résultat dépend du plan fourni, des règles de détection et du périmètre d’analyse.

[Comparaison détaillée](docs/avant_apres_reel.md) · [Rapport avant durcissement](docs/rapport_reel.txt) · [Rapport après durcissement](docs/rapport_reel_durci.txt)
