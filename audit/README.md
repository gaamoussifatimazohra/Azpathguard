# Azure Security Audit

## 1. Présentation

Ce répertoire contient les travaux d'audit de sécurité réalisés dans le cadre du projet AzPathGuard.

L'objectif est d'évaluer la sécurité de l'environnement Azure, de comparer les résultats des outils d'audit et de vérifier la couverture des règles de détection générées par AzPathGuard.

## 2. Structure du répertoire

- `checkov/` : résultats des analyses statiques Terraform avec Checkov.
- `prowler/` : résultats des audits de sécurité Azure avec Prowler.
- `scripts/` : scripts d'automatisation de l'audit.
- `results/` : résultats et rapports d'audit.
- `log-coverage/` : vérification de la couverture des logs pour les règles KQL.
- `risk-register/` : registre des risques acceptés et suivi de leur expiration.

## 3. Périmètre

L'audit porte sur les environnements Azure vulnérable et renforcé du projet AzPathGuard.

Les opérations sont réalisées en lecture seule sur l'environnement Azure. Aucune modification ou suppression des ressources déployées n'est autorisée dans le cadre de cet audit.

## 4. Outils utilisés

- Checkov
- Prowler
- Azure CLI
- Microsoft Sentinel
- Log Analytics

## 5. Organisation des résultats

Les résultats seront classés selon les différentes phases de l'audit : environnement vulnérable, environnement renforcé et comparaison avant/après.