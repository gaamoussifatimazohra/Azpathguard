"""Interface en ligne de commande : analyse un plan et échoue au-dessus d'un seuil.

Codes de sortie :
  0 = aucun chemin au niveau du seuil ou au-dessus
  1 = au moins un chemin bloquant (la CI doit échouer)
  2 = erreur d'utilisation (fichier introuvable, plan illisible)
"""
import argparse
import sys

from .graph import build_graph
from .parser import load_plan
from .paths import MAX_HOPS, find_paths, format_report

LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="azpathguard",
        description="Analyse un plan Terraform (JSON) et calcule les chemins d'attaque Azure.")
    ap.add_argument("plan", help="fichier produit par 'terraform show -json'")
    ap.add_argument("--fail-on", choices=LEVELS, default="CRITICAL",
                    help="niveau minimal qui fait échouer la commande (défaut : CRITICAL)")
    ap.add_argument("--entry", choices=["all", "internet"], default="all",
                    help="'internet' ignore les chemins partant d'une identité (moins de bruit)")
    ap.add_argument("--max-hops", type=int, default=MAX_HOPS,
                    help="nombre maximal de sauts par chemin")
    ap.add_argument("--report", metavar="PREFIX",
                    help="écrit aussi PREFIX.dot, PREFIX.png et PREFIX.txt")
    ap.add_argument("--risk-register", metavar="YAML",
                    help="valide le registre et affiche ses liens ; ne supprime aucun chemin")
    args = ap.parse_args(argv)

    try:
        G = build_graph(load_plan(args.plan))
    except (OSError, ValueError, KeyError) as e:
        print(f"Erreur : impossible de lire le plan ({e})", file=sys.stderr)
        return 2

    paths = find_paths(G, args.max_hops)
    if args.entry == "internet":
        paths = [p for p in paths if p.entry == "internet"]

    print(format_report(paths) if paths else "Aucun chemin d'attaque trouvé.")

    expired = []
    if args.risk_register:
        from .risk_register import RegistryError, load_risks, expired_risks, match_risks
        try:
            risks = load_risks(args.risk_register)
            expired = expired_risks(risks)
        except RegistryError as e:
            print(f"Erreur registre : {e}", file=sys.stderr)
            return 2
        print(f"Registre : {len(risks)} risques ; {len(expired)} expiré(s).")
        for number, ids in match_risks(paths, risks).items():
            print(f"Lien documentaire chemin #{number} : {', '.join(ids)}")
        if expired:
            print("Risques expirés : " + ', '.join(r['id'] for r in expired))
        print("Les liens du registre ne neutralisent pas le seuil de blocage.")

    if args.report:
        from .report import render
        render(args.plan, args.report)

    threshold = LEVELS.index(args.fail_on)
    blocking = [p for p in paths if LEVELS.index(p.level) >= threshold]

    print()
    print("Résumé : " + ", ".join(
        f"{lvl} {sum(1 for p in paths if p.level == lvl)}" for lvl in reversed(LEVELS)))
    if expired:
        print("ECHEC : au moins un risque du registre est expiré.")
        return 1
    if blocking:
        print(f"ECHEC : {len(blocking)} chemin(s) de niveau {args.fail_on} ou plus.")
        return 1
    print(f"OK : aucun chemin de niveau {args.fail_on} ou plus.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
