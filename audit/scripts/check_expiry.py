"""EA6: 0=non-expired dates, 1=expired risk, 2=invalid/missing register."""
import argparse
from datetime import date
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:sys.path.insert(0,str(ROOT))
from azpathguard.risk_register import RegistryError, load_risks, expired_risks
parse_risks_yaml=load_risks
check_expiration=expired_risks

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--risks-file',default=str(Path(__file__).resolve().parents[1]/'risk-register/risks.yaml'))
    p.add_argument('--today',type=date.fromisoformat,default=None,help='Date explicite pour un rejeu')
    a=p.parse_args(argv)
    try:
        risks=load_risks(a.risks_file);expired=expired_risks(risks,a.today)
    except RegistryError as exc:
        print(f'ERREUR REGISTRE : {exc}',file=sys.stderr);return 2
    print(f'{len(risks)} risques ; contrôle au {a.today or date.today()}')
    for risk in risks:print(f"{risk['id']} : expiration {risk['expiration']}")
    if expired:
        print('EXPIRE : '+', '.join(r['id'] for r in expired));return 1
    print("Aucun risque expiré à cette date. Le contrôle des dates ne remplace pas la décision d'acceptation.")
    return 0

if __name__=='__main__':
    if hasattr(sys.stdout,'reconfigure'):sys.stdout.reconfigure(encoding='utf-8')
    raise SystemExit(main())
