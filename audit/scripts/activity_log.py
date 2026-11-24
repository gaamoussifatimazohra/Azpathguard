"""EA5: successful writes/deletes with pseudonyms, status and extraction limits."""
import argparse,csv,json,re
from collections import Counter
from datetime import datetime,timezone
from pathlib import Path
from azure_readonly import AzureReadError,redact,run_az
def _value(value):return value.get('value','') if isinstance(value,dict) else str(value or '')
def transform_events(events,current_user=''):
    if not isinstance(events,list) or not all(isinstance(e,dict) for e in events):
        raise ValueError('Liste d’objets événements attendue')
    current_user=str(current_user or '')
    callers=sorted({str(e.get('caller') or '').lower() for e in events}-{current_user.lower(),''});aliases={c:f'identite-{i}' for i,c in enumerate(callers,1)};rows=[]
    for e in events:
        op=_value(e.get('operationName'));status=_value(e.get('status'))
        if not op.lower().endswith(('/write','/delete')) or status.lower() not in ('success','succeeded'):continue
        caller=str(e.get('caller') or '').lower();actor='compte-projet' if caller and caller==current_user.lower() else aliases.get(caller,'acteur-inconnu')
        resource=re.split('/resourceGroups/',str(e.get('resourceId') or ''),flags=re.I)[-1]
        resource=re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b','<IP>',redact(resource))
        rows.append({'timestamp_utc':e.get('eventTimestamp',e.get('timestamp','')),'acteur':actor,'operation':op,'ressource':resource,'statut':status})
    return sorted(rows,key=lambda r:r['timestamp_utc'])
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--resource-group',default='rg-azpathguard-lab');p.add_argument('--days',type=int,default=10);p.add_argument('--max-events',type=int,default=1000);p.add_argument('--output',required=True);p.add_argument('--input',help='Rejeu local ; aucune mesure Azure actuelle');p.add_argument('--current-user',default='');a=p.parse_args(argv)
    if not 1<=a.days<=90 or not 1<=a.max_events<=100000:p.error('Fenêtre ou plafond invalide')
    try:
        if a.input:events=json.loads(Path(a.input).read_text(encoding='utf-8-sig'));user=a.current_user
        else:
            user=run_az(['account','show','--query','user.name','-o','json'])
            events=run_az(['monitor','activity-log','list','--resource-group',a.resource_group,'--offset',f'{a.days}d','--max-events',str(a.max_events),'-o','json'])
        if not isinstance(events,list):raise ValueError('Une liste d’événements est attendue')
        rows=transform_events(events,user)
    except (AzureReadError,OSError,ValueError,TypeError) as exc:print('ERREUR : '+redact(exc));return 2
    out=Path(a.output);out.parent.mkdir(parents=True,exist_ok=True)
    with out.open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=['timestamp_utc','acteur','operation','ressource','statut']);w.writeheader();w.writerows(rows)
    meta={'source':'rejeu_archive' if a.input else 'azure_actuel','extracted_at_utc':datetime.now(timezone.utc).isoformat(),'events_read':len(events),'writes_deletes_retained':len(rows),'window_days':a.days,'max_events':a.max_events,'cap_reached_possible_truncation':len(events)>=a.max_events,'actors':dict(Counter(r['acteur'] for r in rows))}
    out.with_suffix('.metadata.json').write_text(json.dumps(meta,ensure_ascii=False,indent=2),encoding='utf-8')
    print(f"{meta['source']} : {len(events)} événements lus ; {len(rows)} écritures/suppressions réussies")
    if meta['cap_reached_possible_truncation']:print('ATTENTION : plafond atteint ; exhaustivité non garantie')
    return 0
if __name__=='__main__':
    import sys
    if hasattr(sys.stdout,'reconfigure'):sys.stdout.reconfigure(encoding='utf-8')
    raise SystemExit(main())
