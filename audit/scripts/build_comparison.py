"""EA3: source-driven comparison; different units and missing evidence stay explicit."""
import argparse
from collections import Counter
from datetime import datetime,timezone
import hashlib,json,re
from pathlib import Path

SEVERITIES=('critical','high','medium','low','info','unknown')
def load(path):return json.loads(Path(path).read_text(encoding='utf-8-sig'))
def safe(value):
    value=re.sub(r'[\w.+-]+@[\w.-]+','<EMAIL>',str(value or ''))
    return re.sub(r'(?i)[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}','<ID>',value)
def severity(value):
    value=str(value or '').lower()
    if value=='informational':value='info'
    return value if value in SEVERITIES else 'unknown'

def parse_checkov(path):
    data=load(path);groups=data if isinstance(data,list) else [data]
    if not groups or not all(isinstance(g,dict) for g in groups):raise ValueError('Structure Checkov invalide')
    passed=[];failed=[];skipped=[];resources=[]
    for group in groups:
        result=group.get('results',group)
        if not isinstance(result,dict) or not any(k in result for k in ('passed_checks','failed_checks','skipped_checks')):raise ValueError('Contrôles Checkov absents')
        passed.extend(result.get('passed_checks',[]));failed.extend(result.get('failed_checks',[]));skipped.extend(result.get('skipped_checks',[]))
        if 'resource_count' in group.get('summary',{}):resources.append(group['summary']['resource_count'])
    counts=Counter(severity(c.get('severity')) for c in failed)
    return {'tool':'Checkov','unit':'controles','available':True,'passed':len(passed),'failed':len(failed),'skipped':len(skipped),'total':len(passed)+len(failed)+len(skipped),'resource_counts_by_report':resources,'severities':{s:counts[s] for s in SEVERITIES},'failed_checks_detail':[{'check_id':c.get('check_id',''),'check_name':c.get('check_name',''),'resource':safe(c.get('resource',c.get('resource_address',''))),'severity':severity(c.get('severity'))} for c in failed]}

def parse_prowler(path,resource_group=None):
    data=load(path)
    if not isinstance(data,list) or not data:raise ValueError('Liste OCSF non vide attendue')
    source_total=len(data)
    if resource_group:
        pattern=re.compile(r'/resourcegroups/'+re.escape(resource_group)+r'(?:/|["\\]|$)',re.I)
        data=[f for f in data if pattern.search(json.dumps(f.get('resources',[])))]
        if not data:raise ValueError('Aucun résultat OCSF associé au groupe demandé ; conformité non déduite')
    states=Counter();counts=Counter();details=[]
    for finding in data:
        status=str(finding.get('status_code','')).upper()
        if status not in ('PASS','FAIL','MANUAL','MUTED'):status='UNKNOWN'
        states[status]+=1
        if status=='FAIL':
            sev=severity(finding.get('severity'));counts[sev]+=1
            details.append({'check_id':finding.get('metadata',{}).get('event_code',''),'severity':sev,'check_name':safe(finding.get('finding_info',{}).get('title',finding.get('status_detail','')))})
    return {'tool':'Prowler','unit':'controles_ressources','available':True,'resource_group_filter':resource_group,'source_records':source_total,'excluded_records':source_total-len(data),'passed':states['PASS'],'failed':states['FAIL'],'manual':states['MANUAL'],'muted':states['MUTED'],'unknown_status':states['UNKNOWN'],'total':len(data),'severities':{s:counts[s] for s in SEVERITIES},'failed_checks_detail':details}

def parse_path_report(path):
    text=Path(path).read_text(encoding='utf-8-sig')
    pattern=r'^#(\d+)\s+\[(CRITICAL|HIGH|MEDIUM|LOW)\s+(\d+)/100\]\s+(.+?)\s*->\s*(\S+)\s+\('
    found=re.findall(pattern,text,re.M)
    if not found and 'Aucun chemin' not in text:raise ValueError('Format de rapport AzPathGuard non reconnu')
    paths=[{'number':int(n),'level':level,'score':int(score),'entry':'internet' if src=='internet' else 'identity','target':target} for n,level,score,src,target in found]
    counts=Counter(p['level'].lower() for p in paths)
    return {'tool':'AzPathGuard','unit':'chemins','available':True,'paths_found':len(paths),'critical':counts['critical'],'high':counts['high'],'medium':counts['medium'],'low':counts['low'],'internet':sum(p['entry']=='internet' for p in paths),'identity':sum(p['entry']=='identity' for p in paths),'paths':paths}

def parse_azpathguard(docs_dir):return parse_path_report(Path(docs_dir)/'rapport_reel.txt')
def missing(tool,unit):return {'tool':tool,'unit':unit,'available':False,'reason':'Non mesuré / preuve non fournie'}
def comparison_markdown(result):
    lines=['# Comparaison des outils','', 'Les contrôles et les chemins sont des unités différentes. Aucun total inter-outils n’est calculé.','', '| Outil | Unité | Vulnérable | Durci |','|---|---|---|---|']
    for tool,unit in [('checkov','contrôles échoués'),('prowler','constats FAIL'),('azpathguard','chemins')]:
        values=[]
        for state in ('vulnerable','hardened'):
            row=result[state][tool]
            values.append(str(row.get('paths_found') if tool=='azpathguard' else row.get('failed')) if row['available'] else 'Non mesuré')
        lines.append(f'| {tool} | {unit} | {values[0]} | {values[1]} |')
    lines+=['','## Gravité des échecs','', '| Outil / état | Critical | High | Medium | Low | Info | Non renseignée |','|---|---|---|---|---|---|---|']
    for state in ('vulnerable','hardened'):
        for tool in ('checkov','prowler'):
            row=result[state][tool]
            if row['available']:lines.append(f'| {tool} / {state} | '+' | '.join(str(row['severities'][s]) for s in SEVERITIES)+' |')
    a=result['vulnerable']['checkov'];b=result['hardened']['checkov']
    if a['available'] and b['available']:
        keys=lambda r:{(c['check_id'],c['resource']) for c in r['failed_checks_detail']}
        lines+=['','## Contrôles Checkov retirés des échecs','']+[f'- {cid} sur {resource}' for cid,resource in sorted(keys(a)-keys(b))]
        lines+=['',f'Nouveaux échecs : {len(keys(b)-keys(a))}. La comparaison suppose le même périmètre Terraform.']
    lines+=['','## Limites','', '- Aucun scan Prowler durci n’est déduit des données du plan.', '- La sévérité absente n’est pas une sévérité Info.', '- Les liens entre constats et chemins doivent être analysés dans le contexte du lab.', '- La disparition d’un chemin vaut dans les limites du modèle, sans preuve de sécurité exhaustive.']
    return '\n'.join(lines)+'\n'

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--checkov-vuln',required=True);p.add_argument('--checkov-hardened');p.add_argument('--prowler-vuln');p.add_argument('--prowler-hardened');p.add_argument('--prowler-resource-group',help='Filtrage local des résultats OCSF ; les contrôles globaux sont exclus');p.add_argument('--docs-dir',default=str(Path(__file__).resolve().parents[2]/'docs'));p.add_argument('--output-dir',default=str(Path(__file__).resolve().parents[1]/'results'));a=p.parse_args(argv)
    files={'checkov_vulnerable':a.checkov_vuln,'checkov_hardened':a.checkov_hardened,'prowler_vulnerable':a.prowler_vuln,'prowler_hardened':a.prowler_hardened}
    try:
        states={}
        for state,label in [('vulnerable','vuln'),('hardened','hardened')]:
            check=getattr(a,'checkov_'+label);prowler=getattr(a,'prowler_'+label)
            report=Path(a.docs_dir)/('rapport_reel.txt' if state=='vulnerable' else 'rapport_reel_durci.txt')
            states[state]={'checkov':parse_checkov(check) if check else missing('Checkov','controles'),'prowler':parse_prowler(prowler,a.prowler_resource_group) if prowler else missing('Prowler','controles_ressources'),'azpathguard':parse_path_report(report) if report.exists() else missing('AzPathGuard','chemins')}
            if report.exists():files['azpathguard_'+state]=str(report)
        states['generated_at_utc']=datetime.now(timezone.utc).isoformat()
        states['source_sha256']={name:hashlib.sha256(Path(path).read_bytes()).hexdigest() for name,path in files.items() if path}
    except (OSError,ValueError,KeyError,TypeError) as exc:
        print('ERREUR comparaison : '+safe(exc));return 2
    out=Path(a.output_dir);out.mkdir(parents=True,exist_ok=True)
    (out/'comparison_verified.json').write_text(json.dumps(states,ensure_ascii=False,indent=2),encoding='utf-8')
    report=comparison_markdown(states);(out/'comparison_verified.md').write_text(report,encoding='utf-8');print(report)
    return 0
if __name__=='__main__':
    import sys
    if hasattr(sys.stdout,'reconfigure'):sys.stdout.reconfigure(encoding='utf-8')
    raise SystemExit(main())
