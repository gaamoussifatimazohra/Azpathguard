"""EA4: bounded coverage; errors never mean an absent table. 0=all fed,1=gaps,2=error."""
import argparse,csv,json,re,uuid
from datetime import datetime,timezone
from pathlib import Path
from azure_readonly import AzureReadError,redact,run_az
KNOWN={'AzureActivity','AzureDiagnostics','Syslog','AADManagedIdentitySignInLogs','StorageBlobLogs','SigninLogs','AuditLogs','SecurityAlert','SecurityEvent','SecurityIncident','Heartbeat','Usage','Operation','AzureMetrics'}
KEYWORDS={'let','where','project','extend','summarize','join','union','datatable','print','range','evaluate','externaldata','materialize','declare','set'}
def extract_tables_from_kql(file_path):
    text=Path(file_path).read_text(encoding='utf-8-sig')
    text=re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*[\s\S]*?\*/',' ',text)
    aliases=set(re.findall(r'\blet\s+(\w+)\s*=',text));tokens=set(re.findall(r'\b[A-Za-z_][A-Za-z_0-9]*\b',text))
    tables=(tokens&KNOWN)-aliases
    tables.update(t for t in tokens if t.lower().endswith('_cl') and t not in aliases)
    for name in re.findall(r'^\s*([A-Za-z_][A-Za-z_0-9]*)\s*(?=\||$)',text,re.M):
        if name.lower() not in KEYWORDS and name not in aliases:tables.add(name)
    return sorted(tables)
def query_log_analytics(workspace_id,query,hours=24):
    return run_az(['monitor','log-analytics','query','-w',str(workspace_id),'--analytics-query',query,'--timespan',f'PT{hours}H','-o','json'])
def _count_response(result):
    if isinstance(result,dict) and 'RecordCount' in result:value=result['RecordCount']
    elif isinstance(result,list) and result and isinstance(result[0],dict) and 'RecordCount' in result[0]:value=result[0]['RecordCount']
    else:
        if isinstance(result,list) and result and 'tables' in result[0]:result=result[0]
        tables=result.get('tables') if isinstance(result,dict) else result
        if not isinstance(tables,list) or not tables or not isinstance(tables[0],dict):raise ValueError('Schéma inconnu')
        table=tables[0];names=[c.get('name') for c in table.get('columns',[])];index=names.index('RecordCount') if 'RecordCount' in names else 0
        value=table['rows'][0][index]
    if isinstance(value,bool) or not re.fullmatch(r'\d+',str(value)):raise ValueError('Comptage invalide')
    return int(value)
def check_table_has_data(workspace_id,table_name,hours=24):
    if not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*',table_name):return {'exists':None,'count':None,'status':'ERREUR','error':'Nom de table invalide'}
    try:
        result=query_log_analytics(workspace_id,f'{table_name} | where TimeGenerated >= ago({hours}h) | summarize RecordCount=count()',hours)
        if isinstance(result,dict) and result.get('error'):raise AzureReadError(str(result['error']))
        count=_count_response(result)
        return {'exists':True,'count':count,'status':'PRESENTE' if count else 'VIDE','error':None}
    except AzureReadError as exc:
        message=str(exc);missing=bool(re.search(r'failed to resolve (?:table|table or column|table expression)|table .+ (?:not found|not available|does not exist)',message,re.I))
        return {'exists':False if missing else None,'count':None,'status':'ABSENTE' if missing else 'ERREUR','error':redact(message)}
    except (ValueError,KeyError,IndexError,TypeError) as exc:
        return {'exists':None,'count':None,'status':'ERREUR','error':type(exc).__name__+' : réponse inconnue'}
def build_coverage_matrix(detections_dir,workspace_id,hours=24):
    rules={p.stem:extract_tables_from_kql(p) for p in sorted(Path(detections_dir).glob('*.kql'))}
    if not rules:raise ValueError('Aucune règle KQL')
    statuses={t:check_table_has_data(workspace_id,t,hours) for t in sorted({t for ts in rules.values() for t in ts})};rows=[]
    for rule,tables in rules.items():
        if not tables:rows.append({'rule':rule,'table':None,'exists':None,'record_count':None,'status':'ERREUR','error':'Table non résolue statiquement'})
        for table in tables:
            s=statuses[table];rows.append({'rule':rule,'table':table,'exists':s['exists'],'record_count':s['count'],'status':s['status'],'error':s['error']})
    return rows
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--workspace-id',required=True,type=uuid.UUID)
    p.add_argument('--detections-dir',default=str(Path(__file__).resolve().parents[2]/'detections/kql'))
    p.add_argument('--output-dir',default=str(Path(__file__).resolve().parents[1]/'log-coverage'));p.add_argument('--hours',type=int,default=24);a=p.parse_args(argv)
    if not 1<=a.hours<=720:p.error('--hours entre 1 et 720')
    try:rows=build_coverage_matrix(a.detections_dir,str(a.workspace_id),a.hours)
    except (OSError,ValueError) as exc:print('ERREUR : '+redact(exc));return 2
    out=Path(a.output_dir);out.mkdir(parents=True,exist_ok=True);stamp=datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')
    result={'measured_at_utc':datetime.now(timezone.utc).isoformat(),'window_hours':a.hours,'rules':len({x['rule'] for x in rows}),'tables':len({x['table'] for x in rows if x['table']}),'matrix':rows}
    (out/f'coverage_{stamp}.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
    with (out/f'coverage_{stamp}.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    for row in rows:print(f"{row['rule']} | {row['table']} | {row['status']} | {row['record_count']}")
    print(f"{result['rules']} règles / {result['tables']} tables ; fenêtre {a.hours} h")
    return 2 if any(x['status']=='ERREUR' for x in rows) else (1 if any(x['status']!='PRESENTE' for x in rows) else 0)
if __name__=='__main__':
    import sys
    if hasattr(sys.stdout,'reconfigure'):sys.stdout.reconfigure(encoding='utf-8')
    raise SystemExit(main())
