"""Compare OCSF findings on identical check/resource keys; never infer PASS from absence."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re

VALID = {'PASS', 'FAIL', 'MANUAL', 'MUTED'}

def load_findings(path, group):
    records = json.loads(Path(path).read_text(encoding='utf-8-sig'))
    if not isinstance(records, list) or not records:
        raise ValueError('OCSF: non-empty list required')
    group_match = re.compile(r'/resourcegroups/' + re.escape(group) + r'(?:/|$)', re.I)
    indexed = {}
    versions = set()
    for record in records:
        if not isinstance(record, dict):
            raise ValueError('OCSF: invalid finding')
        resources = record.get('resources', [])
        uids = tuple(sorted(str(r.get('uid', '')).rstrip('/').lower() for r in resources))
        if not any(group_match.search(uid) for uid in uids):
            continue
        check = str(record.get('metadata', {}).get('event_code', '')).strip()
        if not check or not uids or any(not uid for uid in uids):
            raise ValueError('Check or resource identity missing')
        status = str(record.get('status_code', '')).upper()
        if status not in VALID:
            raise ValueError('Unknown finding status; comparison stopped')
        key = (check, uids)
        if key in indexed:
            raise ValueError('Duplicate check/resource key; comparison stopped')
        product = record.get('metadata', {}).get('product', {})
        versions.add(str(product.get('version', 'unknown')))
        indexed[key] = {'status': status, 'severity': str(record.get('severity', 'unknown')).lower()}
    if not indexed:
        raise ValueError('No lab findings; absence is not compliance')
    return indexed, {'source_records': len(records), 'lab_records': len(indexed),
                     'versions': sorted(versions), 'statuses': dict(Counter(x['status'] for x in indexed.values())),
                     'sha256': hashlib.sha256(Path(path).read_bytes()).hexdigest()}

def compare(before, after, group):
    a, am = load_findings(before, group)
    b, bm = load_findings(after, group)
    common = a.keys() & b.keys()
    if not common:
        raise ValueError('No common check/resource key; no before/after conclusion possible')
    transitions = Counter((a[k]['status'], b[k]['status']) for k in common)
    rows = []
    for check, resources in sorted(common):
        key = (check, resources)
        alias = 'resource-' + hashlib.sha256('|'.join(resources).encode()).hexdigest()[:12]
        rows.append({'check_id': check, 'resource_alias': alias, 'before': a[key]['status'],
                     'after': b[key]['status'], 'severity_after': b[key]['severity']})
    return {'generated_at_utc': datetime.now(timezone.utc).isoformat(), 'resource_group': group,
            'before': am, 'after': bm, 'same_reported_tool_versions': am['versions'] == bm['versions'],
            'matched_pairs': len(common), 'only_before': len(a.keys()-b.keys()), 'only_after': len(b.keys()-a.keys()),
            'transitions': {x+'->'+y: n for (x, y), n in sorted(transitions.items())},
            'matched_details': rows,
            'limits': ['Missing finding is not PASS.', 'Global tenant/subscription findings excluded.',
                       'Counts refer to check/resource findings, not exploitable vulnerabilities.',
                       'Version equality does not prove identical permissions or successful collection.']}

def markdown(data):
    lines = ['# Prowler: comparaison sur le même laboratoire', '',
             '| État | Résultats rattachés au lab | PASS | FAIL |', '|---|---:|---:|---:|']
    for key, label in [('before', 'Initial historique'), ('after', 'Après durcissement')]:
        meta = data[key]
        lines.append(f"| {label} | {meta['lab_records']} | {meta['statuses'].get('PASS',0)} | {meta['statuses'].get('FAIL',0)} |")
    lines += ['', f"Paires contrôle/ressource communes : {data['matched_pairs']}.",
              f"Uniquement avant : {data['only_before']} ; uniquement après : {data['only_after']}.", '',
              '| Transition sur les paires communes | Nombre |', '|---|---:|']
    lines += [f'| {key} | {n} |' for key, n in data['transitions'].items()]
    lines += ['', '## Détail pseudonymisé', '', '| Contrôle | Ressource | Avant | Après |', '|---|---|---|---|']
    lines += [f"| {r['check_id']} | {r['resource_alias']} | {r['before']} | {r['after']} |" for r in data['matched_details']]
    lines += ['', 'Une ligne absente du second scan n’est jamais considérée comme corrigée. Vérifier les erreurs de collecte et les droits avant d’interpréter les écarts.']
    return '\n'.join(lines)+'\n'

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--before', required=True); p.add_argument('--after', required=True)
    p.add_argument('--resource-group', default='rg-azpathguard-lab'); p.add_argument('--output-dir', required=True)
    a=p.parse_args()
    try:
        data=compare(a.before,a.after,a.resource_group)
        out=Path(a.output_dir);out.mkdir(parents=True,exist_ok=True)
        (out/'prowler_avant_apres.json').write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding='utf-8')
        (out/'prowler_avant_apres.md').write_text(markdown(data),encoding='utf-8')
        print(markdown(data));return 0
    except (OSError,ValueError,TypeError,KeyError):
        print('Comparaison impossible : vérifier les fichiers OCSF et leur périmètre. Aucun résultat de conformité déduit.');return 2

if __name__=='__main__':
    raise SystemExit(main())
