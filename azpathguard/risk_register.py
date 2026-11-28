"""Strict register validation; documentary links never suppress paths."""
from datetime import date, datetime
from pathlib import Path
import re
import yaml

class RegistryError(ValueError):
    pass

class UniqueKeyLoader(yaml.SafeLoader):
    pass

def _mapping(loader, node, deep=False):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key,str):
            raise RegistryError('Les noms de champs doivent être des chaînes')
        if key in result:
            raise RegistryError(f'Champ dupliqué : {key}')
        result[key] = loader.construct_object(value_node, deep=deep)
    return result

UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)

def expiration_date(value):
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    if not isinstance(value,str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}',value):
        raise RegistryError('Expiration obligatoire au format AAAA-MM-JJ')
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise RegistryError(f'Date invalide : {value}') from exc

def validate_risks(risks):
    if not isinstance(risks,list) or not risks:
        raise RegistryError('Liste non vide de risques obligatoire')
    seen=set();clean=[]
    for risk in risks:
        if not isinstance(risk,dict):raise RegistryError('Chaque risque doit être un objet')
        row=dict(risk)
        for key in ('id','risque','justification','responsable'):
            if not isinstance(row.get(key),str) or not row[key].strip():
                raise RegistryError(f'Champ obligatoire : {key}')
        if row['id'] in seen:raise RegistryError(f"Identifiant dupliqué : {row['id']}")
        seen.add(row['id']);row['expiration']=expiration_date(row.get('expiration')).isoformat()
        if row.get('path_entry') not in (None,'internet','identity'):raise RegistryError('Origine de chemin invalide')
        for key in ('path_target','path_steps'):
            if key in row and (not isinstance(row[key],str) or not row[key].strip()):raise RegistryError(f'Critère invalide : {key}')
        clean.append(row)
    return clean

def load_risks(path):
    try:
        return validate_risks(yaml.load(Path(path).read_text(encoding='utf-8-sig'),Loader=UniqueKeyLoader))
    except (OSError,yaml.YAMLError) as exc:
        raise RegistryError(f'Registre illisible : {type(exc).__name__}') from exc

def expired_risks(risks,today=None):
    today=today or date.today()
    return [dict(r,days_expired=(today-expiration_date(r['expiration'])).days)
            for r in validate_risks(risks) if expiration_date(r['expiration'])<today]

def match_risks(paths,risks):
    result={}
    for i,path in enumerate(paths,1):
        linked=[];types={s['type'] for s in path.steps}
        for risk in risks:
            if not any(risk.get(k) for k in ('path_entry','path_target','path_steps')):continue
            if risk.get('path_entry') and risk['path_entry']!=path.entry:continue
            if risk.get('path_target') and risk['path_target']!=path.target:continue
            if risk.get('path_steps') and not {s.strip() for s in risk['path_steps'].split(',')}.issubset(types):continue
            linked.append(risk['id'])
        if linked:result[i]=linked
    return result
