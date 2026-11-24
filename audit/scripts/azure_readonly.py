"""Read-only Azure adapter without shell execution or token export."""
import json,os,re,shutil,subprocess
from pathlib import Path
PREFIXES=[('account','show'),('monitor','activity-log','list'),('monitor','log-analytics','query'),('group','show')]
class AzureReadError(RuntimeError):pass
def redact(text):
    text=re.sub(r'[\w.+-]+@[\w.-]+','<EMAIL>',str(text))
    return re.sub(r'(?i)[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}','<ID>',text)[:1500]
def command(args):
    if not any(tuple(args[:len(prefix)])==prefix for prefix in PREFIXES):raise AzureReadError('Commande hors lecture seule')
    az=shutil.which('az')
    if not az:raise AzureReadError('Azure CLI introuvable')
    if os.name=='nt' and Path(az).suffix.lower() in ('.cmd','.bat'):
        embedded=Path(az).parent.parent/'python.exe'
        if not embedded.is_file():raise AzureReadError('Python embarqué Azure CLI introuvable ; aucun repli vers un shell')
        return [str(embedded),'-IBm','azure.cli',*args]
    return [az,*args]
def run_az(args):
    try:p=subprocess.run(command(args),shell=False,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=90)
    except (OSError,subprocess.TimeoutExpired) as exc:raise AzureReadError(f'Azure CLI indisponible : {type(exc).__name__}') from exc
    if p.returncode:raise AzureReadError(redact(p.stderr or p.stdout))
    try:return json.loads(p.stdout)
    except ValueError as exc:raise AzureReadError('Réponse Azure non JSON') from exc
