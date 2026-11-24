"""Regression tests for observed audit defects. Cloud responses are mocked."""
import csv,json,sys
from datetime import date
from pathlib import Path
import pytest
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(Path(__file__).parent));sys.path.insert(0,str(ROOT))
import build_comparison as comparison
import log_coverage as coverage
import activity_log as activity
import check_expiry as expiry
from azure_readonly import AzureReadError,command
from azpathguard.risk_register import RegistryError,load_risks,expired_risks,match_risks
from azpathguard.cli import main as cli

def write_json(path,data):path.write_text(json.dumps(data),encoding='utf-8');return path
def risk(**updates):
    r={'id':'R-1','risque':'SSH','justification':'Lab','responsable':'Fatimazahra','expiration':'2026-12-31'};r.update(updates);return r
def register(tmp_path,text):p=tmp_path/'risks.yaml';p.write_text(text,encoding='utf-8');return p
def yaml_risks(tmp_path,risks):
    import yaml
    return register(tmp_path,yaml.safe_dump(risks,allow_unicode=True))

@pytest.mark.parametrize('value',[None,'','incorrecte','2026-02-30','20261231'])
def test_invalid_expiration_fails_closed(value):
    with pytest.raises(RegistryError):expired_risks([risk(expiration=value)])
def test_missing_required_field_fails():
    r=risk();del r['responsable']
    with pytest.raises(RegistryError):expired_risks([r])
def test_empty_registry_rejected(tmp_path):
    with pytest.raises(RegistryError):load_risks(register(tmp_path,'[]'))
def test_duplicate_id_rejected():
    with pytest.raises(RegistryError):expired_risks([risk(),risk()])
def test_duplicate_yaml_key_rejected(tmp_path):
    with pytest.raises(RegistryError):load_risks(register(tmp_path,'- id: R-1\n  id: R-2\n'))
def test_expiration_is_inclusive_and_non_mutating():
    r=risk(expiration='2026-11-17')
    assert expired_risks([r],date(2026,11,17))==[]
    assert expired_risks([r],date(2026,11,18))[0]['days_expired']==1
    assert 'days_expired' not in r
def test_missing_registry_returns_error(tmp_path):assert expiry.main(['--risks-file',str(tmp_path/'absent')])==2
def test_default_registry_is_found():assert expiry.main(['--today','2026-11-17'])==0

def test_path_counter_real_format():
    assert comparison.parse_path_report(ROOT/'docs/rapport_reel.txt')['paths_found']==7
    assert comparison.parse_path_report(ROOT/'docs/rapport_reel_durci.txt')['paths_found']==1
def test_empty_report_is_not_zero_paths(tmp_path):
    p=tmp_path/'empty.txt';p.write_text('invalide')
    with pytest.raises(ValueError):comparison.parse_path_report(p)
def test_checkov_multi_reports_and_unknown_severity(tmp_path):
    data=[{'results':{'passed_checks':[{}],'failed_checks':[{'check_id':'A','resource':'r'}]}},{'results':{'passed_checks':[],'failed_checks':[{'severity':'HIGH','resource':'s'}]}}]
    result=comparison.parse_checkov(write_json(tmp_path/'checks.json',data))
    assert (result['passed'],result['failed'])==(1,2)
    assert result['severities']['unknown']==1 and result['severities']['info']==0
def test_checkov_bad_schema_is_error(tmp_path):
    with pytest.raises(ValueError):comparison.parse_checkov(write_json(tmp_path/'bad.json',{}))
def test_prowler_unknown_status_is_not_pass(tmp_path):
    data=[{'status_code':'FAIL','severity':'High'},{'status_code':'PASS'},{'status':'New'}]
    r=comparison.parse_prowler(write_json(tmp_path/'prowler.json',data))
    assert (r['passed'],r['failed'],r['unknown_status'])==(1,1,1)
    assert r['severities']['high']==1
def test_prowler_resource_scope_is_explicit(tmp_path):
    data=[{'status_code':'FAIL','severity':'High','resources':[{'uid':'/subscriptions/x/resourceGroups/lab/providers/A/vm'}]},
          {'status_code':'FAIL','resources':[{'uid':'/subscriptions/x/resourceGroups/other/providers/A/vm'}]},
          {'status_code':'PASS','resources':[{'uid':'/subscriptions/x'}]}]
    p=write_json(tmp_path/'prowler.json',data);r=comparison.parse_prowler(p,'lab')
    assert r['total']==1 and r['failed']==1 and r['source_records']==3 and r['excluded_records']==2
def test_no_scoped_data_does_not_mean_no_failures(tmp_path):
    p=write_json(tmp_path/'prowler.json',[{'status_code':'PASS','resources':[]}])
    with pytest.raises(ValueError):comparison.parse_prowler(p,'lab')
def test_current_kql_tables_are_resolved():
    expected={'AzureActivity','AzureDiagnostics','Syslog','AADManagedIdentitySignInLogs','StorageBlobLogs'}
    tables=set()
    for p in (ROOT/'detections/kql').glob('*.kql'):
        found=coverage.extract_tables_from_kql(p);assert found;tables.update(found)
    assert tables==expected
def test_comparison_includes_hardened_and_missing_prowler(tmp_path):
    p=write_json(tmp_path/'checkov.json',{'results':{'passed_checks':[],'failed_checks':[]}})
    assert comparison.main(['--checkov-vuln',str(p),'--checkov-hardened',str(p),'--docs-dir',str(ROOT/'docs'),'--output-dir',str(tmp_path/'out')])==0
    report=(tmp_path/'out/comparison_verified.md').read_text(encoding='utf-8')
    assert '| azpathguard | chemins | 7 | 1 |' in report
    assert 'Non mesuré' in report

@pytest.mark.parametrize('response,count',[([{'RecordCount':'18','TableName':'PrimaryResult'}],18),({'tables':[{'columns':[{'name':'Other'},{'name':'RecordCount'}],'rows':[['x',13]]}]},13),([{'tables':[{'rows':[[0]]}]}],0)])
def test_count_response_formats(response,count):assert coverage._count_response(response)==count
@pytest.mark.parametrize('response',[[],{},[{'RecordCount':True}],[{'RecordCount':'-1'}]])
def test_unrecognized_response_is_error(monkeypatch,response):
    monkeypatch.setattr(coverage,'query_log_analytics',lambda *a:response)
    assert coverage.check_table_has_data('workspace','Syslog')['status']=='ERREUR'
def test_unauthorized_is_not_absent(monkeypatch):
    def denied(*a):raise AzureReadError('AuthorizationFailed')
    monkeypatch.setattr(coverage,'query_log_analytics',denied)
    r=coverage.check_table_has_data('workspace','Syslog');assert r['status']=='ERREUR' and r['exists'] is None
def test_explicit_missing_table_is_absent(monkeypatch):
    def missing(*a):raise AzureReadError("Failed to resolve table expression named 'Syslog'")
    monkeypatch.setattr(coverage,'query_log_analytics',missing)
    assert coverage.check_table_has_data('workspace','Syslog')['status']=='ABSENTE'
def test_kql_comments_literals_and_aliases(tmp_path):
    p=tmp_path/'rule.kql';p.write_text('let Baseline = AzureActivity | count;\n// Syslog\nlet url = "https://StorageBlobLogs";\nBaseline | union (AzureDiagnostics | count)',encoding='utf-8')
    assert coverage.extract_tables_from_kql(p)==['AzureActivity','AzureDiagnostics']
def test_unresolved_rule_not_silently_omitted(tmp_path,monkeypatch):
    (tmp_path/'rule.kql').write_text('print value=1')
    rows=coverage.build_coverage_matrix(tmp_path,'workspace')
    assert len(rows)==1 and rows[0]['status']=='ERREUR'
def test_coverage_csv_quotes_error(tmp_path,monkeypatch):
    rows=[{'rule':'T','table':'Syslog','exists':None,'record_count':None,'status':'ERREUR','error':'refus, accès\nindisponible'}]
    monkeypatch.setattr(coverage,'build_coverage_matrix',lambda *a:rows)
    assert coverage.main(['--workspace-id','00000000-0000-0000-0000-000000000000','--output-dir',str(tmp_path)])==2
    result=list(csv.DictReader(next(tmp_path.glob('coverage_*.csv')).open(encoding='utf-8')))
    assert result[0]['error']==rows[0]['error']
def test_activity_filters_status_and_anonymizes():
    common={'operationName':{'value':'Microsoft.Compute/virtualMachines/write'},'caller':'person@example.org','resourceId':'/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/lab/providers/X/item','eventTimestamp':'2026-11-17T12:00:00Z'}
    rows=activity.transform_events([dict(common,status={'value':'Succeeded'}),dict(common,status={'value':'Failed'})],'person@example.org')
    assert len(rows)==1 and rows[0]['acteur']=='compte-projet' and rows[0]['statut']=='Succeeded'
    assert 'subscriptions' not in rows[0]['ressource']
def test_readonly_adapter_rejects_mutation():
    with pytest.raises(AzureReadError):command(['role','assignment','create'])
def test_risk_registry_never_suppresses_critical_paths(tmp_path):
    p=yaml_risks(tmp_path,[risk(expiration='2099-12-31')])
    assert cli([str(ROOT/'tests/fixtures/plan_vulnerable.json'),'--risk-register',str(p)])==1
def test_expired_registry_blocks_even_when_internet_plan_passes(tmp_path):
    p=yaml_risks(tmp_path,[risk(expiration='2020-01-01')])
    assert cli([str(ROOT/'tests/fixtures/plan_hardened.json'),'--entry','internet','--risk-register',str(p)])==1
def test_invalid_registry_cli_code_two(tmp_path):
    p=yaml_risks(tmp_path,[risk(expiration='not-a-date')])
    assert cli([str(ROOT/'tests/fixtures/plan_hardened.json'),'--risk-register',str(p)])==2
def test_no_scoped_data_is_not_compliance(tmp_path):
    p=write_json(tmp_path/'prowler.json',[{'status_code':'PASS','resources':[]}])
    with pytest.raises(ValueError):comparison.parse_prowler(p,'lab')

def test_current_kql_tables_are_resolved():
    tables=set()
    for p in (ROOT/'detections/kql').glob('*.kql'):
        found=coverage.extract_tables_from_kql(p)
        assert found
        tables.update(found)
    assert tables=={'AzureActivity','AzureDiagnostics','Syslog','AADManagedIdentitySignInLogs','StorageBlobLogs'}

def test_unqualified_risk_is_not_wildcard():
    from types import SimpleNamespace
    path=SimpleNamespace(entry='identity',target='kv',steps=[{'type':'can_read_secrets'}])
    assert match_risks([path],[risk()])=={}
    assert match_risks([path],[risk(path_target='kv',path_steps='can_read_secrets')])=={1:['R-1']}
