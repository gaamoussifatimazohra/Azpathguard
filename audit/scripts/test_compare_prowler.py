import json
import pytest
from compare_prowler import compare, load_findings

def finding(status='FAIL',group='rg-azpathguard-lab',check='network_ssh',uid=None):
    return {'status_code':status,'severity':'High','metadata':{'event_code':check,'product':{'version':'5.48.0'}},
            'resources':[{'uid':uid or f'/subscriptions/example/resourceGroups/{group}/providers/Microsoft.Network/networkSecurityGroups/web'}]}

def write(tmp_path,name,data):
    p=tmp_path/name;p.write_text(json.dumps(data),encoding='utf-8');return p

def test_fail_to_pass_and_scope(tmp_path):
    a=write(tmp_path,'a.json',[finding(),finding(group='other')]);b=write(tmp_path,'b.json',[finding('PASS')])
    r=compare(a,b,'rg-azpathguard-lab')
    assert r['transitions']=={'FAIL->PASS':1}
    assert r['before']['source_records']==2 and r['before']['lab_records']==1
    assert 'subscriptions' not in json.dumps(r['matched_details'])

def test_missing_is_not_remediated(tmp_path):
    a=write(tmp_path,'a.json',[finding(),finding(check='storage_public')]);b=write(tmp_path,'b.json',[finding()])
    r=compare(a,b,'rg-azpathguard-lab')
    assert r['only_before']==1 and r['transitions']=={'FAIL->FAIL':1}

def test_case_and_trailing_slash_match(tmp_path):
    a=write(tmp_path,'a.json',[finding()]);b=write(tmp_path,'b.json',[finding('PASS',uid=finding()['resources'][0]['uid'].upper()+'/')])
    assert compare(a,b,'rg-azpathguard-lab')['matched_pairs']==1

@pytest.mark.parametrize('data',[[],{},[finding(group='rg-azpathguard-lab-copy')],[finding(status='ERROR')],[finding(),finding()]])
def test_invalid_or_empty_scope_rejected(tmp_path,data):
    with pytest.raises(ValueError):load_findings(write(tmp_path,'x.json',data),'rg-azpathguard-lab')

def test_no_common_pairs_rejected(tmp_path):
    a=write(tmp_path,'a.json',[finding()]);b=write(tmp_path,'b.json',[finding(check='different')])
    with pytest.raises(ValueError):compare(a,b,'rg-azpathguard-lab')

def test_version_change_is_visible(tmp_path):
    item=finding('PASS');item['metadata']['product']['version']='changed'
    r=compare(write(tmp_path,'a.json',[finding()]),write(tmp_path,'b.json',[item]),'rg-azpathguard-lab')
    assert not r['same_reported_tool_versions']

def test_subscription_diagnostic_linked_to_lab_is_not_lab_resource(tmp_path):
    item=finding(uid='/subscriptions/example/providers/Microsoft.Insights/diagnosticSettings/activity')
    item['resources'][0]['data']={'workspace':'/subscriptions/example/resourceGroups/rg-azpathguard-lab/providers/Microsoft.OperationalInsights/workspaces/law'}
    with pytest.raises(ValueError):load_findings(write(tmp_path,'a.json',[item]),'rg-azpathguard-lab')
