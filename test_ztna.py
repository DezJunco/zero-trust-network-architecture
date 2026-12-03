import csv, json, statistics, platform, unittest
from dataclasses import replace
from pathlib import Path
from ztna import fixture, Request

BASE = Request('T01','E1','D1')
# Expected outcomes declared before execution, from Chapter 3 Table 3.7.
EXPECTED = {
'T01':('Allow','active'), 'T02':('Deny','none'), 'T03':('Deny','none'),
'T04':('Deny','none'), 'T05':('Step-up','none'), 'T06':('Restrict','active'),
'T07':('Terminate','revoked'), 'T08':('Deny','none'), 'T09':('Deny','expired'),
'T10':('Deny','active'), 'X01':('Deny','none'), 'X02':('Deny','none'),
'X03':('Step-up','none'), 'X04':('Allow','active'), 'X05':('Allow','active'),
'X06':('Deny','revoked'), 'X07':('Deny','none'), 'X08':('Terminate','revoked'),
'X09':('Deny','none'), 'X10':('Deny','none'), 'X11':('Deny','none'),
'X12':('Deny','none'), 'X13':('Deny','none'), 'X14':('Allow','active'), 'X15':('Deny','active'),
}

def run_case(case):
    s=fixture(); r=replace(BASE,case_id=case)
    if case=='T02': s.identities['E1']=replace(s.identities['E1'],authentication_valid=False)
    if case=='T03': r=replace(r,resource='hr_records')
    if case=='T04': r=replace(r,device_id='D2')
    if case=='T05': r=replace(r,user_id='H1',resource='hr_records')
    if case=='T06': r=replace(r,user_id='G1',device_id='D3')
    if case=='T08': r=replace(r,event_time=301)
    if case=='X01': r=replace(r,user_id='UNKNOWN')
    if case=='X02': r=replace(r,device_id='D4')
    if case=='X03': r=replace(r,risk_level='elevated')
    if case=='X04': r=replace(r,risk_level='elevated',step_up_verified=True)
    if case=='X05':
        s.identities['H1']=replace(s.identities['H1'],mfa_verified=True)
        r=replace(r,user_id='H1',resource='hr_records',action='update')
    if case=='X07': r=replace(r,device_id='D3')
    if case=='X09': r=replace(r,risk_level='unknown')
    if case=='X10': r=replace(r,risk_level='high',step_up_verified=True)
    if case=='X11': r=replace(r,resource='admin_console',action='manage')
    if case=='X12': r=replace(r,user_id='G1',resource='hr_records',device_id='D3')
    if case=='X13': r=replace(r,event_time=-1)
    if case=='X14': r=replace(r,event_time=300)
    if case=='X15':
        sid=s.request(replace(r,case_id=case+'-setup',event_time=100)).session_id
        out=s.operate(sid,replace(r,event_time=50))
    elif case in {'T07','T09','T10','X06','X08'}:
        sid=s.request(replace(r,case_id=case+'-setup')).session_id
        if case=='T07': out=s.operate(sid,replace(r,risk_level='high',event_time=10),monitoring=True)
        elif case=='T09': out=s.operate(sid,replace(r,event_time=900))
        elif case=='T10': out=s.operate(sid,replace(r,resource='hr_records'))
        elif case=='X06':
            s.operate(sid,replace(r,case_id=case+'-revoke',risk_level='high'),monitoring=True)
            out=s.operate(sid,r)
        else:
            s.endpoints['D1']=replace(s.endpoints['D1'],compliance_status='noncompliant')
            out=s.operate(sid,r,monitoring=True)
    else: out=s.request(r)
    return out,s.audit

class Verification(unittest.TestCase):
    def test_scenarios(self):
        for case, expected in EXPECTED.items():
            with self.subTest(case=case):
                result, audit=run_case(case)
                self.assertEqual((result.decision,result.session_state),expected)
                self.assertEqual(audit[-1]['case_id'],case)
                self.assertTrue(audit[-1]['reason_code'])
                self.assertEqual(audit[-1]['policy_version'],'1.0')

if __name__=='__main__':
    rows=[]; all_audit=[]
    for case, expected in EXPECTED.items():
        result,audit=run_case(case); all_audit.extend(audit)
        actual=(result.decision,result.session_state)
        rows.append(dict(case_id=case,expected_decision=expected[0],expected_state=expected[1],
                         actual_decision=actual[0],actual_state=actual[1],reason=result.reason_code,
                         passed=actual==expected,elapsed_ms=audit[-1]['elapsed_ms']))
    for name, data in [('results.csv',rows),('audit.csv',all_audit)]:
        with open(name,'w',newline='',encoding='utf-8') as f:
            w=csv.DictWriter(f,fieldnames=list(data[0])); w.writeheader(); w.writerows(data)
    times=[r['elapsed_ms'] for r in rows[:10]]
    summary=dict(python=platform.python_version(),system=platform.system(),machine=platform.machine(),
                 primary_passed=sum(r['passed'] for r in rows[:10]),primary_total=10,
                 supplementary_passed=sum(r['passed'] for r in rows[10:]),supplementary_total=len(rows)-10,
                 audit_records=len(all_audit),primary_min_ms=min(times),primary_median_ms=statistics.median(times),primary_max_ms=max(times))
    Path('summary.json').write_text(json.dumps(summary,indent=2))
    print(json.dumps(summary,indent=2)); unittest.main(argv=['test_ztna'],verbosity=2)
