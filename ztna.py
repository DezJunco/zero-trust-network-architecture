"""Local Zero Trust policy simulator; not a network security product."""
from dataclasses import dataclass, replace
from time import perf_counter_ns
import csv

POLICY_VERSION = '1.0'
PERMISSIONS = {
    'employee': {'portal': {'read'}},
    'hr': {'portal': {'read'}, 'hr_records': {'read', 'update'}},
    'it_admin': {'portal': {'read'}, 'admin_console': {'manage'}},
    'guest': {'portal': {'read'}},
}
SENSITIVE = {'hr_records', 'admin_console'}

@dataclass(frozen=True)
class Identity:
    user_id: str
    role: str
    authentication_valid: bool = True
    mfa_verified: bool = False

@dataclass(frozen=True)
class Endpoint:
    device_id: str
    registered: bool = True
    compliance_status: str = 'compliant'
    posture_timestamp: int | None = 0

@dataclass(frozen=True)
class Request:
    case_id: str
    user_id: str
    device_id: str
    resource: str = 'portal'
    action: str = 'read'
    risk_level: str = 'low'
    event_time: int = 0
    step_up_verified: bool = False

@dataclass
class Session:
    session_id: str
    user_id: str
    device_id: str
    resource: str
    action: str
    expires_at: int
    last_event_time: int
    state: str = 'active'

@dataclass(frozen=True)
class Result:
    decision: str
    reason_code: str
    session_state: str
    session_id: str = ''

class PolicyEngine:
    def evaluate(self, r, user, device):
        if user is None or user.authentication_valid is not True:
            return 'Deny', 'IDENTITY'
        if r.action not in PERMISSIONS.get(user.role, {}).get(r.resource, set()):
            return 'Deny', 'ENTITLEMENT'
        if device is None or device.posture_timestamp is None or not 0 <= r.event_time - device.posture_timestamp <= 300:
            return 'Deny', 'POSTURE_FRESHNESS'
        if device.compliance_status != 'compliant':
            return 'Deny', 'DEVICE_STATUS'
        if device.registered is not True and not (device.registered is False and user.role == 'guest' and r.resource == 'portal'):
            return 'Deny', 'DEVICE_REGISTRATION'
        if r.risk_level not in {'low', 'elevated', 'high'} or r.risk_level == 'high':
            return 'Deny', 'RISK'
        if (r.resource in SENSITIVE and user.mfa_verified is not True) or (r.risk_level == 'elevated' and r.step_up_verified is not True):
            return 'Step-up', 'AUTH_STRENGTH'
        if user.role == 'guest':
            return 'Restrict', 'GUEST_SCOPE'
        return 'Allow', 'POLICY_OK'

class Simulator:
    def __init__(self, identities, endpoints):
        self.identities = {x.user_id: x for x in identities}
        self.endpoints = {x.device_id: x for x in endpoints}
        self.engine = PolicyEngine()
        self.sessions = {}
        self.audit = []

    def _record(self, r, start, decision, reason, session=None):
        result = Result(decision, reason, session.state if session else 'none', session.session_id if session else '')
        self.audit.append(dict(case_id=r.case_id, decision=decision, reason_code=reason,
                               session_state=result.session_state, elapsed_ms=(perf_counter_ns()-start)/1e6,
                               policy_version=POLICY_VERSION, event_time=r.event_time,
                               user_id=r.user_id, device_id=r.device_id, resource=r.resource,
                               action=r.action, session_id=result.session_id))
        return result

    def _evaluate(self, r):
        return self.engine.evaluate(r, self.identities.get(r.user_id), self.endpoints.get(r.device_id))

    def request(self, r):
        start = perf_counter_ns()
        decision, reason = self._evaluate(r)
        session = None
        if decision in {'Allow', 'Restrict'}:
            sid = f'S{len(self.sessions)+1:03d}'
            session = Session(sid, r.user_id, r.device_id, r.resource, r.action, r.event_time + 900, r.event_time)
            self.sessions[sid] = session
        return self._record(r, start, decision, reason, session)

    def operate(self, sid, r, monitoring=False):
        start = perf_counter_ns()
        s = self.sessions.get(sid)
        if s is None or s.state != 'active':
            return self._record(r, start, 'Deny', 'SESSION_INACTIVE', s)
        if r.event_time < s.last_event_time:
            return self._record(r, start, 'Deny', 'SESSION_TIME_ORDER', s)
        if r.event_time >= s.expires_at:
            s.state = 'expired'
            return self._record(r, start, 'Deny', 'SESSION_EXPIRED', s)
        if (s.user_id, s.device_id, s.resource, s.action) != (r.user_id, r.device_id, r.resource, r.action):
            return self._record(r, start, 'Deny', 'SESSION_SCOPE', s)
        s.last_event_time = r.event_time
        decision, reason = self._evaluate(r)
        if decision == 'Deny':
            s.state = 'revoked'
            return self._record(r, start, 'Terminate', reason, s)
        if decision == 'Step-up':
            # Suspend use until fresh evidence is supplied; close old session.
            s.state = 'revoked'
        return self._record(r, start, decision, reason, s)

    def export_audit(self, path):
        if self.audit:
            with open(path, 'w', newline='', encoding='utf-8') as f:
                w = csv.DictWriter(f, fieldnames=list(self.audit[0]))
                w.writeheader(); w.writerows(self.audit)

def fixture():
    return Simulator([Identity('E1','employee'), Identity('H1','hr'),
                      Identity('A1','it_admin',mfa_verified=True), Identity('G1','guest')],
                     [Endpoint('D1'), Endpoint('D2', compliance_status='noncompliant'),
                      Endpoint('D3', registered=False), Endpoint('D4', posture_timestamp=None)])

if __name__ == '__main__':
    sim = fixture()
    print('ZERO TRUST NETWORK ARCHITECTURE | LOCAL SIMULATOR')
    print('Synthetic identities and endpoints; no live network access.')
    print('Users: E1 employee, H1 HR, A1 IT admin, G1 guest')
    print('Devices: D1 compliant, D2 noncompliant, D3 unmanaged, D4 unknown posture')
    while True:
        command = input('\nRequest or quit [r/q]: ').strip().lower()
        if command == 'q': break
        if command != 'r': continue
        user = input('User ID: ').strip().upper()
        device = input('Device ID: ').strip().upper()
        resource = input('Resource (portal/hr_records/admin_console): ').strip()
        action = input('Action (read/update/manage): ').strip()
        risk = input('Risk (low/elevated/high): ').strip()
        result = sim.request(Request(f'UI{len(sim.audit)+1}',user,device,resource,action,risk))
        print(f'{result.decision} | {result.reason_code} | session={result.session_state}')
    sim.export_audit('ui_audit.csv')
