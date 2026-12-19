"""Sign exactly an independently reviewed manual package."""
import base64
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import final_gate1
import manual_policy_v1

def sign_manual(source, output):
    if {p.name for p in source.iterdir()} != {n+'.json' for n in manual_policy_v1.FIELDS}:
        raise ValueError('unexpected manual input files')
    data = {n: final_gate1.read(source/(n+'.json'), 16000) for n in manual_policy_v1.FIELDS}
    request = final_gate1.field('FINAL_REQUEST')
    s = manual_policy_v1.verify(data, request)
    for key, name in (('pacote', 'FINAL_PACKAGE'), ('manifesto', 'FINAL_MANIFESTO'), ('base', 'FINAL_BASE')):
        if s[key] != final_gate1.field(name):
            raise ValueError('manual launch does not match independent review')
    result = {'rota':s['origem'], 'auditor_uid':984, 'pedido_sha256':request,
              'pacote':s['pacote'], 'evidencia':s['evidencia'], 'decisao':s['decisao']}
    final_gate1.sign(final_gate1.can(result), output)

def deliver(output):
    repo=final_gate1.field('INBOX_REPO',r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+')
    repository=final_gate1.field('INBOX_REPO_ID',r'[1-9][0-9]{0,19}')
    workflow=final_gate1.field('FINAL_RECEIPT_WORKFLOW_ID',r'[1-9][0-9]{0,19}')
    rid=final_gate1.field('INBOX_RUN_ID',r'[1-9][0-9]{0,19}')
    signer_run=final_gate1.field('GITHUB_RUN_ID',r'[1-9][0-9]{0,19}')
    signer_commit=final_gate1.field('GITHUB_SHA',r'[0-9a-f]{40}')
    def b64(p):return base64.b64encode(final_gate1.read(output/p,32000)).decode()
    token=final_gate1.transport.installation_token('write')
    try:
        info=final_gate1.transport.json_api('/repos/'+repo,token)
        final_gate1.need(info['private'] is True and str(info['id'])==repository)
        data={'ref':'main','inputs':{'mode':'delivery_receipt','request_sha256':final_gate1.field('FINAL_REQUEST'),'laudo_b64':b64('laudo.json'),
              'signature_b64':b64('laudo.sig'),'inbox_run_id':rid,'signer_run_id':signer_run,'signer_commit':signer_commit}}
        source=Path(os.environ['RUNNER_TEMP'])/'manual-gate1-input'
        evidence={k:final_gate1.read(source/(k+'.json'),16000) for k in manual_policy_v1.FIELDS}
        policy=manual_policy_v1.verify(evidence,final_gate1.field('FINAL_REQUEST'))
        expected=dict(rota=policy['origem'],auditor_uid=984,pedido_sha256=final_gate1.field('FINAL_REQUEST'),
                      pacote=policy['pacote'],evidencia=policy['evidencia'],decisao=policy['decisao'])
        final_gate1.need(final_gate1.read(output/'laudo.json',16000)==manual_policy_v1.canon(expected))
        data['inputs'].update(policy_auth='signed',**{k+'_b64':base64.b64encode(v).decode('ascii') for k,v in evidence.items()})
        with final_gate1.transport.request_api(f'/repos/{repo}/actions/workflows/{workflow}/dispatches',token,data) as response:
            final_gate1.need(response.status in (200,204))
    finally:final_gate1.transport.revoke_installation(token)

if __name__ == '__main__':
    try:
        os.umask(0o077)
        if len(sys.argv) != 4 or sys.argv[1] not in ('sign','return'):
            raise ValueError('unexpected arguments')
        if sys.argv[1]=='sign': sign_manual(Path(sys.argv[2]), Path(sys.argv[3]))
        else: deliver(Path(sys.argv[3]))
    except Exception:
        sys.exit('manual Gate 1 signer rejected')
