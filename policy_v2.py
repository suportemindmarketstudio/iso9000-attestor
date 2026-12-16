"""Verify detached policy signatures from the independently registered UID 984."""
import base64,hashlib,json,os,re,subprocess,tempfile,time
from pathlib import Path
FILES=('request','passkey','receiver','policy','policy_signature')
ISSUER='iso9000-policy-uid984'
NS='mms-iso9000-policy-v2'
LIMIT=26000
def need(v):
    if not v: raise ValueError('ISO9000 policy rejected')
def sha(v):return hashlib.sha256(v).hexdigest()
def can(x):return json.dumps(x,sort_keys=True,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()
def payload(raw):
    need(set(raw)==set(FILES) and 0<sum(map(len,raw.values()))<=LIMIT and all(raw.values()))
    return {k+'_b64':base64.b64encode(raw[k]).decode('ascii') for k in FILES}
def inputs():
    data={k:os.environ.get(k.upper()+'_B64','') for k in FILES}
    need(all(0<len(b)<=LIMIT*2 for b in data.values()))
    out={k:base64.b64decode(b,validate=True) for k,b in data.items()}
    payload(out)
    return out
def verify(raw,request,now=None):
    payload(raw)
    need(sha(raw['request'])==request)
    trust=base64.b64decode(os.environ.get('FINAL_POLICY_ISSUER_B64',''),validate=True)
    need(len(trust)<=3000 and sha(trust)==os.environ.get('FINAL_POLICY_ISSUER_SHA256'))
    need(re.fullmatch(rb'iso9000-policy-uid984 namespaces="mms-iso9000-policy-v2" ssh-ed25519 [A-Za-z0-9+/=]+\n',trust))
    a=json.loads(raw['policy'])
    fields={'oc','package','manifesto','base','runtime','request_sha256','passkey_sha256','receiver_sha256',
            'auditor_uid','policy_version','scope','conclusion','issued','expires'}
    need(type(a) is dict and set(a)==fields and raw['policy']==can(a))
    need(a['auditor_uid']==984 and a['policy_version']==2 and a['scope']=='PRODUCAO'
         and a['conclusion']=='AUTHORIZED_TO_SIGN_FINAL_GATE1' and re.fullmatch(r'OC-[0-9]{4}',a['oc']))
    need(all(re.fullmatch('[a-f0-9]{64}',a[k]) for k in ('package','manifesto','base','runtime')))
    need(a['request_sha256']==request and a['passkey_sha256']==sha(raw['passkey']) and a['receiver_sha256']==sha(raw['receiver']))
    now=int(time.time()) if now is None else now
    need(type(a['issued']) is int and type(a['expires']) is int and a['issued']<=now<a['expires']<=a['issued']+21600)
    r,p,m=(json.loads(raw[n]) for n in ('request','passkey','receiver'))
    need(all(type(x) is dict and all(x.get(k)==a[k] for k in ('package','manifesto','base'))
             and x.get('gate1_final') is False and x.get('publicacao') is False for x in (r,p,m)))
    need(r.get('auditor_uid')==984 and r.get('tipo')=='PEDIDO_AUDITORIA_INDEPENDENTE' and
         p.get('tipo')=='ADENDO_PROVA_PASSKEY_ATIVA' and m.get('tipo')=='ADENDO_RECEPTOR_GATE2')
    need(m.get('oc')==a['oc'] and m.get('runtime')==a['runtime'] and m.get('armado') is False and
         m.get('passkey_producao') is False and p.get('pedido_original_sha256')==m.get('pedido_original_sha256')==request
         and m.get('adendo_passkey_sha256')==a['passkey_sha256'])
    with tempfile.TemporaryDirectory(prefix='policy-verify-') as t:
        d=Path(t); allowed=d/'allowed';sig=d/'policy.sig'
        allowed.write_bytes(trust);sig.write_bytes(raw['policy_signature'])
        subprocess.run(['/usr/bin/ssh-keygen','-Y','verify','-f',str(allowed),'-I',ISSUER,'-n',NS,'-s',str(sig)],
                       input=raw['policy'],check=True,capture_output=True,timeout=6,env={'PATH':'/usr/bin:/bin'})
    return a
