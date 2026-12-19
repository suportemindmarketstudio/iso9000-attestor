"""Origin-neutral Gate 1 admission. Verify signed ISO review; never manufacture one."""
import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

HEX = re.compile(r'[a-f0-9]{64}\Z')
IDENT = re.compile(r'[A-Za-z0-9_.:-]{1,96}\Z')
FIELDS = frozenset(('request', 'policy', 'policy_signature'))
BIND = frozenset(('origem', 'pedido', 'pacote', 'manifesto', 'base',
                  'reversao', 'evidencia', 'artefato', 'alvo', 'versao', 'criterio_visual'))
ISSUER = 'iso9000-policy-uid984'
NS = 'mms-iso9000-policy-v2'

def require(condition):
    if not condition:
        raise ValueError('ISO9000 delivery policy rejected')

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canon(doc):
    return json.dumps(doc, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(',', ':')).encode()

def verify(raw, request_sha, now=None):
    require(type(raw) is dict and set(raw) == FIELDS)
    require(all(type(x) is bytes and 0 < len(x) <= 16000 for x in raw.values()))
    require(sha(raw['request']) == request_sha)
    trust = base64.b64decode(os.environ.get('FINAL_POLICY_ISSUER_B64', ''), validate=True)
    require(0 < len(trust) <= 3000 and sha(trust) == os.environ.get('FINAL_POLICY_ISSUER_SHA256'))
    require(re.fullmatch(rb'iso9000-policy-uid984 namespaces="mms-iso9000-policy-v2" ssh-ed25519 [A-Za-z0-9+/=]+\n', trust))
    r = json.loads(raw['request'])
    s = json.loads(raw['policy'])
    require(type(r) is dict and set(r) == BIND and canon(r) == raw['request'])
    require(all(type(r[k]) is str and IDENT.fullmatch(r[k]) and r[k] not in ('.','..') for k in ('origem', 'pedido')))
    require(all(type(r[k]) is str and IDENT.fullmatch(r[k]) and r[k] not in ('.','..') for k in ('alvo', 'versao')))
    require(all(type(r[k]) is str and HEX.fullmatch(r[k]) for k in (
        'pacote', 'manifesto', 'base', 'reversao', 'evidencia', 'artefato')))
    require(type(r['criterio_visual']) is bool)
    extras = {'schema', 'auditor_uid', 'escopo', 'request_sha256', 'decisao',
              'revisao_visual', 'emitido', 'expira'}
    require(type(s) is dict and set(s) == BIND | extras and canon(s) == raw['policy'])
    require(all(s[k] == r[k] for k in BIND))
    require(s['schema'] == 'MMS_ISO_PEDIDO_V1' and s['auditor_uid'] == 984
            and s['escopo'] == 'AUDITORIA_SEM_PUBLICACAO' and s['request_sha256'] == request_sha)
    require(s['decisao'] in ('APROVADO', 'REPROVADO')
            and ((r['criterio_visual'] and type(s['revisao_visual']) is bool
                  and (s['decisao'] != 'APROVADO' or s['revisao_visual'] is True))
                 or (not r['criterio_visual'] and s['revisao_visual'] is None)))
    now = int(time.time()) if now is None else now
    require(type(s['emitido']) is int and type(s['expira']) is int
            and s['emitido'] <= now < s['expira'] <= s['emitido'] + 7200)
    with tempfile.TemporaryDirectory(prefix='iso-manual-verify-') as t:
        d = Path(t)
        allowed, sig = d/'allowed', d/'policy.sig'
        allowed.write_bytes(trust)
        sig.write_bytes(raw['policy_signature'])
        subprocess.run(['/usr/bin/ssh-keygen', '-Y', 'verify', '-f', str(allowed),
                        '-I', ISSUER, '-n', NS, '-s', str(sig)], input=raw['policy'],
                       check=True, capture_output=True, timeout=6, env={'PATH': '/usr/bin:/bin'})
    return s
