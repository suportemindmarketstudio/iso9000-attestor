"""Sign exactly an independently reviewed manual package."""
import json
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
    result = {'rota':'MANUAL', 'auditor_uid':984, 'pedido_sha256':request,
              'pacote':s['pacote'], 'evidencia':s['evidencia'], 'decisao':s['decisao']}
    final_gate1.sign(final_gate1.can(result), output)

if __name__ == '__main__':
    try:
        os.umask(0o077)
        if len(sys.argv) != 3:
            raise ValueError('unexpected arguments')
        sign_manual(Path(sys.argv[1]), Path(sys.argv[2]))
    except Exception:
        sys.exit('manual Gate 1 signer rejected')
