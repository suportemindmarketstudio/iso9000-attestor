"""Final Gate 1: sign only evidence approved by the independently pinned policy."""
import base64,hashlib,json,os,re,subprocess,sys,tempfile,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import transport
import policy_v2

NS='mms-oc0014-publicacao-gate1-v1'
SIGNER='iso9000-v2-uid984'
def need(v):
    if not v:raise ValueError('final gate evidence rejected')
def digest(b):return hashlib.sha256(b).hexdigest()
def can(x):return json.dumps(x,sort_keys=True,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()
def field(key,rx=r'[0-9a-f]{64}'):
    v=os.environ.get(key,'');need(re.fullmatch(rx,v) is not None);return v
def read(p,maxsize=128000):
    need(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=maxsize)
    b=p.read_bytes();need(0<len(b)<=maxsize);return b
def review(path):
    auth=os.environ.get('POLICY_AUTH','fixed')
    need(auth in ('fixed','signed'))
    if auth=='signed':
        need({p.name for p in path.iterdir()}=={k+'.json' for k in policy_v2.FILES})
        evidence={k:read(path/(k+'.json')) for k in policy_v2.FILES}
        a=policy_v2.verify(evidence,field('FINAL_REQUEST'))
        need(a['oc']==field('FINAL_OC',r'OC-[0-9]{4}') and
             all(a[k]==field('FINAL_'+k.upper()) for k in ('package','manifesto','base')))
        now=int(time.time())
        return can(dict(oc=a['oc'],action='PUBLICAR_'+a['oc'].replace('-',''),destination='PAINEL_OFICIAL',
          scope='PRODUCAO',package=a['package'],manifesto=a['manifesto'],base=a['base'],signer=SIGNER,uid=984,
          decision='APROVADO',issued=now,expires=min(now+3600,a['expires']),runtime=a['runtime']))
    need({p.name for p in path.iterdir()}=={'policy.json','request.json','passkey.json','receiver.json'})
    policy,request,passkey,receiver=[read(path/n) for n in ('policy.json','request.json','passkey.json','receiver.json')]
    need(digest(policy)==field('FINAL_POLICY_SHA256'))
    params={k:field('FINAL_'+k.upper()) for k in ('request','package','manifesto','base')}
    need(digest(request)==params['request'])
    approved=json.loads(policy)
    expected={'request_sha256':params['request'],'passkey_sha256':digest(passkey),'receiver_sha256':digest(receiver),
      'package':params['package'],'manifesto':params['manifesto'],'base':params['base'],'auditor_uid':984,'policy_version':1,
      'scope':'PRODUCAO','conclusion':'AUTHORIZED_TO_SIGN_FINAL_GATE1'}
    need(approved==expected)
    r,p,m=map(json.loads,(request,passkey,receiver))
    oc=field('FINAL_OC',r'OC-[0-9]{4}')
    for x in (r,p,m):
        need(all(x[k]==params[k] for k in ('package','manifesto','base')))
        need(x['gate1_final'] is False and x['publicacao'] is False)
    need(r['tipo']=='PEDIDO_AUDITORIA_INDEPENDENTE' and r['auditor_uid']==984)
    need(p['tipo']=='ADENDO_PROVA_PASSKEY_ATIVA' and m['tipo']=='ADENDO_RECEPTOR_GATE2' and m['oc']==oc)
    need(p['pedido_original_sha256']==m['pedido_original_sha256']==params['request'])
    need(m['adendo_passkey_sha256']==digest(passkey) and m['alvos_base_conferidos']==14)
    need(type(p['consulta_passkey']['credenciais_publicas_ativas']) is int and 1<=p['consulta_passkey']['credenciais_publicas_ativas']<=16)
    need(m['armado'] is False and m['passkey_producao'] is False)
    need(m['rota_real']=={'inicio':423,'confirmar':423,'motivo':'LAUDO_ISO9000_AUSENTE'})
    need(m['fixture']=={'sem_laudo':'RECUSADO','origem_errada':'RECUSADA','assinatura_errada':'RECUSADA','prova_valida':'ACEITA_APENAS_EM_FIXTURE','repeticao':'RECUSADA','motor_real':'NAO_CHAMADO'})
    need(re.fullmatch('[0-9a-f]{64}',m['runtime']) is not None)
    now=int(time.time())
    return can(dict(oc=oc,action='PUBLICAR_'+oc.replace('-',''),destination='PAINEL_OFICIAL',scope='PRODUCAO',
      package=params['package'],manifesto=params['manifesto'],base=params['base'],signer=SIGNER,uid=984,
      decision='APROVADO',issued=now,expires=now+3600,runtime=m['runtime']))
def sign(data,output):
    text=os.environ.pop('SIGNING_KEY','')
    need(text.startswith('-----BEGIN OPENSSH PRIVATE KEY-----') and len(text)<=32000)
    registry=base64.b64decode(os.environ['FINAL_ALLOWED_SIGNERS_B64'],validate=True)
    need(digest(registry)==field('FINAL_ALLOWED_SIGNERS_SHA256') and len(registry.splitlines())==1 and registry.split()[0]==SIGNER.encode())
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix='gate1-key-') as loc:
        root=Path(loc);key=root/'key';reg=root/'allowed_signers';body=output/'laudo.json'
        key.write_text(text.rstrip('\n')+'\n');key.chmod(0o600)
        reg.write_bytes(registry);body.write_bytes(data)
        try:
            subprocess.run(['/usr/bin/ssh-keygen','-q','-Y','sign','-f',str(key),'-n',NS,str(body)],check=True,capture_output=True,timeout=7)
        finally:key.unlink()
        body.with_suffix('.json.sig').rename(output/'laudo.sig')
        subprocess.run(['/usr/bin/ssh-keygen','-Y','verify','-f',str(reg),'-I',SIGNER,'-n',NS,'-s',str(output/'laudo.sig')],input=data,check=True,capture_output=True,timeout=7)
def deliver(output):
    repo=field('INBOX_REPO',r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+')
    repository=field('INBOX_REPO_ID',r'[1-9][0-9]{0,19}')
    workflow=field('FINAL_RECEIPT_WORKFLOW_ID',r'[1-9][0-9]{0,19}')
    rid=field('INBOX_RUN_ID',r'[1-9][0-9]{0,19}')
    signer_run=field('GITHUB_RUN_ID',r'[1-9][0-9]{0,19}')
    signer_commit=field('GITHUB_SHA',r'[0-9a-f]{40}')
    def b64(p):return base64.b64encode(read(output/p,32000)).decode()
    token=transport.installation_token('write')
    try:
        info=transport.json_api('/repos/'+repo,token)
        need(info['private'] is True and str(info['id'])==repository)
        data={'ref':'main','inputs':{'request_sha256':field('FINAL_REQUEST'),'laudo_b64':b64('laudo.json'),
              'signature_b64':b64('laudo.sig'),'inbox_run_id':rid,'signer_run_id':signer_run,'signer_commit':signer_commit}}
        if os.environ.get('POLICY_AUTH','fixed')=='signed':
            source=Path(os.environ['RUNNER_TEMP'])/'final-gate1-input'
            evidence={k:read(source/(k+'.json')) for k in policy_v2.FILES}
            policy_v2.verify(evidence,field('FINAL_REQUEST'))
            data['inputs'].update(policy_auth='signed',**policy_v2.payload(evidence))
        with transport.request_api(f'/repos/{repo}/actions/workflows/{workflow}/dispatches',token,data) as response:
            need(response.status in (200,204))
    finally:transport.revoke_installation(token)
if __name__=='__main__':
    try:
        os.umask(0o077)
        mode,source=sys.argv[1:3]
        if mode=='sign':sign(review(Path(source)),Path(sys.argv[3]))
        elif mode=='return':deliver(Path(source))
        else:need(False)
    except Exception:sys.exit('final gate policy did not complete')
