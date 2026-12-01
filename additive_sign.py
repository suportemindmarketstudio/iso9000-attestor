import base64,hashlib,json,os,re
import subprocess,sys,tempfile
from pathlib import Path

NS="mms-oc0014-e001-additive-v1"
PRINCIPAL="iso9000-stage-readonly"

def need(ok):
    if not ok:
        raise PermissionError("ADDITIVE_SIGNATURE_REJECTED")

def sha(b):
    return hashlib.sha256(b).hexdigest()

def field(name):
    value=os.environ.get(name,"")
    need(re.fullmatch("[0-9a-f]{64}",value))
    return value

def main():
    os.umask(0o077)
    src,dest=map(Path,sys.argv[1:])

    need(src.is_file() and not src.is_symlink())
    need(not dest.exists() and not dest.is_symlink())

    raw=src.read_bytes()
    need(0<len(raw)<=32768)
    need(sha(raw)==field("REPORT_PIN"))

    r=json.loads(raw)

    need(r["schema"]==
         "MMS_ISO9000_E001_ADDITIVE_REPORT_V1")
    need(r["scope"]=="ADDITIVE_CONTINUITY_ONLY")
    need(r["policy_sha256"]==field("POLICY_PIN"))
    need(r["independent_checks_passed"]==12)
    need(len(set(r["independent_checks"]))==12)
    need(r["historical_signature_reverified"] is True)
    need(r["historical_suite_rerun"] is False)
    need(r["original_databases_examined_remotely"] is False)
    need(r["approved"] is False
         and r["published"] is False
         and r["gate2_approval"] is False)

    registry=base64.b64decode(
        os.environ["REGISTRY_B64"],validate=True)

    need(sha(registry)==field("REGISTRY_PIN"))
    need(0<len(registry)<=16384)

    key=os.environ.pop("SIGNING_KEY","")
    need(key.startswith(
        "-----BEGIN OPENSSH PRIVATE KEY-----"))
    need(len(key)<=32000)

    with tempfile.TemporaryDirectory() as td:
        d=Path(td)
        private=d/"key"
        allowed=d/"allowed_signers"
        report=d/"report"

        fd=os.open(private,os.O_CREAT|os.O_EXCL|
                   os.O_WRONLY,0o600)
        try:
            with os.fdopen(fd,"wb") as f:
                f.write((key.rstrip("\n")+"\n").encode())
            del key

            report.write_bytes(raw)
            allowed.write_bytes(registry)

            subprocess.run([
              "/usr/bin/ssh-keygen","-q","-Y","sign",
              "-f",str(private),"-n",NS,str(report)
            ],stdin=subprocess.DEVNULL,
              stdout=subprocess.DEVNULL,
              stderr=subprocess.DEVNULL,
              check=True,timeout=8,
              env={"PATH":"/usr/bin:/bin"})
        finally:
            private.unlink()

        sig=d/"report.sig"

        subprocess.run([
          "/usr/bin/ssh-keygen","-Y","verify",
          "-f",str(allowed),"-I",PRINCIPAL,
          "-n",NS,"-s",str(sig)
        ],input=raw,capture_output=True,
          check=True,timeout=8)

        with dest.open("xb") as f:
            f.write(sig.read_bytes())

    print("ADDITIVE_SIGNATURE_CREATED")

if __name__=="__main__":
    try:
        main()
    except Exception:
        sys.exit("additive signing rejected")
