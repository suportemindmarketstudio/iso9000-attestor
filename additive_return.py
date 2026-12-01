import base64,hashlib,json,os,re,sys
from pathlib import Path

# Importacao restrita ao checkout institucional.
sys.path.insert(0,str(Path(__file__).resolve().parent))
import transport as t

def need(ok):
    if not ok:
        raise PermissionError("PRIVATE_RETURN_REJECTED")

def main():
    report,sig=map(Path,sys.argv[1:])

    for p in (report,sig):
        need(p.is_file() and not p.is_symlink())

    raw=report.read_bytes()
    signature=sig.read_bytes()

    need(0<len(raw)<=32768)
    need(0<len(signature)<=1024)

    digest=hashlib.sha256(raw).hexdigest()

    need(digest==os.environ["REPORT_PIN"])

    r=json.loads(raw)
    need(r["policy_sha256"]==os.environ["POLICY_PIN"])
    need(r["approved"] is False)
    need(r["published"] is False)
    need(r["gate2_approval"] is False)

    repo=t.configured(
      "INBOX_REPO",r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")

    repo_id=t.configured(
      "INBOX_REPO_ID",r"[1-9][0-9]{0,19}")

    workflow=t.configured(
      "RECEIPT_WORKFLOW_ID",r"[1-9][0-9]{0,19}")

    inbox=t.configured(
      "INBOX_RUN_ID",r"[1-9][0-9]{0,19}")

    run=os.environ["GITHUB_RUN_ID"]
    commit=os.environ["GITHUB_SHA"]

    need(re.fullmatch("[1-9][0-9]{0,19}",run))
    need(re.fullmatch("[a-f0-9]{40}",commit))

    token=t.installation_token("write")

    try:
        metadata=t.json_api("/repos/"+repo,token)

        need(metadata.get("private") is True)
        need(str(metadata.get("id"))==repo_id)

        data={
          "ref":"main",
          "inputs":{
            "report_b64":base64.b64encode(raw).decode(),
            "signature_b64":
                base64.b64encode(signature).decode(),
            "report_sha256":digest,
            "inbox_run_id":inbox,
            "attestor_run_id":run,
            "attestor_commit":commit
          }
        }

        path=f"/repos/{repo}/actions/workflows/{workflow}/dispatches"

        with t.request_api(path,token,data) as response:
            need(response.status in (200,204))
    finally:
        t.revoke_installation(token)

    print("PRIVATE_RETURN_DISPATCH_ACCEPTED")

if __name__=="__main__":
    try:
        main()
    except Exception:
        sys.exit("private additive return rejected")
