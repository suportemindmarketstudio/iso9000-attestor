"""Data-only transfer for a detached signed attestation, no application dependencies."""
import base64
from pathlib import Path, PurePosixPath
import hashlib
import io
import json
import os
import re
import ssl
import stat
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile

API = "https://api.github.com"
TIMEOUT = 20
ARCHIVE_LIMIT = 24 * 1024 * 1024
EXPANDED_LIMIT = 48 * 1024 * 1024
BODY_LIMIT = 512 * 1024
MAX_FILES = 400
CTX = ssl.create_default_context()

def need(ok):
    if not ok:
        raise ValueError("attestor contract not satisfied")

def configured(name, pattern):
    value = os.environ.get(name, "")
    need(re.fullmatch(pattern, value) is not None)
    return value

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *unused):
        return None

OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX), NoRedirect())

def read_limited(response, limit):
    data = response.read(limit + 1)
    need(len(data) <= limit)
    return data

def request_api(path, token, payload=None):
    need(path.startswith("/repos/"))
    headers = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json"}
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return OPENER.open(urllib.request.Request(API + path, headers=headers, data=data), timeout=TIMEOUT)

def json_api(path, token):
    with request_api(path, token) as response:
        return json.loads(read_limited(response, BODY_LIMIT))

def download(path, token):
    try:
        with request_api(path, token) as response:
            return read_limited(response, ARCHIVE_LIMIT)
    except urllib.error.HTTPError as error:
        url = error.headers.get("Location", "")
        need(error.code == 302)
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    need(parsed.scheme == "https" and parsed.port in (None, 443) and not parsed.username and not parsed.password
         and not parsed.fragment and (host.endswith(".blob.core.windows.net") or host.endswith(".actions.githubusercontent.com")))
    with OPENER.open(urllib.request.Request(url), timeout=TIMEOUT) as response:
        return read_limited(response, ARCHIVE_LIMIT)

def extract_exact(data, destination):
    need(not destination.exists())
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = archive.infolist()
        need(0 < len(members) <= MAX_FILES)
        names = set()
        seen = set()
        total = 0
        for info in members:
            name = info.filename
            need(name == info.orig_filename and len(name) <= 500 and not info.flag_bits & 1)
            path = PurePosixPath(name)
            parts = name.split("/")
            need(not path.is_absolute() and len(parts) <= 12)
            need(all(re.fullmatch(r"[A-Za-z0-9._@+()\[\]-]{1,160}", part) for part in parts))
            need(all(part not in (".", "..") and part.rstrip(".") == part for part in parts))
            need(all(part.split(".")[0].upper() not in {"CON","PRN","AUX","NUL",*(f"COM{i}" for i in range(1,10)),*(f"LPT{i}" for i in range(1,10))} for part in parts))
            key = name.casefold()
            need(key not in seen and not info.is_dir())
            mode = stat.S_IFMT((info.external_attr >> 16) & 0xffff)
            need(mode in (0, stat.S_IFREG))
            total += info.file_size
            need(0 <= info.file_size <= EXPANDED_LIMIT and total <= EXPANDED_LIMIT)
            seen.add(key)
            names.add(name)
        need(not any("/".join(name.split("/")[:i]).casefold() in seen for name in names for i in range(1, len(name.split("/")))))
        destination.mkdir(mode=0o700, parents=False)
        for info in members:
            path = destination.joinpath(*PurePosixPath(info.filename).parts)
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with path.open("xb") as out:
                content = archive.read(info)
                need(len(content) == info.file_size)
                out.write(content)

def installation_token(level):
    import tempfile
    import time
    app = configured("APP_ID", r"[A-Za-z0-9]{1,40}")
    install = configured("APP_INSTALLATION_ID", r"[1-9][0-9]{0,19}")
    repo_id = int(configured("INBOX_REPO_ID", r"[1-9][0-9]{0,19}"))
    secret = os.environ.pop("APP_PRIVATE_KEY", "")
    need(secret.startswith(("-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----")) and len(secret) <= 32000)
    def b64(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=")
    now = int(time.time())
    payload = json.dumps({"iat": now-60, "exp": now+300, "iss": app}, separators=(",", ":")).encode()
    jwt = b64(b'{"alg":"RS256","typ":"JWT"}') + b"." + b64(payload)
    with tempfile.TemporaryDirectory(prefix="app-auth-") as td:
        p = Path(td) / "app.pem"
        fd = os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd,"wb") as out:
            out.write((secret.rstrip("\n") + "\n").encode("ascii"))
        result = subprocess.run(["/usr/bin/openssl","dgst","-sha256","-sign",str(p)],
                                input=jwt,capture_output=True,timeout=8,check=True,env={"PATH":"/usr/bin:/bin"})
        jwt += b"." + b64(result.stdout)
    headers = {"Authorization": "Bearer " + jwt.decode("ascii"), "Accept": "application/vnd.github+json",
               "Content-Type":"application/json"}
    spec = json.dumps({"repository_ids":[repo_id],"permissions":{"actions":level}},separators=(",", ":")).encode()
    req = urllib.request.Request(f"{API}/app/installations/{install}/access_tokens", headers=headers, data=spec)
    with OPENER.open(req, timeout=TIMEOUT) as response:
        info = json.loads(read_limited(response, BODY_LIMIT))
    token = info.get("token", "")
    need(isinstance(token,str) and re.fullmatch(r"[A-Za-z0-9_.-]{10,400}", token) is not None)
    try:
        need(info.get("permissions", {}).get("actions") == level and
             set(info["permissions"]).issubset({"actions","metadata"}) and
             [repo.get("id") for repo in info.get("repositories", [])] == [repo_id])
    except Exception:
        revoke_installation(token)
        raise
    return token

def revoke_installation(token):
    headers = {"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json"}
    req = urllib.request.Request(API+"/installation/token", headers=headers, method="DELETE")
    with OPENER.open(req,timeout=TIMEOUT) as response:
        need(response.status == 204)


def fetch(destination, token):
    repo = configured("INBOX_REPO", r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")

    aid = configured("INBOX_ARTIFACT_ID", r"[1-9][0-9]{0,19}")
    rid = configured("INBOX_RUN_ID", r"[1-9][0-9]{0,19}")
    repository_id = configured("INBOX_REPO_ID", r"[1-9][0-9]{0,19}")
    head = configured("INBOX_PRODUCER_SHA", r"[a-f0-9]{40}")
    workflow_id = configured("INBOX_WORKFLOW_ID", r"[1-9][0-9]{0,19}")
    archive_sha = configured("INBOX_ZIP_SHA256", r"[a-f0-9]{64}")
    meta = json_api(f"/repos/{repo}", token)
    need(meta.get("private") is True and str(meta.get("id")) == repository_id)
    run = json_api(f"/repos/{repo}/actions/runs/{rid}", token)
    need(str(run.get("id")) == rid and str(run.get("workflow_id")) == workflow_id
         and run.get("head_sha") == head and run.get("head_branch") == "main"
         and run.get("event") == "workflow_dispatch" and run.get("status") == "completed"
         and run.get("conclusion") == "success" and str(run.get("repository", {}).get("id")) == repository_id
         and str(run.get("head_repository", {}).get("id")) == repository_id)
    path = f"/repos/{repo}/actions/artifacts/{aid}"
    artifact = json_api(path, token)
    binding = artifact.get("workflow_run", {})
    need(str(artifact.get("id")) == aid and artifact.get("expired") is False
         and artifact.get("digest") == "sha256:" + archive_sha
         and str(binding.get("id")) == rid and str(binding.get("repository_id")) == repository_id
         and binding.get("head_sha") == head and 0 < artifact.get("size_in_bytes", 0) <= ARCHIVE_LIMIT)
    payload = download(path + "/zip", token)
    need(hashlib.sha256(payload).hexdigest() == archive_sha)
    extract_exact(payload, destination)

def dispatch(signature, token):
    repo = configured("INBOX_REPO", r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")

    rid = configured("REPORT_INBOX_RUN_ID", r"[1-9][0-9]{0,19}")
    repo_id = configured("INBOX_REPO_ID", r"[1-9][0-9]{0,19}")
    commit = configured("AUDIT_COMMIT", r"[a-f0-9]{40}")
    workflow = configured("RECEIPT_WORKFLOW_ID", r"[1-9][0-9]{0,19}")
    need(not signature.is_symlink() and signature.is_file() and 0 < signature.stat().st_size <= 1024)
    metadata = json_api(f"/repos/{repo}", token)
    need(metadata.get("private") is True and str(metadata.get("id")) == repo_id)
    data = {"ref":"main", "inputs": {"mode":"receipt", "source_commit":commit, "inbox_run_id":rid,
            "signature_b64": base64.b64encode(signature.read_bytes()).decode("ascii")}}
    with request_api(f"/repos/{repo}/actions/workflows/{workflow}/dispatches", token, data) as response:
        need(response.status in (200, 204))

def main(argv):
    need(len(argv) == 3)
    if argv[1] == "fetch":
        token = installation_token("read")
        try:
            fetch(Path(argv[2]), token)
        finally:
            revoke_installation(token)
    elif argv[1] == "dispatch":
        token = installation_token("write")
        try:
            dispatch(Path(argv[2]), token)
        finally:
            revoke_installation(token)
    else:
        need(False)

if __name__ == "__main__":
    try:
        main(sys.argv)
    except Exception:
        sys.exit("attestation transport rejected the operation")



