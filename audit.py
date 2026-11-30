"""Private evidence review adapter for a pinned, trusted policy."""
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HEX = r"[0-9a-f]{64}"
ID = r"[A-Za-z0-9_.@-]{1,96}"
REL = r"[A-Za-z0-9][A-Za-z0-9./_+()\[\]@-]{0,499}"

class PolicyBoundary(Exception):
    pass

def need(ok):
    if not ok:
        raise ValueError("gate policy did not accept candidate")

def field(name, pattern):
    value = os.environ.get(name, "")
    need(re.fullmatch(pattern, value) is not None)
    return value

def sha(blob):
    return hashlib.sha256(blob).hexdigest()

def pinned(path, digest, maximum):
    need(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= maximum)
    blob = path.read_bytes()
    need(len(blob) <= maximum and sha(blob) == digest)
    return blob

def pinned_policy():
    blob = base64.b64decode(os.environ.get("PRIVATE_VERIFIER_B64", ""), validate=True)
    need(0 < len(blob) <= 32000 and sha(blob) == field("PRIVATE_VERIFIER_SHA256", HEX))
    scope = {"__name__": "private_pinned_policy"}
    exec(compile(blob, "private_pinned_policy", "exec", dont_inherit=True), scope)
    need(callable(scope.get("_check")) and callable(scope.get("verify")) and isinstance(scope.get("NS"), str))
    return scope

def options(root):
    runtime_paths = pinned(root / "expected-paths-from-frozen-inventory.json", field("PIN_PATHS", HEX), 300000)
    raw = json.loads(runtime_paths)
    need(type(raw) is list and raw and len(raw) <= 2048 and all(isinstance(path, str) for path in raw))
    need(len(set(raw)) == len(raw))
    app, evidence = root / "app", root / "evidence"
    need(app.is_dir() and evidence.is_dir() and not app.is_symlink() and not evidence.is_symlink())
    expected_manifest = field("PIN_MANIFEST", HEX)
    expected_revision = field("PIN_REVISION", HEX)
    manifest = pinned(root / "manifest.json", expected_manifest, 300000)
    report = pinned(root / "gate1.unsigned.json", field("PIN_CANDIDATE", HEX), 300000)
    review_file = field("PIN_REVIEW_FILE", REL)
    need(not any(part in ("", ".", "..") for part in review_file.split("/")))
    principal = field("PIN_PRINCIPAL", ID)
    origin = field("PIN_ORIGIN", r"https://[A-Za-z0-9.-]+")
    audit_sha = field("PIN_AUDIT_COMMIT", r"[a-f0-9]{40}")
    receipt = root / "source-commit.txt"
    need(receipt.is_file() and not receipt.is_symlink() and receipt.stat().st_size == 41)
    need(receipt.read_bytes() == (audit_sha + "\n").encode("ascii"))
    return dict(app=app, evidence=evidence, manifest=manifest, report=report,
                expected_manifest_sha=expected_manifest, expected_review_sha=expected_revision,
                expected_app_paths=raw, expected_review_file=review_file, expected_principal=principal,
                expected_lab_origin=origin, now=datetime.now(timezone.utc))

def review(policy, opts):
    def boundary(principal, body):
        need(principal == opts["expected_principal"] and body == opts["report"])
        raise PolicyBoundary
    try:
        policy["_check"](authority=boundary, **opts)
    except PolicyBoundary:
        return
    raise ValueError("expected all validation to precede cryptographic boundary")

def review_attachments(policy, opts):
    blob = base64.b64decode(os.environ.get("PRIVATE_SEMANTICS_B64", ""), validate=True)
    need(0 < len(blob) <= 32000 and sha(blob) == field("PRIVATE_SEMANTICS_SHA256", HEX))
    scope = {"__name__": "private_pinned_semantics"}
    exec(compile(blob, "private_pinned_semantics", "exec", dont_inherit=True), scope)
    need(callable(scope.get("review")))
    scope["review"](policy, opts, pinned)


def sign(policy, opts, dest):
    need(not dest.exists() and not dest.is_symlink())
    key = os.environ.pop("SIGNING_KEY", "")
    need(key.startswith("-----BEGIN OPENSSH PRIVATE KEY-----") and 0 < len(key) <= 32000)
    registry = base64.b64decode(os.environ.get("ATTESTOR_REGISTRY_B64", ""), validate=True)
    registry_sha = field("ATTESTOR_REGISTRY_SHA256", HEX)
    need(0 < len(registry) <= 16384 and sha(registry) == registry_sha)
    namespace = policy["NS"]
    need(re.fullmatch(ID, namespace) is not None)
    with tempfile.TemporaryDirectory(prefix="attestor-") as td:
        files = Path(td)
        private = files / "key"
        fd = os.open(private, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write((key.rstrip("\n") + "\n").encode("ascii"))
        canonical = files / "report"
        canonical.write_bytes(opts["report"])
        allowed = files / "allowed_signers"
        allowed.write_bytes(registry)
        try:
            subprocess.run(["/usr/bin/ssh-keygen", "-q", "-Y", "sign", "-f", str(private), "-n", namespace, str(canonical)],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=8, check=True, env={"PATH":"/usr/bin:/bin"})
        finally:
            private.unlink()
        signed = canonical.with_suffix(".sig").read_bytes()
        admission = policy["verify"](registry=allowed.resolve(), registry_sha256=registry_sha, signature=signed, **opts)
        need(type(admission) is dict and admission.get("eligible_for_pending_only") is True
             and admission.get("tests") == 12 and admission.get("approved") is False
             and admission.get("published") is False)
        with dest.open("xb") as output:
            output.write(signed)

def main():
    args = sys.argv[1:]
    need(len(args) in (2, 3) and ((args[0],len(args)) in {("review",2), ("sign",3)}))
    os.umask(0o077)
    root = Path(args[1]).resolve(strict=True)
    need(root.is_dir())
    policy = pinned_policy()
    opts = options(root)
    review(policy, opts)
    review_attachments(policy, opts)
    if args[0] == "sign":
        sign(policy, opts, Path(args[2]))

if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("attestation policy rejected the operation")



