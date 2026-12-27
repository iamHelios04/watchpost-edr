"""Bounded Linux governance fixture. Run locally as root with a regular workload user."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import uuid

from layer3_snapshot import BINARY, certificate
from layer4_snapshot import ingest
from linux_exec import Session, ENDPOINT, check

sys.path.insert(0, str(BINARY.parent.parent / "tools"))
from task_runtime import supervise


def wire(obj):
    return json.dumps(obj, separators=(",", ":")).encode()


def issue(d, role):
    key = d / (role + ".key")
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key], check=True)
    pub = subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"])
    subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", d/(role+".pub")], check=True)
    now = int(time.time())
    return dict(public_key_hex=pub[-32:].hex(), role=role, valid_from=now-10,
                valid_until=now+600, revoked=False)


def sign(d, role, obj):
    path = d / role
    path.write_bytes(obj)
    subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", d / (role + ".key"),
                    "-in", path, "-out", d / (role + ".sig")], check=True)


def run(d, group, account, codex):
    tenant = str(uuid.uuid4())
    key = d / "key"
    key.write_bytes(secrets.token_bytes(32))
    server, skey = certificate(d, "server", "subjectAltName=IP:127.0.0.1")
    client, ckey = certificate(d, "client", "extendedKeyUsage=clientAuth")
    ctx = ssl.create_default_context(cafile=str(server))
    ctx.load_cert_chain(client, ckey)
    registry = d / "registry"
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(client.read_text())).hexdigest()
    registry.write_bytes(wire([dict(tenant_id=tenant, endpoint_id=ENDPOINT, client_sha256=[pin])]))
    authorities = [issue(d, role) for role in ("approval", "runtime")]
    trust = dict(version="WP-TRUST-1", tenant_id=tenant, endpoint_id=ENDPOINT, authorities=authorities)
    audit = d / "audit"
    audit.mkdir()
    claims = d / "claims"
    claims.mkdir()
    state = d / "state"
    args = [BINARY, "-task-tenant", tenant, "-endpoint-id", ENDPOINT, "-state", state,
            "-storage-key", key, "-task-trust", d/"trust", "-task-approval", d/"approval",
            "-task-approval-signature", d/"approval.sig", "-task-declaration", d/"runtime",
            "-task-signature", d/"runtime.sig", "-investigation-audit", audit]

    def enter_scope():
        (group / "cgroup.procs").write_text(str(os.getpid()))
        os.setgroups([])
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)

    with tempfile.TemporaryDirectory(prefix="wp-worker-") as work:
        target = Path(work) / "sample"
        target.write_text("sample")
        os.chown(target, account.pw_uid, account.pw_gid)
        os.chown(work, account.pw_uid, account.pw_gid)
        st = target.stat()
        policy = dict(device_major=os.major(st.st_dev), device_minor=os.minor(st.st_dev),
                      inode=str(st.st_ino), access="read")
        commands = [["/usr/bin/python3", "-IS", "-c",
                     "with open('sample','rb') as f: f.read()\nwith open('sample','ab') as f: f.write(b'x')"],
                    [codex, "--version"]]
        for index, command in enumerate(commands):
            with Session(str(BINARY.parent/"helios-agent"), details=True, lifecycle=True,
                         file_cgroup=group.name, file_io=True) as sensor:
                sensor.ready()
                now = int(time.time())
                approval = dict(version="WP-APPROVAL-1", tenant_id=tenant, endpoint_id=ENDPOINT,
                                session_id=sensor.health[0]["session_id"], task_id=str(uuid.uuid4()),
                                valid_from=now-1, valid_until=now+60,
                                allowed_file_access=[policy], allowed_connect_peers=[])
                sign(d, "approval", wire(approval))
                def launch():
                    return subprocess.Popen(command, cwd=work, env={"HOME": work, "PATH": "/usr/bin:/bin"},
                                            preexec_fn=enter_scope, stdout=subprocess.DEVNULL,
                                            stderr=subprocess.DEVNULL)

                def wait(child):
                    try:
                        check(sensor.until(lambda: child.poll() is not None, 8), "worker timeout")
                    finally:
                        if child.poll() is None:
                            child.kill()
                            child.wait(timeout=2)

                def attest(body):
                    sign(d, "runtime", body)
                    return (d/"runtime.sig").read_bytes()

                scope = (tenant, ENDPOINT, approval["session_id"], approval["task_id"])
                def forbidden():
                    raise RuntimeError("unexpected worker start")

                try:
                    supervise(wire(approval) + b" ", (d/"approval.sig").read_bytes(),
                              d/"approval.pub", scope, claims, forbidden, wait, attest)
                except subprocess.CalledProcessError:
                    pass
                else:
                    raise RuntimeError("tampered approval accepted")
                status, raw, _ = supervise(wire(approval), (d/"approval.sig").read_bytes(),
                                           d/"approval.pub", scope, claims, launch, wait, attest)
                check(status == 0, "worker failed")
                try:
                    supervise(wire(approval), (d/"approval.sig").read_bytes(),
                              d/"approval.pub", scope, claims, forbidden, wait, attest)
                except FileExistsError:
                    pass
                else:
                    raise RuntimeError("duplicate task launch accepted")
                pid = json.loads(raw)["pid"]
                check(sensor.until(lambda: any(e["type"] == "process.exit" and
                      e["process"]["pid"] == pid for e in sensor.events), 2), "exit missing")
                final, _ = sensor.finish()
                check(final["state"] == "stopped", "unreconciled capture")
            rows = [e for e in sensor.events if e["process"]["pid"] == pid]
            (d/"trust").write_bytes(wire(trust))
            config = ctx, registry, server, skey, client, key
            ingest(state, tenant, ENDPOINT, config, [e for e in rows if e["type"] != "process.exit"])
            missing = subprocess.run(args, capture_output=True)
            check(missing.returncode and not missing.stdout, "incomplete lifecycle accepted")
            ingest(state, tenant, ENDPOINT, config, [e for e in rows if e["type"] == "process.exit"])
            report = json.loads(subprocess.check_output(args))
            check(report["version"] == "WP-MANAGED-1", "wrong review mode")
            by_id = {o["event_id"]: o for o in report["observations"]}
            check(all(by_id[ref]["task_id"] == approval["task_id"]
                      for name, ref in report["managed_proof"].items() if name.endswith("_event_id")),
                  "lifecycle mismatch")
            check(sum(report["managed_proof"]["counts"].values()) == len(by_id), "review totals")
            if index == 0:
                io = [(e["type"], by_id[e["event_id"]]["scope_verdict"]) for e in rows
                      if e.get("file", {}).get("inode") == policy["inode"]]
                check(("file.read", "within_declared_scope") in io and
                      ("file.write", "outside_declared_scope") in io, "file attribution mismatch")
            for authority in authorities:
                authority["revoked"] = True
                (d/"trust").write_bytes(wire(trust))
                failure = subprocess.run(args, capture_output=True)
                check(failure.returncode and not failure.stdout, "revoked signer accepted")
                authority["revoked"] = False
            print("PASS", Path(command[0]).name, "lifecycle, independent scope and revocation,",
                  len(rows), "events, reconciled shutdown")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("user")
    parser.add_argument("codex", type=Path)
    options = parser.parse_args()
    account = pwd.getpwnam(options.user)
    check(account.pw_uid != 0 and account.pw_gid != 0 and options.codex.is_absolute(), "invalid worker")
    os.umask(0o077)
    group = Path("/sys/fs/cgroup") / ("helios-lab-" + str(uuid.uuid4()))
    group.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix="wp-native-") as temp:
            run(Path(temp), group, account, options.codex)
    finally:
        group.rmdir()
