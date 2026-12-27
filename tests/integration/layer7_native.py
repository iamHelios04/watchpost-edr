"""Bounded Linux governance fixture. Run locally as root with a regular workload user."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import secrets
import ssl
import socket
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
from task_journal import Journal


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
    issue(d, "admin")
    def publish():
        now = int(time.time())
        bundle = dict(version="WP-BUNDLE-1", revision=4, valid_from=now-15, valid_until=now+300, registry=trust)
        sign(d, "admin", wire(bundle))

    admin_flags = ["-task-root", d/"admin.pub", "-task-min-revision", "4"]
    audit = d / "audit"
    audit.mkdir()
    claims = d / "claims"
    claims.mkdir()
    state = d / "state"
    args = [BINARY, "-task-tenant", tenant, "-endpoint-id", ENDPOINT, "-state", state,
            "-storage-key", key, "-task-trust", d/"admin", "-task-approval", d/"approval",
            "-task-approval-signature", d/"approval.sig", "-task-declaration", d/"runtime",
            "-task-signature", d/"runtime.sig", "-investigation-audit", audit]

    args.extend(admin_flags)

    def enter_scope():
        (group / "cgroup.procs").write_text(str(os.getpid()))
        os.setgroups([])
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)

    with tempfile.TemporaryDirectory(prefix="wp-worker-") as work, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(2)
        port = listener.getsockname()[1]
        target = Path(work) / "sample"
        target.write_text("sample")
        os.chown(target, account.pw_uid, account.pw_gid)
        os.chown(work, account.pw_uid, account.pw_gid)
        st = target.stat()
        policy = dict(device_major=os.major(st.st_dev), device_minor=os.minor(st.st_dev),
                      inode=str(st.st_ino), access="read")
        commands = [["/usr/bin/python3", "-IS", "-c",
                     "with open('sample','rb') as f: f.read()\nwith open('sample','ab') as f: f.write(b'x')\n"
                     f"import socket\nsocket.create_connection(('127.0.0.1',{port})).close()\n"
                     f"import errno\ns=socket.socket()\ns.setblocking(False)\n"
                     f"assert s.connect_ex(('127.0.0.1',{port}))==errno.EINPROGRESS\ns.close()\n"
                     "import os,time\npid=os.fork()\nif not pid:\n"
                     " with open('sample','ab') as f: f.write(b'y')\n os._exit(0)\n"
                     "os.waitpid(pid,0)\ntime.sleep(1)"],
                    [codex, "--version"]]
        for index, command in enumerate(commands):
            with Session(str(BINARY.parent/"helios-agent"), details=True, lifecycle=True,
                         file_cgroup=group.name, file_io=True, network_cgroup=group.name, network_results=True) as sensor:
                sensor.ready()
                now = int(time.time())
                approval = dict(version="WP-APPROVAL-1", tenant_id=tenant, endpoint_id=ENDPOINT,
                                session_id=sensor.health[0]["session_id"], task_id=str(uuid.uuid4()),
                                valid_from=now-1, valid_until=now+60,
                                allowed_file_access=[policy], allowed_connect_peers=[])
                sign(d, "approval", wire(approval))
                publish()
                live_path = d / ("live-" + str(index))
                live = None
                sent = 0

                def begin(body, signature):
                    nonlocal live
                    (d/"start").write_bytes(body)
                    (d/"start.sig").write_bytes(signature)
                    flags = [BINARY, "-task-live", "-task-tenant", tenant, "-endpoint-id", ENDPOINT,
                             "-task-trust", d/"admin", "-task-approval", d/"approval",
                             "-task-approval-signature", d/"approval.sig", "-task-declaration", d/"start",
                             "-task-signature", d/"start.sig", "-investigation-audit", audit]
                    flags.extend(admin_flags)
                    with live_path.open("xb") as output:
                        live = subprocess.Popen(flags, stdin=subprocess.PIPE, stdout=output)

                def forward():
                    nonlocal sent
                    while sent < len(sensor.events):
                        live.stdin.write(wire(sensor.events[sent]) + b"\n")
                        sent += 1
                    live.stdin.flush()

                def launch():
                    return subprocess.Popen(command, cwd=work, env={"HOME": work, "PATH": "/usr/bin:/bin"},
                                            preexec_fn=enter_scope, stdout=subprocess.DEVNULL,
                                            stderr=subprocess.DEVNULL)

                def wait(child):
                    try:
                        deadline = time.monotonic() + 8
                        alerted = False
                        while child.poll() is None and time.monotonic() < deadline:
                            sensor.pump(.02)
                            if live is not None:
                                forward()
                                if b'"event_type":"file.write"' in live_path.read_bytes() and child.poll() is None:
                                    alerted = True
                        check(child.poll() is not None, "worker timeout")
                        check(index != 0 or alerted, "no live write before exit")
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
                                           d/"approval.pub", scope, claims, launch, wait, attest, on_start=begin)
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
                forward()
                live.stdin.close()
                check(live.wait(timeout=5) == 0, "live monitor failed")
                signals = [json.loads(line) for line in live_path.read_bytes().splitlines()]
                journal_dir = d / ("journal-" + str(index))
                journal_dir.mkdir()
                journal = Journal(journal_dir, secrets.token_bytes(32), tenant, ENDPOINT)
                try:
                    for item in signals:
                        journal.append(item)
                    check(journal.verify()[0] == len(signals), "missing journal record")
                finally:
                    journal.close()
                if index == 0:
                    check(any(s["event_type"] == "network.connect" and s["scope_verdict"] == "outside_declared_scope"
                              for s in signals), "missing unexpected connection")
                    check(any(s["event_type"] == "network.connect_result" and s["outcome"] == "pending"
                              and s["scope_verdict"] == "outside_declared_scope"
                              for s in signals), "missing pending connection")
                    check(any(s["relation"] == "descendant" and s["event_type"] == "file.write"
                              and s.get("root_policy_comparison") == "outside_declared_scope"
                              and s["scope_verdict"] == "unknown" and "task_id" not in s
                              for s in signals), "child activity attribution")
                check(final["state"] == "stopped", "unreconciled capture")
            rows = [e for e in sensor.events if e["process"]["pid"] == pid]
            publish()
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
            stale = subprocess.run(args[:-1] + ["5"], capture_output=True)
            check(stale.returncode and not stale.stdout, "old trust revision accepted")
            for authority in authorities:
                authority["revoked"] = True
                publish()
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
