"""Verify audit-only task governance against a loopback encrypted receiver."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
import uuid

from layer3_snapshot import BINARY, certificate, example_events
from layer4_snapshot import ingest, sample


def run(d):
    launch, connect = example_events()
    tenant, endpoint = str(uuid.uuid4()), launch["host"]["endpoint_id"]
    key = d / "key"
    key.write_bytes(secrets.token_bytes(32))
    server, skey = certificate(d, "server", "subjectAltName=IP:127.0.0.1")
    client, ckey = certificate(d, "client", "extendedKeyUsage=clientAuth")
    ctx = ssl.create_default_context(cafile=str(server))
    ctx.load_cert_chain(client, ckey)
    registry = d / "registry.json"
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(client.read_text())).hexdigest()
    registry.write_text(json.dumps([dict(tenant_id=tenant, endpoint_id=endpoint, client_sha256=[pin])]))

    exe = sample(launch, 801, 4, 1, "/usr/bin/agent-fixture")
    entity = exe["process"]["entity_id"]
    file = sample(connect, 802, 4, 2, "192.0.2.8")
    del file["network"]
    file.update(category="file", type="file.open", action="open", source="linux.vfs.do_filp_open",
                file={"inode": "333", "device_major": 8, "device_minor": 1, "access": "write"})
    peer = sample(connect, 803, 4, 3, "192.0.2.9")
    overlap = sample(connect, 804, 4, 4, "192.0.2.9")
    reused = sample(connect, 805, 4, 5, "192.0.2.9")
    reused["process"]["entity_id"] = "b" * 64
    unknown = sample(connect, 806, 4, 6, "192.0.2.9")
    del unknown["process"]["entity_id"]
    unknown["field_status"]["process.entity_id"] = "unavailable"
    boundary = sample(connect, 807, 4, 7, "192.0.2.9")
    other = sample(connect, 808, 5, 2, "192.0.2.9")
    rows = [exe, file, peer, overlap, reused, unknown, boundary]
    state, audit = d / "current", d / "audit"
    audit.mkdir(mode=0o700)
    ingest(state, tenant, endpoint, (ctx, registry, server, skey, client, key), [other, *reversed(rows)])
    partition = state / tenant / endpoint
    def inventory():
        return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in partition.iterdir()}
    before = inventory()
    args = [BINARY, "-endpoint-id", endpoint, "-storage-key", key, "-state", state]
    snapshot = json.loads(subprocess.check_output(args + ["-behavior-tenant", tenant]))
    task = dict(task_id=str(uuid.uuid4()), pid=exe["process"]["pid"], process_entity_id=entity,
                start_ns="1000000000", end_ns="7000000000",
                allowed_file_access=[dict(device_major=8, device_minor=1, inode="333", access="read")],
                allowed_connect_peers=[dict(address="192.0.2.9", port=peer["network"]["peer_port"], scope_id=0)])
    second = dict(task, task_id=str(uuid.uuid4()), start_ns="4000000000", end_ns="5000000000")
    doc = dict(version="WP-TASK-1", tenant_id=tenant, endpoint_id=endpoint,
               session_id=exe["session_id"], dataset_sha256=snapshot["dataset_sha256"], tasks=[task, second])
    declaration, signature, authority, signing_key = (
        d / "tasks.json", d / "tasks.sig", d / "runtime.pub", d / "runtime.pem"
    )
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", signing_key], check=True)
    subprocess.run(["openssl", "pkey", "-in", signing_key, "-pubout", "-out", authority], check=True)

    def sign(body):
        declaration.write_bytes(body)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", signing_key,
                        "-in", declaration, "-out", signature], check=True)

    def wire(value):
        return json.dumps(value, separators=(",", ":")).encode()

    request = args + ["-task-tenant", tenant, "-task-declaration", declaration,
                      "-task-signature", signature, "-task-authority", authority, "-investigation-audit", audit]

    def denied(body, signed=True):
        if signed:
            sign(body)
        else:
            declaration.write_bytes(body)
        result = subprocess.run(request, capture_output=True)
        assert result.returncode and not result.stdout, result

    sign(wire(doc))
    output = subprocess.check_output(request)
    report = json.loads(output)
    assert report["capture_continuity"] == "unknown"
    assert report["tasks"][0]["task_id"] == task["task_id"]
    assert report["declaration_sha256"] == hashlib.sha256(wire(doc)).hexdigest()
    observations = report["observations"]
    assert [r["event_id"] for r in observations] == [r["event_id"] for r in rows]
    assert [r["scope_verdict"] for r in observations] == [
        "observed_only", "outside_declared_scope", "within_declared_scope",
        "unknown", "unknown", "unknown", "unknown"]
    assert [r["attribution"] for r in observations[3:]] == [
        "overlapping_task_windows", "no_matching_task", "process_identity_unavailable", "no_matching_task"]
    assert all(r["task_id"] == task["task_id"] for r in observations[:3])
    assert all("task_id" not in r for r in observations[3:])
    for event, row in zip(rows, observations):
        assert row["event_sha256"] == hashlib.sha256(wire(event) + b"\n").hexdigest()

    denied(wire(doc) + b" ", signed=False)
    denied(wire(dict(doc, tenant_id=str(uuid.uuid4()))))
    denied(wire(dict(doc, dataset_sha256="0" * 64)))
    denied(wire(dict(doc, session_id=str(uuid.uuid4()))))
    denied(wire(doc).replace(b'"tasks":', b'"tasks":[],"tasks":'))
    wrong_key = d / "untrusted.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", wrong_key], check=True)
    subprocess.run(["openssl", "pkey", "-in", wrong_key, "-pubout", "-out", authority], check=True)
    denied(wire(doc))
    assert inventory() == before
    receipts = [[json.loads(line) for line in p.read_text().splitlines()] for p in audit.iterdir()]
    assert sorted(a[-1]["phase"] for a in receipts) == ["exported"] + ["failed"] * 6
    exported = next(a[-1] for a in receipts if a[-1]["phase"] == "exported")
    assert exported["export_sha256"] == hashlib.sha256(output).hexdigest()
    assert exported["purpose"] == "runtime_task_review"
    print("PASS: signed task review, evidence digests, file and peer scope, ambiguous and missing attribution, replay scope, immutable evidence and audit")


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="watchpost-layer7-") as temp:
        run(Path(temp))
