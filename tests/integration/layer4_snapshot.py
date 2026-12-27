"""Reproduce a labeled Layer 4 comparison against the Layer 3 rules."""
import copy
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import uuid

from layer3_snapshot import BINARY, ROOT, certificate, example_events

EVALUATOR = ROOT / "tools/evaluate_behavior.py"


def sample(template, n, day, second, value):
    e = copy.deepcopy(template)
    e["event_id"] = str(uuid.UUID(int=n, version=4))
    e["session_id"] = str(uuid.UUID(int=10000 + day, version=4))
    e["observed_at"] = f"2026-12-{day:02d}T00:00:{second:02d}Z"
    e["time"]["monotonic_ns"] = str(second * 1_000_000_000)
    if e["type"] == "process.exec":
        e["process"]["exec_filename"] = value
    else:
        e["network"]["peer_address"] = value
    return e


def ingest(state, tenant, endpoint, config, records):
    ctx, registry, server, server_key, client, key = config
    (state / tenant / endpoint).mkdir(parents=True, exist_ok=True, mode=0o700)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    proc = subprocess.Popen([BINARY, "-listen", f"127.0.0.1:{port}", "-registry", registry,
                             "-storage-key", key, "-state", state, "-cert", server,
                             "-key", server_key, "-client-ca", client])
    try:
        conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=3)
        for attempt in range(50):
            try:
                conn.connect()
                break
            except ConnectionRefusedError:
                if attempt == 49 or proc.poll() is not None:
                    raise
                time.sleep(.05)
        try:
            for event in records:
                body = (json.dumps(event, separators=(",", ":")) + "\n").encode()
                conn.request("POST", "/events", body, {"Content-Type": "application/x-ndjson"})
                reply = conn.getresponse()
                if reply.status != 200 or json.loads(reply.read()) != {
                    "event_id": event["event_id"], "sha256": hashlib.sha256(body).hexdigest()
                }:
                    raise RuntimeError("receiver rejected fixture")
        finally:
            conn.close()
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def run(d):
    launch, connect = example_events()
    tenant, endpoint = str(uuid.uuid4()), launch["host"]["endpoint_id"]
    key = d / "storage.key"
    key.write_bytes(secrets.token_bytes(32))
    server, server_key = certificate(d, "server", "subjectAltName=IP:127.0.0.1")
    client, client_key = certificate(d, "client", "extendedKeyUsage=clientAuth")
    ctx = ssl.create_default_context(cafile=str(server))
    ctx.load_cert_chain(client, client_key)
    registry = d / "registry.json"
    registry.write_text(json.dumps([dict(tenant_id=tenant, endpoint_id=endpoint, client_sha256=[
        hashlib.sha256(ssl.PEM_cert_to_DER_cert(client.read_text())).hexdigest()])]))
    config = ctx, registry, server, server_key, client, key
    base, current = d / "reference", d / "current"
    history = []
    for day in (1, 2, 3):
        for i in range(8):
            history.extend([sample(launch, 100*day+i, day, i, "/usr/bin/usual"),
                            sample(connect, 100*day+i+10, day, i, "192.0.2.1")])
    ingest(base, tenant, endpoint, config, history)
    args = [BINARY, "-behavior-tenant", tenant, "-endpoint-id", endpoint, "-storage-key", key]
    approved = json.loads(subprocess.check_output(args + ["-state", base]))
    shutil.copytree(base, current)
    # Labels are fixture ground truth, chosen independently of the produced findings.
    cases = [
        (launch, "/usr/bin/usual", "negative"),
        (launch, "/opt/unexpected", "positive"),
        (launch, "/opt/approved-rollout", "negative"),
        (launch, "/tmp/fixture", "positive"),
        (launch, "/usr/bin/usual", "positive"),  # indistinguishable from normal
        (connect, "192.0.2.1", "negative"),
        (connect, "192.0.2.2", "positive"),
        (connect, "192.0.2.3", "positive"),
        (connect, "192.0.2.4", "positive"),
        (connect, "192.0.2.5", "positive"),
    ]
    held = [sample(template, 700+i, 4, i, value) for i,(template,value,_) in enumerate(cases)]
    ingest(current, tenant, endpoint, config, list(reversed(held)))
    compare = args + ["-state", current, "-baseline-state", base, "-baseline-sha256"]
    failed = subprocess.run(compare + ["0"*64], capture_output=True)
    if failed.returncode == 0 or failed.stdout:
        raise RuntimeError("invalid baseline approval accepted")
    start = time.perf_counter()
    report = subprocess.check_output(compare + [approved["dataset_sha256"]])
    elapsed = time.perf_counter() - start
    if report != subprocess.check_output(compare + [approved["dataset_sha256"]]):
        raise RuntimeError("unstable behavioral report")
    r = json.loads(report)
    if (r["baseline_records_excluded"] != 48 or r["profiles"]["destination_fanout"]["unusual"] != 1
            or len(r["holdout_ids"]) != len(cases)):
        raise RuntimeError("incorrect history or fanout")
    labels = dict(model_version=r["model_version"], baseline=approved, current=r["current"],
                  labels={e["event_id"]: case[2] for e, case in zip(held, cases)})
    report_file, label_file = d / "report.json", d / "labels.json"
    report_file.write_bytes(report)
    label_file.write_text(json.dumps(labels))
    measure = [sys.executable, EVALUATOR, report_file, label_file]
    m = json.loads(subprocess.check_output(measure))
    if (m["layer4"]["tp"],m["layer4"]["fp"],m["layer4"]["fn"],m["layer3"]["tp"],
        m["layer3"]["fp"],m["added_true_positives"]) != (6,1,1,1,0,5):
        raise RuntimeError("unexpected comparison metrics")
    labels["labels"].pop(held[0]["event_id"])
    label_file.write_text(json.dumps(labels))
    if subprocess.run(measure,capture_output=True).returncode == 0:
        raise RuntimeError("incomplete labels accepted")
    print(json.dumps(m, sort_keys=True))
    print(f"Full encrypted snapshot comparison took {elapsed:.3f} seconds")


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="watchpost-layer4-") as tmp:
        run(Path(tmp))
