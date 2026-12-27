"""Run the built receiver and detect synthetic activity on a loopback-only snapshot."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / "build/helios-labreceiver"


def certificate(directory, name, extension):
    cert = directory / (name + ".pem")
    key = directory / (name + ".key")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
         "ec_paramgen_curve:P-256", "-nodes", "-days", "1", "-subj",
         "/CN=" + name, "-addext", extension, "-keyout", key, "-out", cert],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    return cert, key


def example_events():
    fixture = ROOT / "schema/events/testdata/compat/additive-exec.ndjson"
    launch = json.loads(fixture.read_bytes())
    launch.pop("test_addition")
    launch["schema_version"] = "0.8"
    launch["process"].update(exec_filename="/tmp/watchpost-demo", entity_id="a" * 64)
    for field in ("process.exec_filename", "process.entity_id"):
        del launch["field_status"][field]
    connect = json.loads(json.dumps(launch))
    connect.update(category="network", type="network.connect", action="connect",
                   source="linux.inet_stream_connect", event_id=str(uuid.uuid4()))
    connect["extensions"]["linux"]["cgroup_id"] = "17"
    connect["network"] = dict(family="ipv4", peer_address="192.0.2.42", peer_port=443)
    del connect["process"]["exec_filename"]
    connect["field_status"]["process.exec_filename"] = "redacted"
    del connect["field_status"]["process.parent_entity_id"]
    connect["time"]["monotonic_ns"] = str(int(launch["time"]["monotonic_ns"]) + 10)
    return launch, connect


def run(directory):
    launch, connect = example_events()
    endpoint = launch["host"]["endpoint_id"]
    tenant = str(uuid.uuid4())
    state = directory / "state"
    (state / tenant / endpoint).mkdir(parents=True, mode=0o700)
    key = directory / "storage.key"
    key.write_bytes(secrets.token_bytes(32))
    server, server_key = certificate(directory, "server", "subjectAltName=IP:127.0.0.1")
    client, client_key = certificate(directory, "client", "extendedKeyUsage=clientAuth")
    leaf = ssl.PEM_cert_to_DER_cert(client.read_text())
    registry = directory / "registry.json"
    registry.write_text(json.dumps([dict(endpoint_id=endpoint, tenant_id=tenant,
                                         client_sha256=[hashlib.sha256(leaf).hexdigest()])]))
    ctx = ssl.create_default_context(cafile=str(server))
    ctx.load_cert_chain(client, client_key)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    base = [BINARY, "-state", state, "-storage-key", key]
    proc = subprocess.Popen(base + ["-listen", f"127.0.0.1:{port}", "-registry", registry,
                                    "-cert", server, "-key", server_key, "-client-ca", client])
    try:
        for attempt in range(50):
            conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=2)
            try:
                conn.connect()
                break
            except ConnectionRefusedError:
                if proc.poll() is not None or attempt == 49:
                    raise
                time.sleep(0.05)
        try:
            for event in (connect, launch, connect):
                body = (json.dumps(event, separators=(",", ":")) + "\n").encode()
                conn.request("POST", "/events", body, {"Content-Type": "application/x-ndjson"})
                response = conn.getresponse()
                receipt = response.read()
                if response.status != 200 or json.loads(receipt) != {
                    "event_id": event["event_id"], "sha256": hashlib.sha256(body).hexdigest()
                }:
                    raise RuntimeError("fixture ingestion failed")
        finally:
            conn.close()
    finally:
        proc.terminate()
        proc.wait(timeout=5)
    args = base + ["-detect-tenant", tenant, "-endpoint-id", endpoint]
    raw = subprocess.check_output(args, timeout=10)
    report = json.loads(raw)
    findings = report["findings"]
    if (report["unique_events"] != 2 or report["tenant_id"] != tenant or
        [f["rule"]["id"] for f in findings] != ["WP-LNX-001", "WP-LNX-004"] or
        [e["event_id"] for e in findings[1]["evidence"]] !=
        [launch["event_id"], connect["event_id"]] or
        subprocess.check_output(args, timeout=10) != raw):
        raise RuntimeError("unexpected detection report")
    print("PASS: 3 submissions, 2 stored events, 2 reproducible findings with expected evidence")


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="watchpost-detection-") as temp:
        run(Path(temp))
