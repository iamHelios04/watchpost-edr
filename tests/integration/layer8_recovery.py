"""Bounded near-capacity test and process failover on a disposable loopback console."""

import http.client
import json
import os
import resource
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from pathlib import Path

from layer3_snapshot import ROOT, certificate

sys.path.insert(0, str(ROOT))
from console.store import SCHEMA, connect, digest, enroll, wire
from tools.task_journal import Relay


def launch(stack, cmd):
    process = subprocess.Popen(cmd, cwd=ROOT)

    def close():
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=5)

    stack.callback(close)
    return process


def run(d, stack):
    tenant = str(uuid.uuid4())
    endpoints = [str(uuid.uuid4()) for _ in range(512)]
    secret = secrets.token_hex(20)
    leaf, key = certificate(d, "web", "subjectAltName=IP:127.0.0.1")
    clients = [certificate(d, f"client-{i}", "extendedKeyUsage=clientAuth") for i in range(5)]
    ca = d / "ca.pem"
    ca.write_bytes(b"".join(cert.read_bytes() for cert, _ in clients))
    with closing(connect(d)) as db, db:
        db.executescript(SCHEMA)
        for i, (cert, _) in enumerate(clients):
            pin = digest(ssl.PEM_cert_to_DER_cert(cert.read_text()))
            enroll(
                db,
                tenant,
                f"client-{i}",
                "relay" if i < 4 else "admin",
                pin,
                endpoints[i] if i < 4 else None,
                secret,
            )
        db.executemany(
            "INSERT INTO endpoints VALUES (?,?,?,NULL)",
            ((tenant, endpoint, f"lab-{i}") for i, endpoint in enumerate(endpoints[4:])),
        )
        now = int(time.time())
        # Only seed metadata for the query benchmark. Real relay events exercise the final writes.
        db.executemany(
            "INSERT INTO records VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                (
                    tenant,
                    f"{i:064x}",
                    endpoints[i % 512],
                    now - i,
                    "AI governance",
                    "fixture",
                    "",
                    "Observed",
                    "",
                    1,
                    digest(b"{}"),
                    b"{}",
                )
                for i in range(19872)
            ),
        )
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    cmd = [
        sys.executable,
        "-B",
        "-m",
        "console.server",
        "--state",
        d,
        "serve",
        "--port",
        str(port),
        "--ca",
        ca,
        "--cert",
        leaf,
        "--key",
        key,
    ]
    leader = launch(stack, cmd)
    host = "127.0.0.1"
    ctx = ssl.create_default_context(cafile=str(leaf))
    ctx.load_cert_chain(*clients[-1])

    def operator(path, session="", login=False):
        with closing(http.client.HTTPSConnection(host, port, context=ctx, timeout=5)) as conn:
            conn.request(
                "POST" if login else "GET",
                "/api/" + path,
                wire({"password": secret}) if login else None,
                {
                    "Content-Type": "application/json",
                    "X-Watchpost": "1",
                    "Origin": f"https://{host}:{port}",
                    "Cookie": session,
                },
            )
            response = conn.getresponse()
            return (
                response.status,
                response.getheader("Set-Cookie", "").split(";")[0],
                json.loads(response.read()),
            )

    def ready():
        start = time.monotonic()
        while time.monotonic() - start < 6:
            try:
                if operator("auth")[0] == 200:
                    return round((time.monotonic() - start) * 1000, 1)
            except OSError:
                time.sleep(0.02)
        raise TimeoutError("console unavailable")

    ready()
    standby = launch(stack, cmd + ["--standby"])
    _status, cookie, _ = operator("login", login=True)
    assert _status == 200

    def send(i):
        relay = Relay(host, port, leaf, *clients[i])
        task, session = str(uuid.uuid4()), str(uuid.uuid4())
        times = []
        for _ in range(32):
            uid = str(uuid.uuid4())
            key = digest(wire(["WP-LIVE-1", tenant, endpoints[i], task, uid]))
            body = wire(
                {
                    "version": "WP-LIVE-1",
                    "tenant_id": tenant,
                    "endpoint_id": endpoints[i],
                    "session_id": session,
                    "root_task_id": task,
                    "event_id": uid,
                    "event_type": "file.write",
                    "scope_verdict": "outside_declared_scope",
                }
            )
            start = time.monotonic()
            assert relay(key, body) == (key, digest(body))
            times.append((time.monotonic() - start) * 1000)
        return times, key, body

    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=4) as pool:
        result = list(pool.map(send, range(4)))
    duration = time.monotonic() - start
    samples = sorted(t for times, _, _ in result for t in times)
    status, _, dashboard = operator("dashboard", cookie)
    assert status == 200 and dashboard["total"] == 20000 and len(dashboard["endpoints"]) == 512
    assert dashboard["summary"]["high"] == 128
    relay = Relay(host, port, leaf, *clients[0])
    _, event, body = result[0]
    extra = json.loads(body)
    extra["event_id"] = str(uuid.uuid4())
    extra_id = digest(
        wire(["WP-LIVE-1", tenant, endpoints[0], extra["root_task_id"], extra["event_id"]])
    )
    try:
        relay(extra_id, wire(extra))
    except ConnectionError:
        pass
    else:
        raise AssertionError("over-capacity accepted")
    assert standby.poll() is None and leader.poll() is None
    leader.kill()
    leader.wait(timeout=4)
    failover = ready()
    assert operator("dashboard", cookie)[0] == 401
    assert relay(event, body) == (event, digest(body))
    _, renewed, _ = operator("login", login=True)
    assert operator("dashboard", renewed)[2]["total"] == 20000
    with closing(connect(d)) as db:
        for _, identity, raw in result:
            assert db.execute("SELECT body FROM records WHERE id=?", (identity,)).fetchone()[0] == raw
        assert db.execute(
            "SELECT count(*) FROM records WHERE tenant=? AND priority='high'", (tenant,)
        ).fetchone()[0] == len(samples)
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    print(
        json.dumps(
            {
                "records": 20000,
                "inventory": 512,
                "clients": 4,
                "commits": 128,
                "seconds": round(duration, 3),
                "p50_ms": round(samples[63], 2),
                "p99_ms": round(samples[126], 2),
                "max_ms": round(samples[-1], 2),
                "child_peak_kib": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                "takeover_after_exit_ms": failover,
                "retained": len(samples),
                "stale_session_denied": True,
            }
        )
    )


if __name__ == "__main__":
    os.umask(0o077)
    with (
        tempfile.TemporaryDirectory(prefix="watchpost-dr-", dir=ROOT / "build") as temp,
        ExitStack() as stack,
    ):
        run(Path(temp), stack)
