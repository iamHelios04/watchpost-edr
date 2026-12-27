"""Synthetic Linux activity and privacy regressions. No kernel access required."""

import io
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import closing
from datetime import UTC, datetime
from http.client import HTTPResponse
from pathlib import Path
from unittest import TestCase, main
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from layer3_snapshot import certificate

from console.store import SCHEMA, connect, digest, enroll
from tools.live_view.feed import COMMANDS, LIMIT, Feed
from tools.live_view.history import History
from tools.live_view.stream import Stream

SESSION = str(uuid.uuid4())


def event(pid=88, kind="process.exec", **detail):
    return dict(
        event_id=str(uuid.uuid4()),
        session_id=SESSION,
        observed_at="2026-12-27T10:20:21.000Z",
        type=kind,
        pid=pid,
        source="fixture",
        outcome="success",
        **{"ns": "12345", **detail},
    )


def example(tenant, endpoint, history=None):
    live = Stream(tenant, endpoint, 1)
    live.history = history

    def add(row):
        live.ingest({"event": row}, None)

    live.ingest(
        {"ready": True, "nonroot": True, "caps_cleared": True, "session_id": SESSION},
        None,
    )
    add(event(45, ns="12340", name="test-parent", entity_id="a" * 64))
    for i, path in enumerate(COMMANDS):
        add(
            event(
                88 + i,
                exec_filename=path,
                ppid=45,
                parent_entity_id="a" * 64,
                entity_id=str(i + 1) * 64,
                name=path.split("/")[-1],
                uid=1000,
                user="demo",
                gid=1000,
                group="demo",
            )
        )
    for action in ["open", "read", "write"]:
        add(
            event(
                45,
                "file." + action,
                ns="12346",
                entity_id="a" * 64,
                cgroup_id="502",
                inode="70707",
                device_major=8,
                device_minor=1,
                access="read_write",
            )
        )
    add(
        event(
            45,
            "network.connect",
            ns="12347",
            entity_id="a" * 64,
            cgroup_id="502",
            family="ipv4",
            peer_address="127.0.0.1",
            peer_port=33800,
        )
    )
    live.ingest(
        {
            "fixture": {
                "pid": 45,
                "port": 33800,
                "inode": "70707",
                "runs": [
                    [88 + i, path, arg, 12340, 12346]
                    for i, (path, arg) in enumerate(COMMANDS.items())
                ],
            }
        },
        None,
    )
    add(
        event(
            93,
            name="<img onerror=alert(1)>",
            uid=0,
            ppid=1,
            exec_filename="/usr/bin/example",
        )
    )
    live.ingest({"stopped": True, "reconciled": True, "rows": 9}, None)
    return live


class Checks(TestCase):
    def setUp(self):
        self.feed = Feed()
        self.feed.start(SESSION)
        self.tenant, self.endpoint = (str(uuid.uuid4()) for _ in range(2))

    def test_history_recovery(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            d = root / "store"
            d.mkdir(mode=0o700)
            key = root / "storage.key"
            key.write_bytes(os.urandom(32))
            key.chmod(0o600)

            def reopen():
                return History(d, key, self.tenant, self.endpoint)

            with closing(reopen()) as h:
                original = event(name="private-sensor-name")
                self.assertTrue(h.append(original, original))
                self.assertFalse(h.append(original, original))
                with self.assertRaises(ValueError):
                    h.append(original | {"pid": 99}, original)
                with (
                    patch("tools.live_view.history.MAX_RECORDS", 1),
                    self.assertRaises(OSError),
                ):
                    h.append(event(), {})
                with (
                    patch("tools.live_view.history.RESERVE", 2**63),
                    self.assertRaises(OSError),
                ):
                    h.append(event(), {})
                self.assertEqual(h.count, 1)
                for n in range(101):
                    h.append(event(pid=n + 1), {})
                batch = h.page()
                self.assertEqual(len(batch["events"]), 100)
                h.append(event(pid=102), {})
                self.assertEqual(h.page(batch["older"])["events"][-1], original)
            self.assertNotIn(
                b"private-sensor-name", (d / "activity.sqlite").read_bytes()
            )
            with closing(
                History(d, key, self.tenant, self.endpoint, review=True)
            ) as frozen:
                self.assertEqual(frozen.page()["events"][0]["pid"], 102)
                with self.assertRaises(PermissionError):
                    frozen.append(event(), {})
            with closing(reopen()) as h:
                self.assertEqual(h.count, 103)
                self.assertEqual(h.page()["events"][0]["pid"], 102)
                h.db.execute(
                    "UPDATE events SET body=zeroblob(length(body)) WHERE seq=103"
                )
                with self.assertRaises(OSError):
                    h.page()
            with self.assertRaises(OSError):
                History(d, key, self.endpoint, self.tenant)
            key.write_bytes(os.urandom(32))
            with self.assertRaises(OSError):
                reopen()
            key.chmod(0o644)
            with self.assertRaises(ValueError):
                reopen()

    def test_history_abrupt_exit(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            directory = root / "store"
            directory.mkdir(mode=0o700)
            key = root / "storage.key"
            key.write_bytes(os.urandom(32))
            key.chmod(0o600)
            original = event(name="committed")
            script = """
import json, os, sys
from pathlib import Path
from tools.live_view.history import History

store = History(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4])
store.append(json.load(sys.stdin), {})
store.db.execute("BEGIN IMMEDIATE")
store.db.execute("DELETE FROM events")
os._exit(17)
"""
            child = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-c",
                    script,
                    directory,
                    key,
                    self.tenant,
                    self.endpoint,
                ],
                input=json.dumps(original).encode(),
                check=False,
                timeout=5,
            )
            self.assertEqual(child.returncode, 17)
            with closing(
                History(directory, key, self.tenant, self.endpoint)
            ) as recovered:
                self.assertEqual(recovered.page()["events"], [original])
                with (
                    patch("tools.live_view.history.MAX_RECORDS", 1),
                    self.assertRaises(OSError),
                ):
                    self.feed.add(event(entity_id="b" * 64), recovered)
                self.assertEqual(self.feed.total, 0)
                self.assertFalse(self.feed.images)

    def test_privacy(self):
        for invalid in (
            {"argv": ["secret"]},
            {"name": "unsafe\n"},
            {"uid": -1},
            {"pid": True},
            {"ns": "not-a-counter"},
            {"session_id": str(uuid.uuid4())},
            {"entity_id": "short"},
        ):
            with self.assertRaises(ValueError):
                self.feed.add(event() | invalid)
        self.assertEqual(self.feed.total, 0)

    def test_verified(self):
        result = example(self.tenant, self.endpoint).snapshot()
        self.assertEqual(len(result["examples"]), 7)
        self.assertEqual(result["state"], "Ended")
        self.assertEqual(len(result["events"]), 9)
        commands = [
            r["fixture_command"] for r in result["events"] if "fixture_command" in r
        ]
        self.assertCountEqual(commands, [k + " " + v for k, v in COMMANDS.items()])
        self.assertEqual(result["events"][1]["last_exec"]["name"], "test-parent")
        self.assertEqual(result["events"][-2]["ancestors"][0]["pid"], 45)

    def test_lifetime(self):
        self.feed.add(event(45, name="first", entity_id="a" * 64))
        for pid, key, ns in (
            (45, "b", "12349"),
            (46, "a", "12349"),
            (45, "a", "12342"),
        ):
            self.feed.add(event(ppid=pid, parent_entity_id=key * 64, ns=ns))
            self.assertNotIn("ancestors", self.feed.rows[0])
        self.feed.start(SESSION)
        self.feed.add(event(ppid=45, parent_entity_id="a" * 64))
        self.assertNotIn("ancestors", self.feed.rows[0])
        self.feed.add(event(46, "process.create", entity_id="c" * 64))
        self.feed.add(event(46, "process.exit", entity_id="c" * 64))
        self.assertNotIn("last_exec", self.feed.rows[0])

    def test_bound(self):
        for i in range(LIMIT + 12):
            self.feed.add(event(entity_id=f"{i + 1:064x}"))
        self.assertEqual(len(self.feed.rows), LIMIT)
        self.assertEqual(len(self.feed.images), LIMIT)
        self.assertEqual(self.feed.snapshot()["evicted"], 12)

    def test_supervised_pipe(self):
        with tempfile.TemporaryDirectory() as temp:
            d = Path(temp)
            cert, key = certificate(d, "web", "subjectAltName=IP:127.0.0.1")
            relay, relay_key = certificate(d, "relay", "extendedKeyUsage=clientAuth")
            with closing(connect(d)) as db:
                db.executescript(SCHEMA)
                pin = digest(ssl.PEM_cert_to_DER_cert(relay.read_text()))
                enroll(db, self.tenant, "guest", "relay", pin, self.endpoint)
                db.commit()
            path = d / "view.sock"

            def get(
                host="127.0.0.1:8787", site="same-origin", code=200, route="/events"
            ):
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                    sock.settimeout(3)
                    sock.connect(str(path))
                    sock.sendall(
                        f"GET {route} HTTP/1.1\r\nHost: {host}\r\nSec-Fetch-Site: {site}\r\n\r\n".encode()
                    )
                    with HTTPResponse(sock) as reply:
                        reply.begin()
                        self.assertEqual(reply.status, code)
                        if code == 200:
                            return json.loads(reply.read())

            directory = d / "store"
            directory.mkdir(mode=0o700)
            history_key = d / "storage.key"
            history_key.write_bytes(os.urandom(32))
            history_key.chmod(0o600)
            args = [
                sys.executable,
                "-B",
                "-m",
                "tools.live_view.serve",
                "--state",
                d,
                "--ca",
                relay,
                "--server-ca",
                cert,
                "--cert",
                cert,
                "--key",
                key,
                "--port",
                "0",
                "--relay-cert",
                relay,
                "--relay-key",
                relay_key,
                "--tenant",
                self.tenant,
                "--endpoint",
                self.endpoint,
                "--sessions",
                "1",
                "--history",
                directory,
                "--history-key",
                history_key,
                "--socket",
                path,
            ]
            with subprocess.Popen(
                args, stdin=subprocess.PIPE, stdout=subprocess.PIPE
            ) as proc:
                try:
                    for _ in range(60):
                        if path.is_socket() or proc.poll() is not None:
                            break
                        time.sleep(0.05)
                    self.assertEqual(get()["state"], "Waiting for VM")
                    get(host="outside", code=403)
                    get(site="cross-site", code=403)

                    def emit(row):
                        proc.stdin.write(json.dumps(row).encode() + b"\n")
                        proc.stdin.flush()

                    emit(
                        {
                            "ready": True,
                            "nonroot": True,
                            "caps_cleared": True,
                            "session_id": SESSION,
                        }
                    )
                    emit({"event": event(name="fixture")})
                    emit(
                        {
                            "state": "running",
                            "session_id": SESSION,
                            "sampled_at": datetime.now(UTC).isoformat(),
                            "counts": {
                                "written": 1,
                                "invalid": 0,
                                "write_failures": 0,
                                "processing_failures": 0,
                            },
                            "kernel": {"reservation_failures": 0, "discarded": 0},
                        }
                    )
                    for _ in range(40):
                        row = get()
                        if row["state"] == "Receiving":
                            break
                        time.sleep(0.05)
                    self.assertEqual(row["health"]["written"], 1)
                    self.assertEqual(row["events"][0]["name"], "fixture")
                    self.assertEqual(row["retained"], 1)
                    self.assertEqual(
                        get(route="/history?before=")["events"], row["events"]
                    )
                    get(route="/history?before=0", code=400)
                    get(route="/history?before=", site="cross-site", code=403)
                    emit({"stopped": True, "reconciled": True, "rows": 1})
                    out, _ = proc.communicate(timeout=6)
                    self.assertEqual(proc.returncode, 0)
                    self.assertIn(b"1 events", out)
                finally:
                    if proc.poll() is None:
                        proc.terminate()
            self.assertFalse(path.exists())

    def test_untrusted_start_and_interrupted_session(self):
        s = Stream(self.tenant, self.endpoint, 1)
        hello = {
            "session_id": SESSION,
            "ready": True,
            "nonroot": True,
            "caps_cleared": True,
        }
        with self.assertRaises(ValueError):
            s.ingest({"event": event()}, None)
        with self.assertRaises(ValueError):
            s.ingest(hello | {"caps_cleared": False}, None)
        self.assertEqual(s.snapshot()["total"], 0)
        s.ingest(hello, None)
        s.ingest({"event": event()}, None)
        with self.assertRaises(ValueError):
            s.ingest({"stopped": True, "reconciled": True, "rows": 0}, None)
        with self.assertRaises(ValueError):
            s.consume(io.BytesIO(), None)
        self.assertEqual(s.snapshot()["state"], "Interrupted")

    def test_unchanged_view(self):
        s = example(self.tenant, self.endpoint)
        current = s.snapshot()
        poll = s.snapshot(current["cursor"])
        self.assertNotIn("events", poll)
        self.assertEqual(poll["state"], current["state"])
        self.assertEqual(len(s.snapshot("expired")["events"]), 9)

    def test_bad_frames(self):
        stream = Stream(self.tenant, self.endpoint)
        for line in [
            b"{",
            b"x" * 8200,
            b"",
            b'{"event":1,"event":2}\n',
            json.dumps({"stopped": True, "reconciled": True, "rows": 0}).encode()
            + b"\n",
        ]:
            with self.assertRaises(ValueError):
                stream.consume(io.BytesIO(line), None)
            self.assertEqual(stream.state, "Interrupted")


if __name__ == "__main__":
    main()
