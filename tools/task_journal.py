"""Private local evidence journal for the trusted supervisor and alert relay."""
import hashlib
import hmac
import json
import os
import sqlite3
import stat
from pathlib import Path


def wire(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


class Journal:
    """One bounded tenant/endpoint journal. Keep the MAC key and anchors independent."""

    def __init__(self, directory, key, tenant, endpoint):
        directory = Path(directory)
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError("expected a private supervisor directory")
        if len(key) != 32:
            raise ValueError("expected a dedicated 32-byte journal key")
        self.key = key
        self.scope = (tenant, endpoint)
        self.initial = self.mac(["WP-JOURNAL-1", tenant, endpoint])
        path = directory / "journal.db"
        if path.is_symlink():
            raise PermissionError("unexpected journal symlink")
        self.db = sqlite3.connect(path, timeout=2)
        try:
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA max_page_count=16384")
            self.db.execute("""CREATE TABLE IF NOT EXISTS records (
                seq INTEGER PRIMARY KEY, event TEXT UNIQUE, body BLOB, tag TEXT, ack TEXT)""")
            self.verify()
        except BaseException:
            self.db.close()
            raise

    def mac(self, fields):
        return hmac.digest(self.key, wire(fields), "sha256").hex()

    def close(self):
        self.db.close()

    def verify(self, anchor=None):
        previous = self.initial
        count = 0
        anchored = anchor is None or anchor == (0, previous)
        for seq, event, body, tag, ack in self.db.execute("SELECT * FROM records ORDER BY seq"):
            if seq != count + 1 or seq > 8192 or len(body) > 4096:
                raise ValueError("journal gap or size limit")
            expected = self.mac([previous, seq, event, hashlib.sha256(body).hexdigest()])
            if not hmac.compare_digest(tag, expected) or (
                    ack is not None and not hmac.compare_digest(ack, self.mac(["ack", tag]))):
                raise ValueError("journal authentication failed")
            count, previous = seq, tag
            anchored |= anchor == (count, tag)
        if not anchored:
            raise ValueError("journal checkpoint missing")
        return count, previous

    def append(self, record):
        if record.get("version") == "WP-LIVE-1":
            scope = (record["tenant_id"], record["endpoint_id"])
            identity = [record["version"], *scope, record["root_task_id"], record["event_id"]]
        elif record.get("version") == "WP-CODEX-1":
            scope = tuple(record["scope"][:2])
            identity = [record["version"], record["scope"], record["sequence"]]
        else:
            raise ValueError("unknown evidence type")
        body = wire(record)
        if scope != self.scope or len(body) > 4096:
            raise ValueError("journal scope or size mismatch")
        event = hashlib.sha256(wire(identity)).hexdigest()
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            old = self.db.execute("SELECT body FROM records WHERE event=?", (event,)).fetchone()
            if old:
                if old[0] != body:
                    raise ValueError("conflicting retry")
                return event
            last = self.db.execute("SELECT seq,tag FROM records ORDER BY seq DESC LIMIT 1").fetchone()
            seq, previous = last or (0, self.initial)
            if seq >= 8192:
                raise OverflowError("journal full")
            tag = self.mac([previous, seq+1, event, hashlib.sha256(body).hexdigest()])
            self.db.execute("INSERT INTO records VALUES (?,?,?,?,NULL)", (seq+1, event, body, tag))
        return event

    def drain(self, deliver, anchor=None):
        """deliver(id, bytes) returns (id, SHA-256) after authenticated durable storage."""
        self.db.execute("BEGIN")
        try:
            self.verify(anchor)
            batch = self.db.execute(
                "SELECT event,body,tag FROM records WHERE ack IS NULL ORDER BY seq LIMIT 128").fetchall()
        finally:
            self.db.rollback()
        for event, body, tag in batch:
            if deliver(event, body) != (event, hashlib.sha256(body).hexdigest()):
                raise ValueError("incorrect evidence acknowledgment")
            with self.db:
                self.db.execute("UPDATE records SET ack=? WHERE event=? AND tag=?",
                                (self.mac(["ack", tag]), event, tag))
        return len(batch)


class Relay:
    """One scoped HTTPS receiver. Its success response attests a durable commit."""

    def __init__(self, host, port, ca, certificate, private_key):
        import ssl
        self.host, self.port = host, port
        self.context = ssl.create_default_context(cafile=ca)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(certificate, private_key)

    def heartbeat(self, tenant, endpoint, sample):
        key = hashlib.sha256(wire([tenant, endpoint, sample["session_id"], sample["sampled_at"]])).hexdigest()
        return self._post("/v1/health", key, wire(sample))

    def __call__(self, event, body):
        return self._post("/v1/governance/events", event, body)

    def _post(self, route, event, body):
        from http.client import HTTPSConnection
        conn = HTTPSConnection(self.host, self.port, context=self.context, timeout=4)
        try:
            conn.request("POST", route, body,
                         {"Content-Type": "application/json", "Idempotency-Key": event})
            response = conn.getresponse()
            raw = response.read(513)
            if response.status != 200 or len(raw) > 512:
                raise ConnectionError("governance delivery unconfirmed")
            digest = hashlib.sha256(body).hexdigest()
            expected = wire({"event_id": event, "sha256": digest})
            if raw != expected:
                raise ValueError("unverified governance receipt")
            return event, digest
        finally:
            conn.close()


def main():
    import argparse
    import sys

    parser = argparse.ArgumentParser(description="Store scoped live events or drain one verified relay batch")
    parser.add_argument("directory", type=Path)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--key", required=True, type=Path)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("store")
    send = modes.add_parser("drain")
    send.add_argument("--host", required=True)
    send.add_argument("--port", type=int, required=True)
    send.add_argument("--ca", required=True)
    send.add_argument("--cert", required=True)
    send.add_argument("--private-key", required=True)
    args = parser.parse_args()
    fd = os.open(args.key, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as secret:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise PermissionError("expected private regular journal key")
        key = secret.read(33)
    log = Journal(args.directory, key, args.tenant, args.endpoint)
    try:
        if args.mode == "store":
            while True:
                line = sys.stdin.buffer.readline(4097)
                if not line:
                    break
                if len(line) > 4096 or not line.endswith(b"\n"):
                    raise ValueError("invalid journal input frame")
                log.append(json.loads(line))
        else:
            relay = Relay(args.host, args.port, args.ca, args.cert, args.private_key)
            print(json.dumps({"acknowledged": log.drain(relay)}))
        print(json.dumps({"checkpoint": log.verify()}))
    finally:
        log.close()


if __name__ == "__main__":
    main()
