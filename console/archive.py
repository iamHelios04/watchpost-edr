"""Tenant-scoped audit replication and acknowledged Splunk HEC forwarding."""

import argparse
import fcntl
import hmac
import http.client
import os
import sqlite3
import ssl
import stat
import time
import uuid
from contextlib import closing
from pathlib import Path

from .store import digest, identifier, parse, reject, wire


def batch(db, tenant, after):
    return [
        dict(row)
        for row in db.execute(
            """SELECT a.seq,a.tenant,a.at,a.actor,a.action,a.subject,e.metadata
        FROM audit a LEFT JOIN audit_evidence e ON a.seq=e.seq
        WHERE a.tenant=? AND a.seq>? ORDER BY a.seq LIMIT 128""",
            (tenant, after),
        )
    ]


class Archive:
    """Separate from the console database and its administrative account."""

    def __init__(self, directory, tenant, key):
        self.tenant = identifier(tenant)
        self.key = key
        info = directory.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700
            or len(key) != 32
        ):
            reject("private archive and 32 byte key required")
        path = directory / "audit.db"
        if path.is_symlink():
            reject("archive symlink")
        self.db = sqlite3.connect(path, timeout=3)
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA trusted_schema=OFF")
        self.db.execute("PRAGMA max_page_count=131072")
        self.db.execute("""CREATE TABLE IF NOT EXISTS history(
          seq INTEGER PRIMARY KEY, body BLOB NOT NULL, tag TEXT NOT NULL,
          channel TEXT, ack INTEGER, sent TEXT, requested INTEGER, pending_mac TEXT)""")

    def status(self, anchor=None):
        with self.db:
            self.db.execute("BEGIN")
            last, _ = self.verify(anchor)
            total, waiting, oldest = self.db.execute(
                "SELECT count(*),count(*) FILTER(WHERE sent IS NULL),min(seq) FILTER(WHERE sent IS NULL) FROM history"
            ).fetchone()
            return {"archived": total, "last": last, "waiting": waiting, "oldest_waiting": oldest}

    def destination(self, host, port, anchor=None):
        # Never reuse a pending HEC channel, or count sent rows, on another server.
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS destination(id INTEGER PRIMARY KEY CHECK(id=1),tag TEXT NOT NULL)"
            )
            tag = self.mac("hec", host, port)
            prior = self.db.execute("SELECT tag FROM destination WHERE id=1").fetchone()
            if prior is None:
                self.verify(anchor)
                self.db.execute("INSERT INTO destination VALUES(1,?)", (tag,))
            elif not hmac.compare_digest(prior[0], tag):
                reject("archive bound to a different HEC destination")

    def mac(self, *fields):
        return hmac.digest(self.key, wire(["WP-AUDIT-1", self.tenant, *fields]), "sha256").hex()

    def verify(self, anchor=None):
        previous = self.mac()
        last = 0
        anchored = anchor is None or anchor == [0, previous]
        for seq, body, tag, sent, channel, ack, requested, pending in self.db.execute(
            "SELECT seq,body,tag,sent,channel,ack,requested,pending_mac FROM history ORDER BY seq"
        ):
            expected = self.mac(previous, seq, digest(body))
            if ack is None and any(v is not None for v in (pending, channel, requested, sent)):
                reject("incomplete acknowledgment")
            if ack is not None and (
                not pending
                or not hmac.compare_digest(pending, self.mac("pending", tag, channel, ack, requested))
            ):
                reject("invalid pending acknowledgment")
            if not hmac.compare_digest(tag, expected) or (
                sent is not None and not hmac.compare_digest(sent, self.mac("sent", tag))
            ):
                reject("archive authentication failed")
            last, previous = seq, tag
            anchored |= anchor == [seq, tag]
        if not anchored:
            reject("missing archive checkpoint")
        return [last, previous]

    def collect(self, fetch, anchor=None):
        last, previous = self.verify(anchor)
        # Request the last committed record again to detect a stale restored source.
        records = fetch(max(last - 1, 0))
        if not isinstance(records, list) or len(records) > 128:
            reject("invalid audit batch")
        if last:
            saved = self.db.execute("SELECT body FROM history WHERE seq=?", (last,)).fetchone()[0]
            if not records or wire(records.pop(0)) != saved:
                reject("source history diverged")
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.db.execute("SELECT COALESCE(max(seq),0) FROM history").fetchone()[0] != last:
                reject("concurrent archive writer")
            for record in records:
                seq = record["seq"]
                body = wire(record)
                if (
                    type(seq) != int
                    or seq <= last
                    or record["tenant"] != self.tenant
                    or len(body) > 8192
                ):
                    reject("invalid archive scope or order")
                previous = self.mac(previous, seq, digest(body))
                self.db.execute(
                    "INSERT INTO history(seq,body,tag) VALUES(?,?,?)", (seq, body, previous)
                )
                last = seq
        return [last, previous]

    def forward(self, post, anchor=None):
        self.db.execute("BEGIN")
        try:
            self.verify(anchor)
            pending = self.db.execute("""SELECT seq,body,tag,channel,ack,requested FROM history
                WHERE sent IS NULL ORDER BY seq LIMIT 64""").fetchall()
        finally:
            self.db.rollback()
        count = 0
        for seq, body, tag, channel, ack, requested in pending:
            if ack is None or time.time() - requested > 600:
                channel = str(uuid.uuid4())
                event = parse(body)
                event["watchpost_event_id"] = digest(body)
                if event.get("metadata"):
                    event["metadata"] = parse(event["metadata"].encode())
                result = post(
                    "/services/collector/event",
                    channel,
                    {"time": event["at"], "sourcetype": "watchpost:audit:v1", "event": event},
                )
                ack = result.get("ackId")
                if (
                    type(result.get("code")) is not int
                    or result["code"] != 0
                    or type(ack) is not int
                    or not 0 <= ack < 2**63
                ):
                    reject("missing SIEM acknowledgment identifier")
                with self.db:
                    requested = int(time.time())
                    pending_mac = self.mac("pending", tag, channel, ack, requested)
                    self.db.execute(
                        "UPDATE history SET channel=?,ack=?,requested=?,pending_mac=? WHERE seq=? AND tag=?",
                        (channel, ack, requested, pending_mac, seq, tag),
                    )
            result = post("/services/collector/ack", channel, {"acks": [ack]})
            if result.get("acks", {}).get(str(ack)) is not True:
                break
            with self.db:
                self.db.execute(
                    "UPDATE history SET sent=? WHERE seq=? AND tag=?", (self.mac("sent", tag), seq, tag)
                )
            count += 1
        return count


def private_file(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        info = os.fstat(f.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_mode & 0o077
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or info.st_size > 4096
        ):
            reject("private key or token required")
        return f.read(4097)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--mac-key", type=Path, required=True)
    parser.add_argument("--anchor", type=Path)
    modes = parser.add_subparsers(dest="mode", required=True)
    collect = modes.add_parser("collect")
    collect.add_argument("--cert", required=True)
    collect.add_argument("--key", required=True)
    siem = modes.add_parser("hec")
    siem.add_argument("--token", type=Path, required=True)
    modes.add_parser("verify")
    modes.add_parser("status")
    for mode in (collect, siem):
        mode.add_argument("--host", required=True)
        mode.add_argument("--port", type=int, required=True)
        mode.add_argument("--ca", required=True)
    args = parser.parse_args()
    archive = Archive(args.directory, args.tenant, private_file(args.mac_key))
    anchor = parse(args.anchor.read_bytes()) if args.anchor else None
    with closing(archive.db):
        if args.mode == "status":
            print(wire(archive.status(anchor)).decode())
            return
        if args.mode == "verify":
            print(wire(archive.verify(anchor)).decode())
            return
        ctx = ssl.create_default_context(cafile=args.ca)
        if args.mode == "collect":
            ctx.load_cert_chain(args.cert, args.key)
        else:
            token = private_file(args.token).decode().strip()
            if not token or not token.isprintable():
                reject("invalid HEC token")

        def request(method, path, headers, body=None):
            with closing(
                http.client.HTTPSConnection(args.host, args.port, context=ctx, timeout=5)
            ) as conn:
                conn.request(method, path, body, headers)
                response = conn.getresponse()
                payload = response.read(1048577)
                if response.status != 200 or len(payload) > 1048576:
                    raise ConnectionError("archive transport failed")
                return parse(payload)

        if args.mode == "collect":

            def fetch(after):
                return request("GET", "/v1/audit?after=" + str(after), {})

            print(wire(archive.collect(fetch, anchor)).decode())
        else:

            def send(path, channel, body):
                return request(
                    "POST",
                    path,
                    {
                        "Authorization": "Splunk " + token,
                        "X-Splunk-Request-Channel": channel,
                        "Content-Type": "application/json",
                    },
                    wire(body),
                )

            with (args.directory / "hec.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                archive.destination(args.host, args.port, anchor)
                print(archive.forward(send, anchor))


if __name__ == "__main__":
    main()
