"""Optional encrypted single-endpoint history for admitted live observations."""

import os
import sqlite3
import stat
from threading import Lock

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from console.archive import private_file
from console.recovery import private
from console.store import identifier, parse, wire

from .feed import validate

PAGE_SIZE = 100
MAX_RECORDS = 50000
MAX_ROW = 16384
RESERVE = 128 << 20


class History:
    def __init__(self, directory, key_path, tenant, endpoint, *, review=False):
        self.review = review
        private(directory)
        if key_path.resolve().is_relative_to(directory.resolve()):
            raise ValueError("keep the history key outside the event directory")
        key = private_file(key_path)
        if len(key) != 32:
            raise ValueError("expected a dedicated 32-byte key")
        self.cipher = AESGCM(key)
        self.scope = wire(
            ["watchpost.activity.v1", identifier(tenant), identifier(endpoint)]
        )
        self.lock = Lock()
        self.directory = directory
        path = directory / "activity.sqlite"
        flags = os.O_RDONLY if review else os.O_RDWR | os.O_CREAT
        fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_nlink != 1
                or info.st_mode & 0o077
            ):
                raise PermissionError("private history database required")
        finally:
            os.close(fd)
        self.db = sqlite3.connect(
            path.resolve().as_uri() + "?mode=ro" if review else path,
            uri=review,
            timeout=2,
            check_same_thread=False,
            isolation_level=None,
        )
        try:
            self.db.execute("PRAGMA trusted_schema=OFF")
            if review:
                self.db.execute("PRAGMA query_only=ON")
                self.db.execute("BEGIN")
            else:
                self.db.execute("PRAGMA synchronous=FULL")
                self.db.execute("PRAGMA journal_mode=DELETE")
                self.db.execute("PRAGMA temp_store=MEMORY")
                self.db.execute("PRAGMA max_page_count=65536")
                self.db.execute("BEGIN IMMEDIATE")
                self.db.execute(
                    "CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, id TEXT UNIQUE, body BLOB NOT NULL)"
                )
                self.db.execute(
                    "CREATE TABLE IF NOT EXISTS binding (slot INTEGER PRIMARY KEY CHECK(slot=1), body BLOB NOT NULL)"
                )
            record = self.db.execute("SELECT body FROM binding WHERE slot=1").fetchone()
            self.count, first, last = self.db.execute(
                "SELECT count(*),min(seq),max(seq) FROM events"
            ).fetchone()
            if (
                self.count > MAX_RECORDS
                or self.count
                and (first != 1 or last != self.count)
            ):
                raise ValueError("invalid history inventory")
            if record:
                if self._open(b"binding", record[0]) != b"v1":
                    raise ValueError("unsupported history version")
            elif self.count or info.st_size:
                raise ValueError("unbound history")
            else:
                self.db.execute(
                    "INSERT INTO binding VALUES (1,?)", (self._seal(b"binding", b"v1"),)
                )
            self.db.commit()
        except BaseException:
            self.db.close()
            raise

    def _seal(self, label, data):
        nonce = os.urandom(12)
        return nonce + self.cipher.encrypt(nonce, data, self.scope + label)

    def _open(self, label, data):
        if not 28 <= len(data) <= MAX_ROW + 28:
            raise ValueError("invalid history record")
        try:
            return self.cipher.decrypt(data[:12], data[12:], self.scope + label)
        except InvalidTag as exc:
            raise OSError("activity history authentication failed") from exc

    def _decode(self, seq, event_id, body):
        row = parse(self._open(wire([seq, event_id]), body))
        if row["event_id"] != event_id:
            raise ValueError("history identity mismatch")
        return row

    def append(self, event, context):
        """Commit before exposing the row. Retries compare the original observation."""
        if self.review:
            raise PermissionError("history review is read-only")
        validate(event)
        event_id = identifier(event["event_id"])
        row = dict(event)
        for field in ("ancestors", "last_exec", "fixture_command"):
            if field in context:
                row[field] = context[field]
        data = wire(row)
        if len(data) > MAX_ROW:
            raise ValueError("oversize history record")
        with self.lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            previous = self.db.execute(
                "SELECT seq,id,body FROM events WHERE id=?", (event_id,)
            ).fetchone()
            if previous:
                old = self._decode(*previous)
                for field in ("ancestors", "last_exec", "fixture_command"):
                    old.pop(field, None)
                if wire(old) != wire(event):
                    raise ValueError("conflicting history observation")
                return False
            space = os.statvfs(self.directory)
            if space.f_bavail * space.f_frsize < RESERVE or self.count >= MAX_RECORDS:
                raise OSError("history capacity exhausted")
            seq = self.count + 1
            body = self._seal(wire([seq, event_id]), data)
            self.db.execute("INSERT INTO events VALUES(?,?,?)", (seq, event_id, body))
            self.db.commit()
            self.count = seq
            return True

    def page(self, before=None):
        """Keyset pagination prevents rows shifting while new observations arrive."""
        with self.lock:
            upper = self.count + 1 if before is None else int(before)
            if not 1 <= upper <= self.count + 1:
                raise ValueError("invalid history cursor")
            batch = self.db.execute(
                "SELECT seq,id,body FROM events WHERE seq<? ORDER BY seq DESC LIMIT ?",
                (upper, PAGE_SIZE + 1),
            ).fetchall()
        rows = [self._decode(*r) for r in batch[:PAGE_SIZE]]
        return {
            "events": rows,
            "older": batch[PAGE_SIZE - 1][0] if len(batch) > PAGE_SIZE else None,
            "before": upper,
        }

    def close(self):
        with self.lock:
            self.db.close()
