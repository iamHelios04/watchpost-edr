"""Tenant-scoped storage for the private Watchpost console."""

import hashlib
import json
import os
import secrets
import sqlite3
import stat
import time
import uuid
from datetime import UTC
from pathlib import Path


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique(fields):
    result = dict(fields)
    if len(fields) != len(result):
        raise ValueError("duplicate field")
    return result


def parse(data):
    return json.loads(
        data.decode("utf8"),
        object_pairs_hook=unique,
        parse_constant=lambda _: reject("invalid constant"),
    )


def reject(message):
    raise ValueError(message)


def identifier(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value or uuid.UUID(value).version != 4:
        reject("expected canonical UUIDv4")
    return value


def text(value, limit=100):
    if not isinstance(value, str) or not value.strip() or len(value) > limit or not value.isprintable():
        reject("invalid text")
    return value


def password(secret, salt):
    if not 14 <= len(secret) <= 256:
        reject("use a 14 to 256 character passphrase")
    return hashlib.scrypt(secret.encode(), salt=salt, n=32768, r=8, p=1, maxmem=67108864)


SCHEMA = """
CREATE TABLE IF NOT EXISTS identities (
 pin TEXT PRIMARY KEY, tenant TEXT NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL,
 endpoint TEXT, salt BLOB, verifier BLOB, enabled INTEGER DEFAULT 1,
 failures INTEGER DEFAULT 0, retry INTEGER DEFAULT 0, UNIQUE(tenant,name));
CREATE TABLE IF NOT EXISTS superseded (pin TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS federation (
 pin TEXT PRIMARY KEY REFERENCES identities(pin), issuer TEXT NOT NULL, subject TEXT NOT NULL,
 UNIQUE(issuer,subject));
CREATE TABLE IF NOT EXISTS holds (
 tenant TEXT, event TEXT, reason TEXT, PRIMARY KEY(tenant,event),
 FOREIGN KEY(tenant,event) REFERENCES records(tenant,id));
CREATE TABLE IF NOT EXISTS retired (
 tenant TEXT, event TEXT, endpoint TEXT, hash TEXT, retired INTEGER, PRIMARY KEY(tenant,event));
CREATE TABLE IF NOT EXISTS support (
 pin TEXT PRIMARY KEY REFERENCES identities(pin), expires INTEGER, reason TEXT);
CREATE TABLE IF NOT EXISTS endpoints (
 tenant TEXT, id TEXT, name TEXT, last_seen INTEGER, PRIMARY KEY(tenant,id));
CREATE TABLE IF NOT EXISTS decommissioned (
 tenant TEXT, endpoint TEXT, at INTEGER NOT NULL, PRIMARY KEY(tenant,endpoint),
 FOREIGN KEY(tenant,endpoint) REFERENCES endpoints(tenant,id));
CREATE TABLE IF NOT EXISTS health (
 tenant TEXT, endpoint TEXT, sampled INTEGER, session TEXT, failures INTEGER, written INTEGER,
 hash TEXT, PRIMARY KEY(tenant,endpoint), FOREIGN KEY(tenant,endpoint) REFERENCES endpoints(tenant,id));
CREATE TABLE IF NOT EXISTS records (
 tenant TEXT, id TEXT, endpoint TEXT, created INTEGER, kind TEXT, title TEXT,
 priority TEXT, status TEXT, owner TEXT, revision INTEGER, hash TEXT, body BLOB,
 PRIMARY KEY(tenant,id), FOREIGN KEY(tenant,endpoint) REFERENCES endpoints(tenant,id));
CREATE INDEX IF NOT EXISTS recent ON records(tenant,created DESC);
CREATE TABLE IF NOT EXISTS usage(tenant TEXT PRIMARY KEY, total INTEGER NOT NULL);
INSERT OR IGNORE INTO usage SELECT tenant,count(*) FROM records GROUP BY tenant;
CREATE TRIGGER IF NOT EXISTS record_added AFTER INSERT ON records BEGIN
 INSERT INTO usage VALUES(NEW.tenant,1) ON CONFLICT(tenant) DO UPDATE SET total=total+1;
END;
CREATE TRIGGER IF NOT EXISTS record_removed AFTER DELETE ON records BEGIN
 UPDATE usage SET total=total-1 WHERE tenant=OLD.tenant;
END;
CREATE TABLE IF NOT EXISTS audit (
 seq INTEGER PRIMARY KEY, tenant TEXT, at INTEGER, actor TEXT, action TEXT, subject TEXT);
CREATE TABLE IF NOT EXISTS audit_evidence(
 seq INTEGER PRIMARY KEY REFERENCES audit(seq), metadata TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS history ON audit(tenant,seq DESC);
CREATE TABLE IF NOT EXISTS campaigns(
 tenant TEXT PRIMARY KEY, plan TEXT NOT NULL, release TEXT NOT NULL, operation TEXT NOT NULL,
 sequence INTEGER NOT NULL, expires INTEGER NOT NULL, status TEXT NOT NULL,
 wave INTEGER NOT NULL, opened INTEGER NOT NULL, timeout INTEGER NOT NULL, revision INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS targets(
 tenant TEXT, endpoint TEXT, wave INTEGER NOT NULL, state TEXT NOT NULL,
 baseline TEXT, verified INTEGER, PRIMARY KEY(tenant,endpoint),
 FOREIGN KEY(tenant,endpoint) REFERENCES endpoints(tenant,id));
CREATE TABLE IF NOT EXISTS releases (
 tenant TEXT, endpoint TEXT, policy TEXT, revision INTEGER, expires INTEGER, hash TEXT,
 body BLOB, signature BLOB, staged INTEGER, PRIMARY KEY(tenant,endpoint),
 FOREIGN KEY(tenant,endpoint) REFERENCES endpoints(tenant,id));
CREATE TABLE IF NOT EXISTS policies (
 tenant TEXT, id TEXT, title TEXT, scope TEXT, author TEXT, reviewer TEXT,
 status TEXT, created INTEGER, PRIMARY KEY(tenant,id));
"""


def connect(directory):
    directory = Path(directory)
    meta = directory.lstat()
    if (
        not stat.S_ISDIR(meta.st_mode)
        or meta.st_uid != os.geteuid()
        or stat.S_IMODE(meta.st_mode) != 0o700
    ):
        reject("expected a private mode 0700 state directory")
    path = directory / "console.db"
    if path.is_symlink():
        reject("invalid database")
    db = sqlite3.connect(path, timeout=3)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA max_page_count=131072")
    return db


def audit(db, tenant, actor, action, subject):
    row = db.execute(
        "INSERT INTO audit(tenant,at,actor,action,subject) VALUES(?,?,?,?,?)",
        (tenant, int(time.time()), actor, action, subject),
    )

    if action in (
        "received AI governance",
        "received Investigation",
        "Open",
        "Resolved",
        "Investigating",
    ):
        evidence = db.execute(
            "SELECT endpoint,id,kind,priority,title,hash,revision FROM records WHERE tenant=? AND id=?",
            (tenant, subject),
        ).fetchone()
        if evidence:
            db.execute(
                "INSERT INTO audit_evidence VALUES(?,?)", (row.lastrowid, wire(dict(evidence)).decode())
            )


def endpoint_room(db, tenant, endpoint):
    if db.execute("SELECT 1 FROM endpoints WHERE tenant=? AND id=?", (tenant, endpoint)).fetchone():
        return
    if db.execute("SELECT count(*) FROM endpoints WHERE tenant=?", (tenant,)).fetchone()[0] >= 512:
        reject("endpoint capacity")


def enroll(db, tenant, name, role, pin, endpoint=None, secret=None):
    identifier(tenant)
    text(name, 64)
    if not db.in_transaction:
        db.execute("BEGIN IMMEDIATE")
    if db.execute("SELECT 1 FROM superseded WHERE pin=?", (pin,)).fetchone():
        reject("retired certificate")
    if role not in ("admin", "analyst", "viewer", "relay", "archive", "support"):
        reject("unknown role")
    if role == "archive":
        if endpoint is not None:
            reject("archive identity is tenant-scoped")
        salt = verifier = None
    elif role == "relay":
        identifier(endpoint)
        if db.execute(
            "SELECT 1 FROM decommissioned WHERE tenant=? AND endpoint=?", (tenant, endpoint)
        ).fetchone():
            reject("retired endpoint ID")
        endpoint_room(db, tenant, endpoint)
        db.execute(
            "INSERT INTO endpoints(tenant,id,name) VALUES(?,?,?) ON CONFLICT DO NOTHING",
            (tenant, endpoint, name),
        )
        salt = verifier = None
    else:
        if endpoint is not None:
            reject("operator cannot be a relay")
        salt = secrets.token_bytes(16)
        verifier = password(secret, salt)
    db.execute(
        "INSERT INTO identities(pin,tenant,name,role,endpoint,salt,verifier) VALUES(?,?,?,?,?,?,?)",
        (pin, tenant, name, role, endpoint, salt, verifier),
    )
    audit(db, tenant, "local operator", "enrolled " + role, name)


def insert(db, tenant, endpoint, event, kind, title, priority, raw, actor):
    checksum = digest(raw)
    retired = db.execute(
        "SELECT endpoint,hash FROM retired WHERE tenant=? AND event=?", (tenant, event)
    ).fetchone()
    if retired:
        if retired["endpoint"] != endpoint or retired["hash"] != checksum:
            reject("conflicting retired event")
        return checksum
    existing = db.execute(
        "SELECT hash,endpoint FROM records WHERE tenant=? AND id=?", (tenant, event)
    ).fetchone()
    if existing:
        if existing["hash"] != checksum or existing["endpoint"] != endpoint:
            reject("conflicting event")
        return checksum
    usage = db.execute("SELECT total FROM usage WHERE tenant=?", (tenant,)).fetchone()
    if usage and usage[0] >= 20000:
        reject("tenant capacity")
    now = int(time.time())
    status = "Open" if priority else "Observed"
    db.execute(
        "INSERT INTO records VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (tenant, event, endpoint, now, kind, title, priority, status, "", 1, checksum, raw),
    )
    if kind != "Investigation":
        db.execute("UPDATE endpoints SET last_seen=? WHERE tenant=? AND id=?", (now, tenant, endpoint))
    audit(db, tenant, actor, "received " + kind, event)
    return checksum


def ingest(db, user, raw, event):
    doc = parse(raw)
    tenant, endpoint = user["tenant"], user["endpoint"]
    if not isinstance(doc, dict) or raw != wire(doc):
        reject("invalid relay encoding")
    version = doc.get("version")
    if version == "WP-LIVE-1":
        if doc.get("tenant_id") != tenant or doc.get("endpoint_id") != endpoint:
            reject("scope mismatch")
        allowed = {
            "version",
            "tenant_id",
            "endpoint_id",
            "session_id",
            "root_task_id",
            "approval_sha256",
            "relation",
            "creation_event_id",
            "parent_creation_event_id",
            "action",
            "result_bytes",
            "root_policy_comparison",
            "event_id",
            "event_sha256",
            "event_type",
            "outcome",
            "pid",
            "monotonic_ns",
            "task_id",
            "attribution",
            "scope_verdict",
        }
        if doc.keys() - allowed or doc.get("task_id", doc["root_task_id"]) != doc["root_task_id"]:
            reject("invalid live fields")
        identity = [
            version,
            tenant,
            endpoint,
            identifier(doc["root_task_id"]),
            identifier(doc["event_id"]),
        ]
        identifier(doc["session_id"])
        verdict = doc["scope_verdict"]
        if verdict not in (
            "within_declared_scope",
            "outside_declared_scope",
            "unknown",
            "observed_only",
        ):
            reject("invalid scope verdict")
        title = text(doc["event_type"], 64)
        priority = ""
        if verdict == "outside_declared_scope":
            title = "Outside task scope • " + title
            priority = "high"
        elif doc.get("root_policy_comparison") == "outside_declared_scope":
            title = "Review descendant • " + title
            priority = "medium"
    elif version == "WP-CODEX-1":
        if doc.keys() - {
            "version",
            "scope",
            "kind",
            "sequence",
            "approval_policy",
            "sandbox",
            "request",
            "decision",
            "operation",
            "unresolved",
            "thread_observed",
        }:
            reject("invalid permission fields")
        scope = doc["scope"]
        if not isinstance(scope, list) or len(scope) != 4 or scope[:2] != [tenant, endpoint]:
            reject("scope mismatch")
        for value in scope:
            identifier(value)
        if type(doc["sequence"]) is not int or not 1 <= doc["sequence"] <= 4096:
            reject("invalid sequence")
        identity = [version, scope, doc["sequence"]]
        title = "Codex • " + text(doc["kind"], 48).replace("_", " ")
        priority = "medium" if doc.get("sandbox") == "dangerFullAccess" or doc.get("unresolved") else ""
    else:
        reject("unsupported relay")
    if digest(wire(identity)) != event:
        reject("invalid event id")
    return insert(db, tenant, endpoint, event, "AI governance", title, priority, raw, user["name"])


def import_case(db, tenant, endpoint, raw):
    identifier(tenant)
    identifier(endpoint)
    doc = parse(raw)
    if doc["case_version"] != "1":
        reject("unsupported case")
    snapshot = doc["snapshot"]
    if snapshot["tenant_id"] != tenant or snapshot["endpoint_id"] != endpoint:
        reject("wrong case scope")
    finding = doc["finding"]
    key = finding["finding_id"]
    if len(key) != 64 or bytes.fromhex(key).hex() != key or finding["layer"] not in (3, 4):
        reject("invalid finding")
    evidence = set()
    for row in doc["timeline"]:
        original = row["original_json_line"].encode()
        source = parse(original)
        if (
            digest(original) != row["sha256"]
            or source["host"]["endpoint_id"] != endpoint
            or source["session_id"] != finding["session_id"]
            or source["event_id"] != row["event_id"]
            or source["type"] != row["type"]
            or source["process"]["pid"] != row["pid"]
            or row["event_id"] in evidence
        ):
            reject("invalid evidence")
        evidence.add(identifier(row["event_id"]))
    if finding["trigger_id"] not in evidence or not set(finding["evidence_ids"]) <= evidence:
        reject("missing evidence")
    priority = finding.get("triage_priority", "review")
    if priority not in ("high", "medium", "low", "review"):
        reject("invalid case priority")
    endpoint_room(db, tenant, endpoint)
    db.execute(
        "INSERT INTO endpoints(tenant,id,name) VALUES(?,?,?) ON CONFLICT DO NOTHING",
        (tenant, endpoint, endpoint),
    )
    insert(
        db,
        tenant,
        endpoint,
        key,
        "Investigation",
        text(finding["description"], 512),
        priority,
        raw,
        "local operator",
    )


def heartbeat(db, user, raw, event):
    from datetime import datetime

    report = parse(raw)
    endpoint, tenant = user["endpoint"], user["tenant"]
    if not isinstance(report, dict) or report.get("state") != "running":
        reject("expected a running collector sample")
    sample = text(report["sampled_at"], 40)
    when = datetime.fromisoformat(sample)
    if when.tzinfo != UTC or when.timestamp() > time.time() + 5:
        reject("invalid sample time")
    session = identifier(report["session_id"])
    if event != digest(wire([tenant, endpoint, session, sample])):
        reject("invalid sample key")
    counters = [
        report["kernel"]["reservation_failures"],
        report["kernel"]["discarded"],
        report["counts"]["invalid"],
        report["counts"]["processing_failures"],
        report["counts"]["write_failures"],
        report["counts"].get("abandoned", 0),
        report["counts"]["written"],
    ]
    if any(type(v) is not int or not 0 <= v < 2**60 for v in counters):
        reject("invalid health counter")
    checksum = digest(raw)
    old = db.execute(
        "SELECT sampled,hash FROM health WHERE tenant=? AND endpoint=?", (tenant, endpoint)
    ).fetchone()
    stamp = int(when.timestamp() * 1_000_000)
    if old and old["sampled"] >= stamp:
        if old["sampled"] == stamp and old["hash"] == checksum:
            return checksum
        reject("stale or conflicting heartbeat")
    db.execute(
        "INSERT OR REPLACE INTO health VALUES(?,?,?,?,?,?,?)",
        (tenant, endpoint, stamp, session, sum(counters[:-1]), counters[-1], checksum),
    )
    return checksum


def rotate(db, tenant, old, new):
    """Keep the operator identity, role and issuer while retiring its old certificate."""
    identifier(tenant)
    db.execute("BEGIN IMMEDIATE")
    row = db.execute(
        "SELECT name FROM identities WHERE tenant=? AND pin=? AND enabled=1", (tenant, old)
    ).fetchone()
    if (
        not row
        or db.execute(
            "SELECT 1 FROM identities WHERE pin=? UNION ALL SELECT 1 FROM superseded WHERE pin=?",
            (new, new),
        ).fetchone()
    ):
        reject("expected an active identity and an unused replacement certificate")
    db.execute("PRAGMA defer_foreign_keys=ON")
    db.execute("INSERT INTO superseded VALUES(?)", (old,))
    db.execute("DELETE FROM support WHERE pin=?", (old,))
    db.execute("UPDATE identities SET pin=? WHERE pin=?", (new, old))
    db.execute("UPDATE federation SET pin=? WHERE pin=?", (new, old))
    audit(db, tenant, "local operator", "rotated certificate", row["name"] + " " + old + " " + new)


def revoke(db, tenant, pin):
    identifier(tenant)
    changed = db.execute(
        "UPDATE identities SET enabled=-1 WHERE tenant=? AND pin=? AND enabled>=0", (tenant, pin)
    )
    if changed.rowcount != 1:
        reject("unknown or inactive certificate")
    audit(db, tenant, "local operator", "revoked certificate", pin)


def backup(db, target, tenant=None):
    """Take a consistent installation backup into a new private file."""
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        try:
            out = sqlite3.connect(target)
            try:
                if tenant is None:
                    db.backup(out)
                else:
                    tenant_snapshot(db, out, identifier(tenant))
                if out.execute("PRAGMA foreign_key_check").fetchone() or out.execute(
                    "PRAGMA integrity_check"
                ).fetchall() != [("ok",)]:
                    reject("backup verification failed")
            finally:
                out.close()
            os.fsync(fd)
            parent = os.open(target.parent, os.O_DIRECTORY | os.O_RDONLY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
        except BaseException:
            target.unlink()
            raise
    finally:
        os.close(fd)


def tenant_snapshot(db, out, tenant):
    """Build a fresh recovery DB. Never copy another tenant's pages or login material."""
    if db.in_transaction:
        reject("expected an idle source connection")
    out.executescript(SCHEMA)
    db.execute("BEGIN")
    try:
        if not db.execute("SELECT 1 FROM audit WHERE tenant=?", (tenant,)).fetchone():
            reject("unknown tenant")
        with out:
            for table in (
                "endpoints",
                "decommissioned",
                "health",
                "records",
                "holds",
                "retired",
                "audit",
                "policies",
            ):
                rows = db.execute(f"SELECT * FROM {table} WHERE tenant=?", (tenant,))
                marks = ",".join("?" for _ in rows.description)
                out.executemany(f"INSERT INTO {table} VALUES({marks})", rows)
            out.executemany(
                "INSERT INTO audit_evidence VALUES(?,?)",
                db.execute(
                    "SELECT e.* FROM audit_evidence e JOIN audit a ON a.seq=e.seq WHERE a.tenant=?",
                    (tenant,),
                ),
            )
            # Restoring a snapshot must not reauthorize an old distribution.
            out.execute("UPDATE policies SET status='Archived' WHERE status IN ('Approved','Pending')")
            audit(
                out, tenant, "local operator", "isolated tenant recovery", "fresh enrollment required"
            )
    finally:
        db.rollback()


def disposition(db, tenant, event, operation, reason, before=None):
    identifier(tenant)
    text(reason, 250)
    text(event, 64)
    db.execute("BEGIN IMMEDIATE")
    row = db.execute("SELECT * FROM records WHERE tenant=? AND id=?", (tenant, event)).fetchone()
    if not row:
        reject("unknown record")
    if operation == "hold":
        db.execute("INSERT INTO holds VALUES(?,?,?)", (tenant, event, reason))
    elif operation == "release":
        if db.execute("DELETE FROM holds WHERE tenant=? AND event=?", (tenant, event)).rowcount != 1:
            reject("missing hold")
    elif operation == "retire":
        if (
            not before
            or before > time.time()
            or row["created"] >= before
            or row["status"] not in ("Resolved", "Observed")
            or db.execute("SELECT 1 FROM holds WHERE tenant=? AND event=?", (tenant, event)).fetchone()
        ):
            reject("record ineligible for retirement")
        db.execute(
            "INSERT INTO retired VALUES(?,?,?,?,?)",
            (tenant, event, row["endpoint"], row["hash"], int(time.time())),
        )
        db.execute("DELETE FROM records WHERE tenant=? AND id=?", (tenant, event))
    else:
        reject("unknown operation")
    audit(db, tenant, "local operator", operation, event + " " + reason)
