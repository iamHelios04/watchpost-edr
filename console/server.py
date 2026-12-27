"""Private loopback HTTPS console. Run with python3 -m console.server."""

import argparse
import fcntl
import getpass
import hmac
import os
import secrets
import sqlite3
import ssl
import threading
import time
import uuid
from contextlib import closing
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit

from . import fleet
from .federation import Provider
from .store import (
    SCHEMA,
    audit,
    backup,
    connect,
    digest,
    disposition,
    enroll,
    heartbeat,
    import_case,
    ingest,
    parse,
    password,
    revoke,
    rotate,
    text,
    wire,
)

STATIC = Path(__file__).parent / "static"
LIVE_ASSETS = {
    "/activity": ("index.html", "text/html"),
    "/screen.css": ("screen.css", "text/css"),
    "/screen.js": ("screen.js", "text/javascript"),
}


def accessible_stream(db, user, stream):
    if stream is None or user["role"] not in ("analyst", "admin") or user["tenant"] != stream.tenant:
        return False
    return db.execute(
        """SELECT 1 FROM identities i
           WHERE i.enabled=1 AND i.role='relay' AND i.tenant=? AND i.endpoint=?
           AND NOT EXISTS (SELECT 1 FROM decommissioned d
           WHERE d.tenant=i.tenant AND d.endpoint=i.endpoint)""",
        (stream.tenant, stream.endpoint),
    ).fetchone() is not None

ASSETS = {
    "/": ("index.html", "text/html"),
    "/app.js": ("app.js", "text/javascript"),
    "/style.css": ("style.css", "text/css"),
}


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True

    def __init__(self, directory, port, cert, key, ca, provider=None):
        self.provider = provider
        self.live = None
        self.directory = directory
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.verify_mode = ssl.CERT_REQUIRED
        self.context.load_cert_chain(cert, key)
        self.context.load_verify_locations(cafile=ca)
        self.context.num_tickets = 0
        self.limit = threading.BoundedSemaphore(16)
        self.login_limit = threading.BoundedSemaphore(2)
        # Queue local relay writers before SQLite's busy backoff begins.
        self.writer = threading.Lock()
        self.inflight = {}
        self.sessions = {}
        self.lock = threading.Lock()
        super().__init__(("127.0.0.1", port), Handler)
        self.host = "127.0.0.1:" + str(self.server_port)

    def process_request(self, request, address):
        if not self.limit.acquire(False):
            self.shutdown_request(request)
            return
        super().process_request(request, address)

    def process_request_thread(self, request, address):
        try:
            request.settimeout(10)
            with self.context.wrap_socket(request, server_side=True) as client:
                self.finish_request(client, address)
        except OSError:
            pass
        finally:
            request.close()
            self.limit.release()


def rows(db, sql, *args):
    return [dict(row) for row in db.execute(sql, args)]


def inventory(db, tenant, now):
    items = rows(
        db,
        """SELECT e.id,e.name,e.last_seen,d.at AS retired,h.sampled/1000000.0 AS sampled,h.failures,h.written
        FROM endpoints e LEFT JOIN health h ON e.tenant=h.tenant AND e.id=h.endpoint
        LEFT JOIN decommissioned d ON d.tenant=e.tenant AND d.endpoint=e.id
        WHERE e.tenant=? ORDER BY e.name LIMIT 512""",
        tenant,
    )

    for item in items:
        sample = item["sampled"]
        if item["retired"] is not None:
            status = "Retired"
        elif sample is None:
            status = "No sample"
        elif sample > now:
            status = "Clock ahead"
        elif now - sample > 90:
            status = "Stale"
        elif item["failures"]:
            status = "Recent with failures"
        else:
            status = "Recent"
        item["health_status"] = status
    return items


def dashboard(db, user, page, search, kind):
    tenant = user["tenant"]
    now = time.time()
    where = " FROM records WHERE tenant=?"
    params = [tenant]
    if kind == "Alerts":
        where += " AND priority!=''"
    elif kind in ("AI governance", "Investigation"):
        where += " AND kind=?"
        params.append(kind)
    elif kind != "Overview":
        raise ValueError("invalid view")
    if search:
        where += (
            " AND instr(lower(title||' '||endpoint||' '||owner||' '||status||' '||priority),lower(?))>0"
        )
        params.append(search)
    total = db.execute("SELECT count(*)" + where, params).fetchone()[0]
    items = rows(
        db,
        "SELECT id,endpoint,created,kind,title,priority,status,owner,revision"
        + where
        + " ORDER BY created DESC,rowid DESC LIMIT 30 OFFSET ?",
        *params,
        page * 30,
    )
    summary = db.execute(
        """SELECT count(*) records,
        count(*) FILTER (WHERE priority!='' AND status IN ('Open','Investigating')) active,
        count(*) FILTER (WHERE priority!='' AND status='Investigating') investigating,
        count(*) FILTER (WHERE priority='high' AND status IN ('Open','Investigating')) high,
        count(*) FILTER (WHERE kind='AI governance') governance
        FROM records WHERE tenant=?""",
        (tenant,),
    ).fetchone()
    endpoints = inventory(db, tenant, now)
    trend = rows(
        db,
        """SELECT created/3600 hour,count(*) events,
        count(*) FILTER (WHERE priority!='') alerts FROM records WHERE tenant=? AND created BETWEEN ? AND ?
        GROUP BY hour ORDER BY hour""",
        tenant,
        (int(now) // 3600 - 23) * 3600,
        int(now),
    )
    return {
        "summary": dict(summary),
        "endpoints": endpoints,
        "items": items,
        "total": total,
        "trend": trend,
        "now": int(now),
    }


def update(db, user, route, body):
    tenant, name, role = user["tenant"], user["name"], user["role"]
    if role not in ("analyst", "admin"):
        raise PermissionError
    if route == "/api/triage":
        key = text(body["id"])
        status = body["status"]
        if status not in ("Open", "Investigating", "Resolved"):
            raise ValueError("status")
        changed = db.execute(
            """UPDATE records SET status=?,owner=?,revision=revision+1
               WHERE tenant=? AND id=? AND revision=? AND priority!=''""",
            (status, name if status != "Open" else "", tenant, key, body["revision"]),
        )
        action = status
    elif route == "/api/propose":
        key = str(uuid.uuid4())
        title, scope = text(body["title"]), text(body["scope"], 500)
        changed = db.execute(
            """INSERT INTO policies SELECT ?,?,?,?,?,'','Pending',?
            WHERE (SELECT count(*) FROM policies WHERE tenant=?)<256""",
            (tenant, key, title, scope, name, int(time.time()), tenant),
        )
        action = "proposed policy"
    elif role != "admin":
        raise PermissionError
    elif route == "/api/rollout":
        return fleet.control(db, user, body)
    elif route == "/api/review":
        key, decision = text(body["id"]), body["decision"]
        if decision not in ("Approved", "Rejected"):
            raise ValueError("decision")
        changed = db.execute(
            """UPDATE policies SET reviewer=?, status=?
           WHERE tenant=? AND id=? AND status='Pending' AND author!=?""",
            (name, decision, tenant, key, name),
        )
        action = decision + " policy"
    elif route == "/api/support":
        key = text(body["name"])
        reason = text(body["reason"], 250)
        minutes = body["minutes"]
        if type(minutes) is not int or minutes not in (0, 15, 30, 60):
            raise ValueError("invalid support duration")
        changed = db.execute(
            """INSERT OR REPLACE INTO support SELECT pin,?,? FROM identities
            WHERE tenant=? AND name=? AND role='support' AND enabled=1""",
            (int(time.time()) + 60 * minutes, reason, tenant, key),
        )
        action = "support " + str(minutes) + " min " + reason
    elif route == "/api/access":
        key, new = text(body["name"]), body["role"]
        if key == name or new not in ("viewer", "analyst", "disabled"):
            raise PermissionError
        changed = db.execute(
            """UPDATE identities SET enabled=?,role=?
            WHERE tenant=? AND name=? AND role IN ('viewer','analyst') AND enabled>=0""",
            (new != "disabled", "viewer" if new == "disabled" else new, tenant, key),
        )
        action = "access " + new
    else:
        raise PermissionError
    if changed.rowcount != 1:
        raise ValueError("missing or stale")
    audit(db, tenant, name, action, key)
    return {"ok": True}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, code, data, content="application/json", cookie=None):
        raw = data if isinstance(data, bytes) else wire(data)
        self.send_response(code)
        self.send_header("Content-Type", content + "; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        )
        if cookie is not None:
            self.send_header(
                "Set-Cookie",
                "__Host-watchpost=" + cookie + "; Path=/; Secure; HttpOnly; SameSite=Strict",
            )
        self.end_headers()
        self.wfile.write(raw)

    def session(self, db, user, expiry, redirect=False):
        token = secrets.token_hex(32)
        with self.server.lock:
            db.commit()
            self.server.sessions[user["pin"]] = (token, expiry, redirect)
        if redirect:
            self.send_response(303)
            self.send_header("Location", "/")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header(
                "Set-Cookie",
                "__Host-watchpost=" + token + "; Path=/; Secure; HttpOnly; SameSite=Strict",
            )
            self.end_headers()
        else:
            self.reply(200, {"ok": True}, cookie=token)

    def login(self, db, user, secret):
        if not self.server.login_limit.acquire(False):
            return self.reply(429, {})
        try:
            now = int(time.time())
            if user["retry"] > now:
                return self.reply(429, {})
            valid = (
                isinstance(secret, str)
                and 14 <= len(secret) <= 256
                and hmac.compare_digest(password(secret, user["salt"]), user["verifier"])
            )
            if not valid:
                db.execute(
                    """UPDATE identities SET failures=failures+1,
                    retry=CASE WHEN failures>=4 THEN ? ELSE 0 END WHERE pin=?""",
                    (now + 60, user["pin"]),
                )
                audit(db, user["tenant"], user["name"], "sign-in failed", "console")
                db.commit()
                return self.reply(401, {})
            changed = db.execute(
                "UPDATE identities SET failures=0,retry=0 WHERE pin=? AND enabled=1 AND verifier IS NOT NULL",
                (user["pin"],),
            )
            if changed.rowcount != 1:
                raise PermissionError
            audit(db, user["tenant"], user["name"], "signed in", "console")
            self.session(db, user, now + 1800)
        finally:
            self.server.login_limit.release()

    def handle_api(self, db):
        pin = digest(self.connection.getpeercert(binary_form=True))
        user = db.execute("SELECT * FROM identities WHERE pin=? AND enabled=1", (pin,)).fetchone()
        if not user or self.headers.get_all("Host") != [self.server.host]:
            raise PermissionError
        if user["role"] == "relay":
            tenant = user["tenant"]
            with self.server.lock:
                admitted = self.server.inflight.get(tenant, 0) < 4
                if admitted:
                    self.server.inflight[tenant] = self.server.inflight.get(tenant, 0) + 1
            if not admitted:
                return self.reply(429, {})
            try:
                return self.route(db, user, pin)
            finally:
                with self.server.lock:
                    self.server.inflight[tenant] -= 1
                    if not self.server.inflight[tenant]:
                        del self.server.inflight[tenant]
        return self.route(db, user, pin)

    def route(self, db, user, pin):
        url = urlsplit(self.path)
        route = url.path
        post = self.command == "POST"
        tenant, actor = user["tenant"], user["name"]
        if post:
            if (
                self.headers.get_all("Transfer-Encoding")
                or len(self.headers.get_all("Content-Length", [])) != 1
            ):
                raise ValueError("framing")
            size = int(self.headers["Content-Length"])
            if not 0 < size <= 4096 or self.headers.get_content_type() != "application/json":
                raise ValueError("body")
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError("truncated")
        if user["role"] == "support":
            grant = db.execute("SELECT expires FROM support WHERE pin=?", (pin,)).fetchone()
            if not grant or grant[0] <= time.time():
                raise PermissionError
        if user["role"] == "archive":
            if post or route != "/v1/audit":
                raise PermissionError
            from .archive import batch

            after = int(parse_qs(url.query, max_num_fields=1)["after"][0])
            if after < 0:
                raise ValueError("negative cursor")
            return self.reply(200, batch(db, tenant, after))
        if user["role"] == "relay" and route in ("/v1/task-trust", "/v1/rollout"):
            from .distribution import delivery

            db.execute("BEGIN IMMEDIATE")
            current = db.execute(
                "SELECT * FROM identities WHERE pin=? AND enabled=1", (pin,)
            ).fetchone()
            if not current:
                raise PermissionError
            receipt = parse(raw) if post else None
            if post and not isinstance(receipt, dict):
                raise ValueError("invalid receipt")
            result = (fleet.delivery if route == "/v1/rollout" else delivery)(db, current, receipt)
            db.commit()
            return self.reply(200, result)
        if user["role"] == "relay":
            if not post or route not in ("/v1/governance/events", "/v1/health"):
                raise PermissionError
            if len(self.headers.get_all("Idempotency-Key", [])) != 1:
                raise ValueError("expected one event identifier")
            key = self.headers.get("Idempotency-Key")
            with self.server.writer, db:
                db.execute("BEGIN IMMEDIATE")
                if not db.execute(
                    "SELECT 1 FROM identities WHERE pin=? AND enabled=1", (pin,)
                ).fetchone():
                    raise PermissionError
                handler = heartbeat if route == "/v1/health" else ingest
                checksum = handler(db, user, raw, key)
                if handler is heartbeat:
                    fleet.health(db, user)
            return self.reply(200, {"event_id": key, "sha256": checksum})
        binding = db.execute("SELECT * FROM federation WHERE pin=?", (pin,)).fetchone()
        provider = self.server.provider
        if not post and route == "/api/auth":
            return self.reply(200, {"federated": bool(binding)})
        if binding and (not provider or provider.issuer != binding["issuer"]):
            raise PermissionError
        if binding and not post and route == "/oidc/callback":
            params = parse_qs(url.query, max_num_fields=8, strict_parsing=True)
            if (
                any(len(values) != 1 for values in params.values())
                or params.get("iss", [provider.issuer])[0] != provider.issuer
            ):
                raise PermissionError
            try:
                expiry = provider.complete(
                    pin, binding["subject"], params["state"][0], params["code"][0]
                )
            except PermissionError:
                audit(db, tenant, actor, "SSO rejected", "console")
                db.commit()
                raise
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM identities WHERE pin=? AND enabled=1", (pin,)).fetchone():
                raise PermissionError
            audit(db, tenant, actor, "SSO sign-in", "console")
            return self.session(db, user, min(expiry, int(time.time()) + 1800), True)
        if not post and route in ASSETS:
            file, kind = ASSETS[route]
            return self.reply(200, (STATIC / file).read_bytes(), kind)
        if post:
            if self.headers.get_all("Origin") != [
                "https://" + self.server.host
            ] or self.headers.get_all("X-Watchpost") != ["1"]:
                raise PermissionError
            body = parse(raw)
            if not isinstance(body, dict):
                raise ValueError("body")
            if route == "/api/sso" and binding:
                return self.reply(
                    200, {"url": provider.begin(pin, "https://" + self.server.host + "/oidc/callback")}
                )
            if route == "/api/login":
                if binding:
                    raise PermissionError
                return self.login(db, user, body["password"])
        cookies = SimpleCookie(self.headers.get("Cookie", ""))
        with self.server.lock:
            token, expiry, federated = self.server.sessions.get(pin, ("", 0, False))
            if (
                federated != bool(binding)
                or expiry <= time.time()
                or "__Host-watchpost" not in cookies
                or not hmac.compare_digest(token, cookies["__Host-watchpost"].value)
            ):
                return self.reply(401, {})
            if post and route == "/api/logout":
                del self.server.sessions[pin]
        if post:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute(
                "SELECT * FROM identities WHERE pin=? AND enabled=1", (pin,)
            ).fetchone()
            if not current:
                raise PermissionError
            if route != "/api/logout":
                # A capability change or second login may have invalidated a
                # request while it waited for the SQLite writer.
                with self.server.lock:
                    if (
                        self.server.sessions.get(pin) != (token, expiry, federated)
                        or expiry <= time.time()
                    ):
                        raise PermissionError
                if (
                    bool(db.execute("SELECT 1 FROM federation WHERE pin=?", (pin,)).fetchone())
                    != federated
                ):
                    raise PermissionError
            if route == "/api/logout":
                audit(db, tenant, actor, "signed out", "console")
                db.commit()
                return self.reply(200, {}, cookie="; Max-Age=0")
            result = update(db, current, route, body)
            if route in ("/api/access", "/api/support"):
                target = db.execute(
                    "SELECT pin FROM identities WHERE tenant=? AND name=?", (tenant, body["name"])
                ).fetchone()[0]
                with self.server.lock:
                    self.server.sessions.pop(target, None)
        else:
            params = parse_qs(url.query, max_num_fields=5)
            page = int(params.get("page", ["0"])[0])
            if not 0 <= page <= 10000:
                raise ValueError("page")
            if route == "/api/dashboard":
                if user["role"] == "support":
                    expiry = min(expiry, grant[0])
                    audit(db, tenant, actor, "support read", "endpoint health")
                    now = time.time()
                    result = {
                        "endpoints": inventory(db, tenant, now),
                        "now": int(now),
                        "items": [],
                        "total": 0,
                    }
                else:
                    db.execute("BEGIN")
                    result = dashboard(
                        db,
                        user,
                        page,
                        params.get("q", [""])[0][:100],
                        params.get("kind", ["Overview"])[0],
                    )
                if accessible_stream(db, user, self.server.live):
                    result["live_endpoint"] = self.server.live.endpoint
                result.update(actor=actor, role=user["role"], tenant=tenant, expires=expiry)
            elif route in LIVE_ASSETS or route in ("/api/live", "/api/live-history"):
                stream = self.server.live
                if not accessible_stream(db, user, stream):
                    raise PermissionError
                if route in LIVE_ASSETS:
                    if route == "/activity":
                        audit(db, tenant, actor, "opened live activity", stream.endpoint)
                        db.commit()
                    file, kind = LIVE_ASSETS[route]
                    return self.reply(200, (STATIC / "activity" / file).read_bytes(), kind)
                if route == "/api/live-history":
                    if stream.history is None:
                        raise PermissionError
                    result = stream.history.page(params.get("before", [None])[0])
                    audit(db, tenant, actor, "read activity history", stream.endpoint)
                else:
                    result = stream.snapshot(params.get("cursor", [None])[0])
            elif user["role"] == "support":
                raise PermissionError
            elif route == "/api/record" and user["role"] != "viewer":
                key = text(params["id"][0])
                row = db.execute(
                    "SELECT body,hash FROM records WHERE tenant=? AND id=?", (tenant, key)
                ).fetchone()
                if not row or digest(row["body"]) != row["hash"]:
                    raise PermissionError
                result = {"evidence": parse(row["body"]), "sha256": row["hash"]}
                audit(db, tenant, actor, "opened evidence", key)
            elif route == "/api/rollout" and user["role"] == "admin":
                db.execute("BEGIN IMMEDIATE")
                fleet.advance(db, tenant)
                result = fleet.report(db, tenant)
            elif route == "/api/policies":
                result = rows(
                    db,
                    "SELECT p.*,r.endpoint,r.revision,r.expires,r.staged FROM policies p LEFT JOIN releases r ON p.tenant=r.tenant AND p.id=r.policy WHERE p.tenant=? ORDER BY p.created DESC",
                    tenant,
                )
            elif route == "/api/audit" and user["role"] == "admin":
                result = rows(
                    db,
                    "SELECT * FROM audit WHERE tenant=? ORDER BY seq DESC LIMIT 50 OFFSET ?",
                    tenant,
                    page * 50,
                )
            elif route == "/api/users" and user["role"] == "admin":
                result = rows(
                    db,
                    "SELECT i.name,i.role,i.enabled,s.expires FROM identities i LEFT JOIN support s ON i.pin=s.pin WHERE i.tenant=? ORDER BY i.name",
                    tenant,
                )
            elif route == "/api/export" and user["role"] == "admin":
                result = rows(
                    db,
                    """SELECT id,endpoint,created,kind,title,priority,status,owner,hash
                          FROM records WHERE tenant=? ORDER BY rowid LIMIT 1000 OFFSET ?""",
                    tenant,
                    page * 1000,
                )
                audit(db, tenant, actor, "exported metadata", str(page))
            else:
                raise PermissionError
        db.commit()
        self.reply(200, result)

    def do_GET(self):
        try:
            with closing(connect(self.server.directory)) as db:
                self.handle_api(db)
        except PermissionError:
            self.reply(403, {})
        except (
            KeyError,
            TypeError,
            ValueError,
            IndexError,
            RecursionError,
            OverflowError,
            AttributeError,
        ):
            self.reply(400, {})
        except (sqlite3.Error, OSError):
            self.reply(503, {})

    do_POST = do_GET


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", required=True, type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("--standby", action="store_true")
    serve.add_argument("--oidc", type=Path)
    serve.add_argument("--review-history", type=Path)
    serve.add_argument("--history-key", type=Path)
    serve.add_argument("--tenant")
    serve.add_argument("--endpoint")
    bind = commands.add_parser("bind-sso")
    bind.add_argument("--cert", type=Path, required=True)
    bind.add_argument("--tenant", required=True)
    bind.add_argument("--issuer", required=True)
    bind.add_argument("--subject", required=True)
    serve.add_argument("--port", type=int, default=9443)
    for flag in ("cert", "key", "ca"):
        serve.add_argument("--" + flag, required=True)
    add = commands.add_parser("enroll")
    add.add_argument(
        "--role", required=True, choices=("viewer", "analyst", "admin", "relay", "archive", "support")
    )
    add.add_argument("--name", required=True)
    add.add_argument("--cert", type=Path, required=True)
    disable = commands.add_parser("revoke")
    disable.add_argument("--tenant", required=True)
    disable.add_argument("--cert", type=Path, required=True)
    replace = commands.add_parser("rotate")
    replace.add_argument("--tenant", required=True)
    replace.add_argument("--cert", type=Path, required=True)
    replace.add_argument("--replacement", type=Path, required=True)
    offboard = commands.add_parser("decommission")
    for arg in ("tenant", "endpoint", "reason"):
        offboard.add_argument("--" + arg, required=True)
    snapshot = commands.add_parser("backup")
    snapshot.add_argument("file", type=Path)
    snapshot.add_argument("--tenant")
    retire = commands.add_parser("disposition")
    retire.add_argument("--tenant", required=True)
    retire.add_argument("--event", required=True)
    retire.add_argument("--reason", required=True)
    retire.add_argument("--before", type=int)
    retire.add_argument("operation", choices=("hold", "release", "retire"))
    case = commands.add_parser("import-case")
    case.add_argument("file", type=Path)
    for sub in (add, case):
        sub.add_argument("--tenant", required=True)
        sub.add_argument("--endpoint", required=sub is case)
    args = parser.parse_args()
    with closing(connect(args.state)) as db:
        db.executescript(SCHEMA)
        if args.command == "bind-sso":
            from .federation import https

            https(args.issuer)
            pin = digest(ssl.PEM_cert_to_DER_cert(args.cert.read_text()))
            changed = db.execute(
                """INSERT INTO federation SELECT pin,?,? FROM identities
                  WHERE tenant=? AND pin=? AND enabled=1 AND role NOT IN ('relay','archive')""",
                (args.issuer, text(args.subject, 255), args.tenant, pin),
            )
            if changed.rowcount != 1:
                raise ValueError("expected an active operator certificate")
            db.execute("UPDATE identities SET salt=NULL,verifier=NULL WHERE pin=?", (pin,))
            audit(db, args.tenant, "local operator", "required SSO", pin)
        if args.command == "decommission":
            fleet.decommission(db, args.tenant, args.endpoint, args.reason)
        if args.command == "backup":
            backup(db, args.file, args.tenant)
            if args.tenant:
                audit(db, args.tenant, "local operator", "tenant backup", "isolated recovery")
            else:
                for row in db.execute("SELECT DISTINCT tenant FROM identities").fetchall():
                    audit(db, row[0], "local operator", "installation backup", "all tenants")
        if args.command == "disposition":
            disposition(db, args.tenant, args.event, args.operation, args.reason, args.before)
        if args.command == "rotate":
            rotate(
                db,
                args.tenant,
                digest(ssl.PEM_cert_to_DER_cert(args.cert.read_text())),
                digest(ssl.PEM_cert_to_DER_cert(args.replacement.read_text())),
            )
        if args.command == "revoke":
            revoke(db, args.tenant, digest(ssl.PEM_cert_to_DER_cert(args.cert.read_text())))
        if args.command == "enroll":
            pin = digest(ssl.PEM_cert_to_DER_cert(args.cert.read_text()))
            secret = None
            if args.role not in ("relay", "archive"):
                secret = getpass.getpass("Operator passphrase: ")
                if secret != getpass.getpass("Confirm passphrase: "):
                    raise ValueError("passphrases differ")
            enroll(db, args.tenant, args.name, args.role, pin, args.endpoint, secret)
        if args.command == "import-case":
            with args.file.open("rb") as f:
                raw = f.read(8 * 1024 * 1024 + 1)
            if len(raw) > 8 * 1024 * 1024:
                raise ValueError("case too large")
            import_case(db, args.tenant, args.endpoint, raw)
        db.commit()
    if args.command == "serve":
        provider = Provider(parse(args.oidc.read_bytes())) if args.oidc else None
        with (args.state / "leader.lock").open("a") as leader:
            fcntl.flock(leader, fcntl.LOCK_EX | (0 if args.standby else fcntl.LOCK_NB))
            with Server(args.state, args.port, args.cert, args.key, args.ca, provider) as server:
                options = (args.review_history, args.history_key, args.tenant, args.endpoint)
                if not any(options):
                    server.serve_forever()
                    return
                if not all(options):
                    parser.error("history review requires directory, key, tenant and endpoint")
                from tools.live_view.history import History
                from tools.live_view.stream import Stream

                with closing(History(*options, review=True)) as saved:
                    server.live = Stream(args.tenant, args.endpoint, 0)
                    server.live.history = saved
                    server.live.finish("History only")
                    server.serve_forever()


if __name__ == "__main__":
    main()
