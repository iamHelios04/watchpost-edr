"""Exercise OIDC, distribution, independent audit collection and HEC on loopback."""

import base64
import hashlib
import http.client
import json
import os
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from layer3_snapshot import BINARY, ROOT, certificate, example_events

sys.path.insert(0, str(ROOT))
from console.archive import Archive
from console.distribution import publish, pull, stage
from console.federation import Provider
from console.server import Server
from console.store import SCHEMA, connect, digest, enroll, wire
from tools.task_journal import Journal, Relay


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/keys":
            self.server.requests += 1
            self.send_response(200)
            self.end_headers()
            self.wfile.write(wire({"keys": self.server.jwks}))
            return
        assert url.path == "/authorize"
        self.server.auth = parse_qs(url.query)
        redirect = self.server.auth["redirect_uri"][0]
        assert redirect == self.server.callback
        self.send_response(303)
        self.send_header("Location", redirect + "?code=fixture&state=" + self.server.auth["state"][0])
        self.end_headers()

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/token":
            fields = parse_qs(raw.decode())
            auth = self.server.auth
            challenge = (
                base64.urlsafe_b64encode(hashlib.sha256(fields["code_verifier"][0].encode()).digest())
                .rstrip(b"=")
                .decode()
            )
            assert challenge == auth["code_challenge"][0]
            assert (
                fields["redirect_uri"] == auth["redirect_uri"]
                and fields["client_id"] == auth["client_id"]
            )
            now = int(time.time())
            claims = {
                "iss": self.server.issuer,
                "sub": "operator42",
                "acr": "urn:test:strong",
                "aud": "watchpost",
                "iat": now,
                "exp": now + 300,
                "nonce": auth["nonce"][0],
            }
            claims.update(self.server.override)
            result = {
                "id_token": jwt.encode(
                    claims, self.server.signer, algorithm="RS256", headers={"kid": self.server.kid}
                )
            }
        else:
            assert self.headers["Authorization"] == "Splunk " + self.server.token
            channel = self.headers["X-Splunk-Request-Channel"]
            if self.path == "/services/collector/event":
                event = json.loads(raw)["event"]
                assert event["tenant"] == self.server.tenant and "body" not in event
                self.server.received[channel] = event
                result = {"code": 0, "ackId": 1}
            else:
                assert self.path == "/services/collector/ack" and channel in self.server.received
                assert json.loads(raw) == {"acks": [1]}
                result = {"acks": {"1": self.server.ready}}
        self.send_response(200)
        self.end_headers()
        self.wfile.write(wire(result))


def denied(operation):
    try:
        operation()
    except (PermissionError, ValueError):
        return
    raise AssertionError("unauthorized operation accepted")


def run(d):
    tenant, endpoint, foreign = [str(uuid.uuid4()) for _ in range(3)]
    leaf, key = certificate(d, "server", "subjectAltName=IP:127.0.0.1")
    clients = {
        name: certificate(d, name, "extendedKeyUsage=clientAuth")
        for name in ("admin", "relay", "archive", "successor")
    }
    ca = d / "clients.pem"
    ca.write_bytes(b"".join(c.read_bytes() for c, _ in clients.values()))

    def cli(module, *args):
        return subprocess.check_output([sys.executable, "-B", "-m", module, *args], cwd=ROOT)

    with closing(connect(d)) as db, db:
        db.executescript(SCHEMA)
        for role, (cert, _) in clients.items():
            if role == "successor":
                continue
            pin = digest(ssl.PEM_cert_to_DER_cert(cert.read_text()))
            enroll(
                db,
                tenant,
                role,
                role,
                pin,
                endpoint if role == "relay" else None,
                secrets.token_hex(20),
            )
        db.execute(
            "INSERT INTO audit(tenant,actor,subject,action,at) VALUES(?,?,?,?,?)",
            (foreign, "foreign", "restricted", "private", 1),
        )
    with HTTPServer(("127.0.0.1", 0), Fixture) as fixture:
        fixture.kid = "key-one"
        fixture.requests = 0
        fixture.tenant = tenant
        fixture.ready = False
        fixture.received = {}
        fixture.token = secrets.token_hex(24)
        fixture.issuer = f"https://127.0.0.1:{fixture.server_port}"
        fixture.signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(leaf, key)
        fixture.socket = tls.wrap_socket(fixture.socket, server_side=True)
        thread = threading.Thread(target=fixture.serve_forever, daemon=True)
        thread.start()
        try:
            cli(
                "console.server",
                "--state",
                d,
                "bind-sso",
                "--tenant",
                tenant,
                "--cert",
                clients["admin"][0],
                "--issuer",
                fixture.issuer,
                "--subject",
                "operator42",
            )
            public = fixture.signer.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            provider = Provider(
                {
                    "issuer": fixture.issuer,
                    "client_id": "watchpost",
                    "ca": str(leaf),
                    "authorization_endpoint": fixture.issuer + "/authorize",
                    "token_endpoint": fixture.issuer + "/token",
                    "public_key": public.decode(),
                }
            )
            with Server(d, 0, leaf, key, ca, provider) as host:
                runner = threading.Thread(target=host.serve_forever, daemon=True)
                runner.start()
                try:
                    exercise(host, fixture, d, tenant, endpoint, clients, leaf, cli)
                finally:
                    host.shutdown()
                    runner.join()
        finally:
            fixture.shutdown()
            thread.join()


def run_consumer(d, args, signers, now):
    """Feed the real Go reader a complete synthetic lifetime using only staged trust."""
    launch, connect_event = example_events()
    for event in (launch, connect_event):
        event["host"]["endpoint_id"] = args.endpoint
    birth = json.loads(wire(launch))
    birth.update(
        action="create",
        type="process.create",
        source="linux.sched.sched_process_fork",
        event_id=str(uuid.uuid4()),
    )
    del birth["process"]["exec_filename"]
    birth["field_status"]["process.exec_filename"] = "redacted"
    exit_event = json.loads(wire(birth))
    exit_event.update(
        action="exit",
        type="process.exit",
        source="linux.taskstats_exit",
        outcome="observed",
        event_id=str(uuid.uuid4()),
    )
    del exit_event["field_status"]["process.parent_entity_id"]
    lines = []
    for i, event in enumerate((birth, launch, connect_event, exit_event)):
        event["time"]["monotonic_ns"] = str(100 + i)
        lines.append(wire(event) + b"\n")

    def sign(role, doc):
        data = json.dumps(doc, separators=(",", ":")).encode()
        (d / role).write_bytes(data)
        (d / (role + ".sig")).write_bytes(signers[role].sign(data))
        return digest(data)

    approval = sign(
        "approval",
        {
            "version": "WP-APPROVAL-1",
            "tenant_id": args.tenant,
            "endpoint_id": args.endpoint,
            "session_id": launch["session_id"],
            "task_id": str(uuid.uuid4()),
            "valid_from": now - 1,
            "valid_until": now + 300,
            "allowed_file_access": [],
            "allowed_connect_peers": [],
        },
    )
    sign(
        "runtime",
        {
            "version": "WP-START-1",
            "approval_sha256": approval,
            "pid": launch["process"]["pid"],
            "start_ns": "99",
            "end_ns": "0",
            "started_unix": now,
            "finished_unix": 0,
        },
    )
    audit = d / "audit"
    audit.mkdir()
    flags = [
        BINARY,
        "-task-live",
        "-task-tenant",
        args.tenant,
        "-endpoint-id",
        args.endpoint,
        "-task-root",
        args.root,
        "-task-min-revision",
        "3",
        "-task-trust",
        args.stage / "current" / "bundle",
        "-task-approval",
        d / "approval",
        "-task-approval-signature",
        d / "approval.sig",
        "-task-declaration",
        d / "runtime",
        "-task-signature",
        d / "runtime.sig",
        "-investigation-audit",
        audit,
    ]
    signals = [
        json.loads(line)
        for line in subprocess.check_output(flags, input=b"".join(lines), timeout=10).splitlines()
    ]
    assert len(signals) == 4 and signals[2]["scope_verdict"] == "outside_declared_scope"
    journal = d / "journal"
    journal.mkdir()
    relay = Relay(args.host, args.port, args.ca, args.cert, args.key)
    with closing(Journal(journal, secrets.token_bytes(32), args.tenant, args.endpoint)) as store:
        for signal in signals:
            store.append(signal)
        assert store.drain(relay) == 4 and store.drain(relay) == 0


def exercise(host, fixture, d, tenant, endpoint, clients, leaf, cli):
    context = ssl.create_default_context(cafile=leaf)
    context.load_cert_chain(*clients["admin"])
    cookie = ""

    def api(path, body=None, status=200):
        nonlocal cookie
        with closing(
            http.client.HTTPSConnection(*host.server_address, context=context, timeout=5)
        ) as conn:
            conn.request(
                "GET" if body is None else "POST",
                path,
                None if body is None else wire(body),
                {
                    "Origin": "https://" + host.host,
                    "X-Watchpost": "1",
                    "Content-Type": "application/json",
                    "Cookie": cookie,
                },
            )
            response = conn.getresponse()
            assert response.status == status, (path.split("?")[0], response.status)
            if response.getheader("Set-Cookie"):
                cookie = response.getheader("Set-Cookie").split(";")[0]
            return json.loads(response.read() or b"{}")

    api("/api/login", {"password": "incorrect"}, 403)
    for override in (
        {"sub": "other"},
        {"aud": "other"},
        {"nonce": "wrong"},
        {"iss": "wrong"},
        {"exp": 1},
        {},
    ):
        url = api("/api/sso", {})["url"]
        fixture.auth = parse_qs(urlsplit(url).query)
        fixture.override = override
        callback = "/oidc/callback?code=fixture&state=" + fixture.auth["state"][0]
        api(callback, status=403 if override else 303)
        api(callback, status=403)
    assert api("/api/dashboard")["role"] == "admin"
    if "--browser" in sys.argv:
        from playwright.sync_api import expect, sync_playwright

        origin = "https://" + host.host
        fixture.callback = origin + "/oidc/callback"
        with sync_playwright() as pw:
            browser = pw.chromium.launch()
            try:
                cert, private = clients["admin"]
                page = browser.new_page(
                    ignore_https_errors=True,
                    client_certificates=[
                        {"origin": origin, "certPath": str(cert), "keyPath": str(private)}
                    ],
                )
                page.set_default_timeout(8000)
                page.goto(origin)
                page.get_by_text("Sign in with SSO").click()
                expect(page.locator("#title")).to_have_text("Overview", timeout=8000)
                page.locator("#logout").click()
                expect(page.locator("#signin")).to_be_visible()
            finally:
                browser.close()
        url = api("/api/sso", {})["url"]
        fixture.auth = parse_qs(urlsplit(url).query)
        api("/oidc/callback?code=fixture&state=" + fixture.auth["state"][0], status=303)
        print("PASS browser SSO redirect, return and logout")
    print(
        "PASS OIDC PKCE, certificate binding, invalid issuer, subject, audience, nonce, expiry, replay and password bypass denial"
    )

    def rotate(old, new):
        cli(
            "console.server",
            "--state",
            d,
            "rotate",
            "--tenant",
            tenant,
            "--cert",
            clients[old][0],
            "--replacement",
            clients[new][0],
        )

    rotate("admin", "successor")
    api("/api/dashboard", status=403)
    context.load_cert_chain(*clients["successor"])
    api("/api/dashboard", status=401)
    api("/api/login", {"password": "incorrect"}, 403)
    url = api("/api/sso", {})["url"]
    fixture.auth = parse_qs(urlsplit(url).query)
    api("/oidc/callback?code=fixture&state=" + fixture.auth["state"][0], status=303)
    assert api("/api/dashboard")["actor"] == "admin"
    with closing(connect(d)) as db:
        oldpin = digest(ssl.PEM_cert_to_DER_cert(clients["admin"][0].read_text()))
        denied(lambda: enroll(db, tenant, "reused", "archive", oldpin))
    print("PASS certificate rotation, old session and re-enrollment denial, preserved SSO binding")

    def exported():
        return {
            **json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(fixture.signer.public_key())),
            "kid": fixture.kid,
            "use": "sig",
            "alg": "RS256",
        }

    fixture.jwks = [exported()]
    host.provider = Provider(
        {
            "issuer": fixture.issuer,
            "client_id": "watchpost",
            "ca": str(leaf),
            "authorization_endpoint": fixture.issuer + "/authorize",
            "token_endpoint": fixture.issuer + "/token",
            "jwks_uri": fixture.issuer + "/keys",
            "required_acr": "urn:test:strong",
        }
    )

    def signin(status):
        fixture.auth = parse_qs(urlsplit(api("/api/sso", {})["url"]).query)
        assert fixture.auth["acr_values"] == ["urn:test:strong"]
        api("/oidc/callback?code=fixture&state=" + fixture.auth["state"][0], status=status)

    signin(303)
    fixture.override = {"acr": "urn:test:weak"}
    signin(403)
    fixture.override = {}
    old = fixture.signer
    fixture.signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    fixture.kid = "key-two"
    fixture.jwks = [exported()]
    signin(403)
    assert fixture.requests == 1
    host.provider.refresh_after = 0
    signin(303)
    assert fixture.requests == 2
    fixture.signer = old
    fixture.kid = "key-one"
    signin(403)
    host.provider.refresh_after = host.provider.valid_until = 0
    fixture.jwks = [exported(), exported()]
    signin(403)
    print(
        "PASS HTTPS issuer key rollover, refresh throttling, retired key, ambiguous key and insufficient authentication denial"
    )
    signing = ed25519.Ed25519PrivateKey.generate()
    root = signing.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    (d / "root.pem").write_bytes(root)
    now = int(time.time())
    signers = {role: ed25519.Ed25519PrivateKey.generate() for role in ("approval", "runtime")}
    registry = {
        "version": "WP-TRUST-1",
        "tenant_id": tenant,
        "endpoint_id": endpoint,
        "authorities": [
            {
                "public_key_hex": key.public_key()
                .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                .hex(),
                "role": role,
                "valid_from": now - 10,
                "valid_until": now + 600,
                "revoked": False,
            }
            for role, key in signers.items()
        ],
    }

    def bundle(rev):
        return json.dumps(
            {
                "version": "WP-BUNDLE-1",
                "revision": rev,
                "valid_from": now - 10,
                "valid_until": now + 600,
                "registry": registry,
            },
            separators=(",", ":"),
        ).encode()

    escaped = bundle(3).replace(b"WP-", rb"\u0057P-")
    denied(lambda: stage(d, escaped, signing.sign(escaped), root, tenant, endpoint, 1))
    raw = bundle(3)
    sig = signing.sign(raw)
    with closing(connect(d)) as db:
        denied(lambda: publish(db, tenant, endpoint, raw, sig, root))
        db.rollback()
        db.execute(
            "INSERT INTO policies VALUES(?,?,?,?,?,?,?,?)",
            (
                tenant,
                str(uuid.uuid4()),
                "Audit trust",
                "WP-BUNDLE-1 " + endpoint + " " + digest(raw),
                "reviewer",
                "",
                "Pending",
                now,
            ),
        )
        db.commit()
        entry = api("/api/policies")[0]
        api("/api/review", {"id": entry["id"], "decision": "Approved"})
        publish(db, tenant, endpoint, raw, sig, root)
        db.commit()
    target = d / "staged"
    target.mkdir()
    args = SimpleNamespace(
        stage=target,
        ca=leaf,
        cert=clients["relay"][0],
        key=clients["relay"][1],
        host="127.0.0.1",
        port=host.server_port,
        minimum=2,
        tenant=tenant,
        endpoint=endpoint,
        root=d / "root.pem",
    )
    pull(args)
    pull(args)
    assert (target / "current" / "bundle").read_bytes() == raw and api("/api/policies")[0]["staged"]
    denied(lambda: stage(target, bundle(2), signing.sign(bundle(2)), root, tenant, endpoint, 1))
    denied(lambda: stage(target, raw, sig, root, tenant, str(uuid.uuid4()), 1))
    denied(lambda: stage(target, raw + b" ", sig, root, tenant, endpoint, 1))
    print("PASS approval, mutual TLS staging, atomic retry, wrong endpoint, tamper and rollback denial")
    run_consumer(d, args, signers, now)
    assert api("/api/dashboard")["summary"]["high"] == 1
    print(
        "PASS Go trust consumption and synthetic process lifetime through journal, relay and high priority alert"
    )
    destination = d / "independent"
    destination.mkdir()
    mac = d / "mac"
    mac.write_bytes(secrets.token_bytes(32))
    token = d / "token"
    token.write_text(fixture.token)

    def archive(*options):
        return json.loads(
            cli(
                "console.archive",
                "--directory",
                destination,
                "--tenant",
                tenant,
                "--mac-key",
                mac,
                *options,
            )
        )

    collect = [
        "collect",
        "--ca",
        leaf,
        "--host",
        "127.0.0.1",
        "--port",
        str(host.server_port),
        "--cert",
        clients["archive"][0],
        "--key",
        clients["archive"][1],
    ]
    anchor = archive(*collect)
    assert anchor[0] > 0 and archive(*collect) == anchor
    hec = [
        "hec",
        "--host",
        "127.0.0.1",
        "--ca",
        leaf,
        "--port",
        str(fixture.server_port),
        "--token",
        token,
    ]
    malformed = Archive(destination, tenant, mac.read_bytes())
    with closing(malformed.db):
        denied(lambda: malformed.forward(lambda *_: {"code": False, "ackId": 0}, anchor))
        assert not malformed.db.execute("SELECT 1 FROM history WHERE ack IS NOT NULL").fetchone()
    assert archive(*hec) == 0 and len(fixture.received) == 1
    assert archive("status")["waiting"] == archive("status")["archived"]
    pending = Archive(destination, tenant, mac.read_bytes())
    with closing(pending.db):
        denied(lambda: pending.destination("wrong.example", 8443))
        pending.db.execute("UPDATE history SET ack=99 WHERE ack IS NOT NULL")
        denied(pending.verify)
        pending.db.rollback()
    fixture.ready = True
    assert archive(*hec) == len(fixture.received) > 1 and archive(*hec) == 0
    assert (
        sum(
            (event.get("metadata") or {}).get("priority") == "high"
            for event in fixture.received.values()
        )
        == 1
    )
    assert archive("status")["waiting"] == 0
    journal = Archive(destination, tenant, mac.read_bytes())
    with closing(journal.db):
        journal.db.execute("DELETE FROM history WHERE seq=?", (anchor[0],))
        denied(lambda: journal.verify(anchor))
        journal.db.execute("UPDATE history SET body=x'00'")
        denied(journal.verify)
    print(
        "PASS off-process scoped audit, HEC pending acknowledgment recovery, corruption and truncation detection"
    )


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as temp:
        run(Path(temp))
