"""Disposable release campaigns using the real signed Linux lab installer."""

import base64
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
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from layer3_snapshot import ROOT, certificate

sys.path.insert(0, str(ROOT))
from console import fleet
from console.server import Server
from console.store import SCHEMA, connect, digest, enroll, parse, wire
from tools.task_journal import Relay


def uid():
    return str(uuid.uuid4())


@contextmanager
def lab(d):
    tls, key = certificate(d, "web", "subjectAltName=IP:127.0.0.1")
    tenant, other = uid(), uid()
    identities = {}
    secret = secrets.token_hex(20)
    certs = d / "clients.pem"
    with closing(connect(d)) as db, db, certs.open("wb") as trust:
        db.executescript(SCHEMA)
        for name, role, scope in (
            ("admin", "admin", tenant),
            ("analyst", "analyst", tenant),
            ("other", "admin", other),
            ("first", "relay", tenant),
            ("second", "relay", tenant),
            ("foreign", "relay", other),
        ):
            cert, private = certificate(d, name, "extendedKeyUsage=clientAuth")
            trust.write(cert.read_bytes())
            endpoint = uid() if role == "relay" else None
            pin = digest(ssl.PEM_cert_to_DER_cert(cert.read_text()))
            enroll(db, scope, name, role, pin, endpoint, secret)
            identities[name] = SimpleNamespace(
                tenant=scope,
                endpoint=endpoint,
                cert=cert,
                key=private,
                ca=tls,
                host="127.0.0.1",
                cookie="",
            )
    with Server(d, 0, tls, key, certs) as server:
        for item in identities.values():
            item.port = server.server_port
            item.ctx = ssl.create_default_context(cafile=tls)
            item.ctx.load_cert_chain(item.cert, item.key)
            item.relay = Relay(item.host, item.port, tls, item.cert, item.key)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:

            def api(name, route, body=None, status=200):
                client = identities[name]
                with closing(
                    http.client.HTTPSConnection(client.host, client.port, context=client.ctx, timeout=6)
                ) as conn:
                    conn.request(
                        "GET" if body is None else "POST",
                        route,
                        None if body is None else wire(body),
                        {
                            "Cookie": client.cookie,
                            "Origin": "https://" + server.host,
                            "X-Watchpost": "1",
                            "Content-Type": "application/json",
                        },
                    )
                    result = conn.getresponse()
                    assert result.status == status, (route, status, result.status)
                    if result.getheader("Set-Cookie"):
                        client.cookie = result.getheader("Set-Cookie").split(";")[0]
                    return parse(result.read())

            for name in ("admin", "analyst", "other"):
                api(name, "/api/login", {"password": secret})
            identities["admin"].secret = secret
            yield identities, api, server
        finally:
            server.shutdown()
            thread.join()


def heartbeat(client, session=None, failures=0):
    sample = {
        "state": "running",
        "session_id": session or uid(),
        "sampled_at": datetime.now(UTC).isoformat(),
        "kernel": {"reservation_failures": failures, "discarded": 0},
        "counts": {"invalid": 0, "processing_failures": 0, "write_failures": 0, "written": 1},
    }
    client.relay.heartbeat(client.tenant, client.endpoint, sample)
    return sample["session_id"]


def signed(d):
    def encode(value):
        return json.dumps(value, separators=(",", ":")).encode()

    def b64(raw):
        return base64.b64encode(raw).decode()

    def document(signer, domain, values):
        payload = encode({"audience": "linux/amd64/lab", **values})
        sig = signer.sign(b"HELIOS lab " + domain + b" v1\x00" + payload)
        return encode({"payload": b64(payload), "signature": b64(sig)})

    admin, release, rollback = [Ed25519PrivateKey.generate() for _ in range(3)]
    (d / "root.pub").write_bytes(admin.public_key().public_bytes_raw())
    entries = []
    now = int(time.time())
    for i, name in enumerate(("one", "two"), 1):
        bundle = d / name
        bundle.mkdir()
        hashes = {}
        for artifact in ("helios-agent", "helios-labspool"):
            source = "fleet-upgrade-agent" if artifact == "helios-agent" and i == 2 else artifact
            data = (ROOT / "build" / source).read_bytes()
            (bundle / artifact).write_bytes(data)
            hashes[artifact] = digest(data)
        raw = document(
            release,
            b"release",
            {"release": name, "sequence": i, "expires": now + 1800, "sha256": hashes},
        )
        (bundle / "release.json").write_bytes(raw)
        entries.append(
            {
                "release": name,
                "sequence": i,
                "manifest_sha256": digest(raw),
                "signer": b64(release.public_key().public_bytes_raw()),
            }
        )
    assert digest((d / "one" / "helios-agent").read_bytes()) != digest(
        (d / "two" / "helios-agent").read_bytes()
    )
    (d / "catalogue").write_bytes(
        document(
            admin,
            b"release catalogue",
            {
                "revision": 3,
                "not_before": now - 5,
                "expires": now + 1800,
                "rollback_key": b64(rollback.public_key().public_bytes_raw()),
                "entries": entries,
            },
        )
    )
    (d / "ticket").write_bytes(
        document(
            rollback, b"rollback", {"from": "two", "to": "one", "sequence": 3, "expires": now + 900}
        )
    )


def check_browser(admin):
    from playwright.sync_api import expect, sync_playwright

    origin = f"https://127.0.0.1:{admin.port}"
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(
                ignore_https_errors=True,
                client_certificates=[
                    {"origin": origin, "certPath": str(admin.cert), "keyPath": str(admin.key)}
                ],
            )
            page.set_default_timeout(8000)
            page.goto(origin)
            page.locator("#signin input").fill(admin.secret)
            page.locator("#signin button").click()
            page.locator("nav button").filter(has_text="Rollouts").click()
            expect(page.locator("#table tbody tr")).to_have_count(2)
            for action in ("Pause", "Resume"):
                page.get_by_placeholder("Ticket or reason for change").fill("browser test")
                page.get_by_text(action + " rollout").click()
                expect(page.locator("#extra h2")).to_contain_text(
                    "Paused" if action == "Pause" else "Running"
                )
            page.set_viewport_size({"width": 390, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            print("PASS browser canary review, pause, resume and mobile width")
        finally:
            browser.close()


def run(d):
    signed(d)
    with lab(d) as (clients, api, _):
        first, second = clients["first"], clients["second"]
        tenant = first.tenant
        for client in (first, second):
            client.root = d / client.endpoint
            client.root.mkdir()
            client.installer = ROOT / "build" / "helios-labrelease"
            client.floor = 3
            client.catalogue = d / "catalogue"
            client.public_key = d / "root.pub"
            client.ticket = d / "ticket"

        def campaign(sequence):
            release = "two" if sequence == 2 else "one"
            for client in (first, second):
                client.bundle = d / release
            path = d / "plan.json"
            path.write_bytes(
                wire(
                    {
                        "version": "WP-FLEET-1",
                        "tenant": tenant,
                        "release": release,
                        "sequence": sequence,
                        "operation": "rollback" if sequence == 3 else "install",
                        "manifest": fleet.checksum(first.bundle / "release.json"),
                        "catalogue": fleet.checksum(d / "catalogue"),
                        "ticket": fleet.checksum(d / "ticket") if sequence == 3 else None,
                        "expires": int(time.time()) + 900,
                        "timeout": 300,
                        "targets": [first.endpoint, second.endpoint],
                        "batch": 2,
                    }
                )
            )
            plan, checksum = fleet.read_plan(path)
            scope = "WP-FLEET-1 " + checksum
            api("analyst", "/api/propose", {"title": "Test release", "scope": scope})
            policy = next(p for p in api("admin", "/api/policies") if p["scope"] == scope)
            with closing(connect(d)) as db:
                try:
                    fleet.schedule(db, plan, checksum)
                except PermissionError:
                    db.rollback()
                else:
                    raise AssertionError("unapproved release")
            api("admin", "/api/review", {"id": policy["id"], "decision": "Approved"})
            subprocess.run(
                [sys.executable, "-B", "-m", "console.fleet", "--plan", path, "schedule", "--state", d],
                cwd=ROOT,
                check=True,
            )
            return plan, checksum

        def view():
            return api("admin", "/api/rollout")

        def control(action):
            current = view()
            api(
                "admin",
                "/api/rollout",
                {
                    "plan": current["plan"],
                    "wave": current["wave"],
                    "revision": current["revision"],
                    "action": action,
                    "reason": "lab recovery",
                },
            )

        for sequence in (1, 2, 3):
            plan, checksum = campaign(sequence)
            assert api("other", "/api/rollout") == {} and api("foreign", "/v1/rollout") == {}
            api("analyst", "/api/rollout", status=403)
            api("analyst", "/api/rollout", {}, 403)
            api("second", "/v1/rollout", {"plan": checksum, "result": "Verified"}, 400)
            assert fleet.poll(second, plan, checksum) == "idle"
            baseline = heartbeat(first)
            if sequence == 1:
                state = view()
                control("pause")
                api(
                    "admin",
                    "/api/rollout",
                    {
                        "plan": checksum,
                        "action": "resume",
                        "wave": 0,
                        "revision": state["revision"],
                        "reason": "stale",
                    },
                    400,
                )
                assert fleet.poll(first, plan, checksum) == "idle"
                control("resume")
                # Simulate interruption after local activation but before posting a receipt.
                fleet.apply_local(first, plan)
            if sequence == 2:
                bad = first.bundle / "helios-agent"
                bad.write_bytes(b"corrupt")
                try:
                    fleet.poll(first, plan, checksum)
                except subprocess.CalledProcessError:
                    pass
                else:
                    raise AssertionError("accepted altered artifact")
                assert view()["status"] == "Paused" and fleet.poll(second, plan, checksum) == "idle"
                assert parse((first.root / "state.json").read_bytes())["active"] == "one"
                bad.write_bytes((ROOT / "build" / "fleet-upgrade-agent").read_bytes())
                control("resume")
            assert fleet.poll(first, plan, checksum) == "verified"
            heartbeat(first, baseline)
            assert fleet.poll(second, plan, checksum) == "idle"
            if sequence == 1:
                heartbeat(first, failures=1)
                assert view()["status"] == "Paused"
                control("resume")
            heartbeat(first)
            assert view()["wave"] == 1
            assert fleet.poll(second, plan, checksum) == "verified"
            heartbeat(second)
            assert view()["status"] == "Completed"
            for item in (first, second):
                result = parse((item.root / "state.json").read_bytes())
                assert result["active"] == plan["release"] and result["high_water"] == sequence
            print("PASS release", sequence, plan["operation"], plan["release"], "on two isolated roots")
        plan, checksum = campaign(4)
        if "--browser" in sys.argv:
            check_browser(clients["admin"])
            api("admin", "/api/login", {"password": clients["admin"].secret})
        with closing(connect(d)) as db, db:
            db.execute("UPDATE campaigns SET opened=opened-301")
        assert view()["status"] == "Paused"
        control("cancel")
        assert view()["status"] == "Cancelled" and fleet.poll(first, plan, checksum) == "idle"
        with closing(connect(d)) as db, db:
            fleet.decommission(db, tenant, first.endpoint, "replacement")
        api("first", "/v1/rollout", status=403)
        assert api("second", "/v1/rollout") == {}
        inventory = api("admin", "/api/dashboard")["endpoints"]
        assert [e["id"] for e in inventory if e["retired"]] == [first.endpoint]
        with closing(connect(d)) as db:
            try:
                enroll(db, tenant, "replacement", "relay", secrets.token_hex(32), first.endpoint)
            except ValueError:
                pass
            else:
                raise AssertionError("retired identity reused")
        print("PASS retired endpoint denial with retained inventory and peer access")
        with closing(connect(d)) as db:
            assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert not db.execute("PRAGMA foreign_key_check").fetchall()
        print(
            "PASS approval, canary isolation, corrupt upgrade pause, lost receipt, session, health and rollback checks"
        )


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        run(Path(directory))
