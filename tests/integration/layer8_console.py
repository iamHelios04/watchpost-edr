"""Launch disposable mTLS console, relay real wire messages, and exercise browser controls."""

import argparse
import http.client
import json
import os
import secrets
import ssl
import sys
import tempfile
import threading
import uuid
from contextlib import closing
from pathlib import Path

from layer3_snapshot import ROOT, certificate
from layer6_case import run as case_fixture
from live_view import History, Stream, example

sys.path.insert(0, str(ROOT))
from console.server import Server, inventory
from console.store import (
    SCHEMA,
    backup,
    connect,
    digest,
    disposition,
    enroll,
    import_case,
    revoke,
    wire,
)
from tools.task_journal import Journal, Relay


def check_browser(origin, credentials, secret, screenshot, support, expect_stale, review):
    from playwright.sync_api import expect, sync_playwright

    cert, key = credentials
    with sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            page = browser.new_page(
                ignore_https_errors=True,
                client_certificates=[{"origin": origin, "certPath": str(cert), "keyPath": str(key)}],
            )
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.set_default_timeout(6000)
            page.goto(origin)
            page.locator("#signin input").fill(secret)
            page.locator("#signin button").click()
            expect(page.locator("#metrics .metric b")).to_have_text(["4", "4", "1", "6"])
            expect(page.locator("#chart-totals")).to_have_text("7 records · 4 flagged")
            if expect_stale:
                expect(
                    page.locator("#health-counts div").filter(has_text="Stale").locator("dd")
                ).to_have_text("1")
            page.get_by_text("Hourly counts in UTC").click()
            expect(page.locator("#hourly-table tbody tr")).to_have_count(24)
            for hours in (6, 12, 24):
                window = page.locator(f'#ranges button[value="{hours}"]')
                window.click()
                expect(window).to_have_attribute("aria-pressed", "true")
                expect(page.locator("#hourly-table tbody tr")).to_have_count(hours)
                expect(page.locator("#chart-totals")).to_have_text("7 records · 4 flagged")
            page.locator("#chart canvas").hover()
            expect(page.locator("#tip")).to_contain_text("UTC")
            page.get_by_text("Hourly counts in UTC").click()
            if screenshot:
                page.screenshot(path=str(screenshot), full_page=True)
            page.locator("nav button").filter(has_text="Investigations").click()
            expect(page.locator("#title")).to_have_text("Investigations")
            page.locator("#table button").first.click()
            expect(page.locator(".evidence-fields")).to_contain_text("Evidence SHA-256")
            page.locator("dialog summary").last.click()
            assert "event_id" in page.locator("dialog pre").last.text_content()
            page.locator("#close").click()
            page.locator("nav button").filter(has_text="AI governance").click()
            expect(page.locator("#title")).to_have_text("AI governance")
            page.locator("#search").fill("Outside task scope")
            expect(page.locator("#table tbody tr")).to_have_count(3)
            page.locator("#table select").first.select_option("Resolved")
            expect(page.locator("#table select").first).to_be_enabled()
            expect(page.locator("#table select").first).to_have_value("Resolved")
            page.set_viewport_size({"width": 390, "height": 844})
            page.locator("nav button").filter(has_text="Overview").click()
            expect(page.locator("#metrics .metric b")).to_have_text(["3", "3", "1", "6"])
            expect(page.locator("#chart-totals")).to_have_text("7 records · 4 flagged")
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            assert page.locator("#table").evaluate("el => el.scrollWidth <= el.clientWidth")
            page.locator("#metrics .metric").nth(2).click()
            expect(page.locator("#title")).to_have_text("Endpoints")
            for tab in ("Endpoints", "Operators", "Policies", "Audit log", "Exports", "Rollouts"):
                page.locator("nav button").filter(has_text=tab).click()
                expect(page.locator("#title")).to_have_text(tab)
            page.locator("nav button").filter(has_text="Operators").click()
            page.get_by_placeholder("Support ticket or reason").fill("test-4")
            page.get_by_text("Grant 30 minutes").click()
            page.get_by_text("End access").wait_for()
            helper = browser.new_page(
                ignore_https_errors=True,
                client_certificates=[
                    {"origin": origin, "certPath": str(support[0]), "keyPath": str(support[1])}
                ],
            )
            helper.set_default_timeout(6000)
            helper.on("pageerror", lambda error: errors.append(str(error)))
            helper.goto(origin)
            helper.locator("#signin input").fill(secret)
            helper.locator("#signin button").click()
            expect(helper.locator("#title")).to_have_text("Endpoints")
            expect(helper.locator("nav button")).to_have_count(1)
            page.get_by_placeholder("Support ticket or reason").fill("test-4 complete")
            page.get_by_text("End access").click()
            page.get_by_text("Grant 30 minutes").wait_for()
            helper.locator("#refresh").click()
            expect(helper.locator("#signin")).to_be_visible()
            helper.close()
            page.get_by_role("button", name="Live logs").click()
            expect(page.locator("#total")).to_have_text("9")
            expect(page.locator("#rows tr")).to_have_count(9)
            assert not page.locator("#rows img").count()
            page.get_by_role("button", name="Verified tests").click()
            expect(page.locator("#rows tr")).to_have_count(7)
            page.get_by_role("button", name="Executions").click()
            page.locator("#search").fill("/usr/bin/uname")
            expect(page.locator("#rows tr")).to_have_count(1)
            page.locator("#rows button").first.click()
            expect(page.locator("#evidence")).to_contain_text("/usr/bin/uname -r")
            expect(page.locator("#evidence")).to_contain_text("test-parent")
            page.locator("#search").fill("")
            if screenshot:
                page.set_viewport_size({"width": 1420, "height": 950})
                page.get_by_role("button", name="Verified tests").click()
                page.locator("#rows button").nth(1).click()
                page.screenshot(path=str(screenshot.with_name("activity.png")), full_page=True)
                page.set_viewport_size({"width": 390, "height": 844})
            page.get_by_role("button", name="Files").click()
            expect(page.locator("#evidence")).to_contain_text("70707")
            page.get_by_role("button", name="Network").click()
            expect(page.locator("#evidence")).to_contain_text("127.0.0.1")
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            page.get_by_role("button", name="History", exact=True).click()
            expect(page.locator("#rows tr")).to_have_count(9)
            page.locator("#search").fill("uname")
            expect(page.locator("#rows tr")).to_have_count(1)
            review()
            page.reload()
            expect(page.locator("h1")).to_have_text("Saved VM activity")
            expect(page.locator("#state")).to_have_text("History only")
            expect(page.locator("#rows tr")).to_have_count(9)
            expect(page.locator("nav button:visible")).to_have_count(1)
            expect(page.locator("#count")).to_have_text("—")
            page.locator("#back").click()
            page.locator("#logout").click()
            page.locator("#signin").wait_for()
            assert not errors, errors
            print("PASS browser sign-in, timeline, triage, mobile width, admin navigation and sign-out")
        finally:
            browser.close()


def recovery_checks(d, tenant, other):
    from cryptography.exceptions import InvalidTag

    from console.recovery import restore, seal

    archive = d / "tenant.sealed"
    empty = d / "empty"
    empty.mkdir()
    key = secrets.token_bytes(32)
    seal(d, tenant, key, archive, 10)
    raw = archive.read_bytes()
    assert b"SQLite format 3" not in raw
    for scope, secret, minimum, data in (
        (other, key, 10, raw),
        (tenant, key, 11, raw),
        (tenant, secrets.token_bytes(32), 10, raw),
        (tenant, key, 10, raw[:-1]),
        (tenant, key, 10, raw[:100] + bytes([raw[100] ^ 1]) + raw[101:]),
    ):
        bad = d / "bad.sealed"
        bad.write_bytes(data)
        try:
            restore(empty, scope, secret, bad, minimum, 300)
        except (ValueError, InvalidTag):
            assert not list(empty.iterdir())
        else:
            raise AssertionError("invalid recovery accepted")
    assert restore(empty, tenant, key, archive, 10, 300) == 7
    try:
        restore(empty, tenant, key, archive, 10, 300)
    except ValueError:
        pass
    else:
        raise AssertionError("existing state replaced")
    with closing(connect(empty)) as db:
        assert db.execute("SELECT count(*) FROM records WHERE tenant=?", (tenant,)).fetchone()[0] == 7
        assert not db.execute("SELECT 1 FROM identities").fetchone()
    print(
        "PASS encrypted tenant recovery, tamper, wrong key, stale generation, foreign scope and overwrite denial"
    )


def health_status_checks(d, tenant, endpoint):
    now = 1770000000.0
    with closing(connect(d)) as db:
        db.execute("BEGIN")

        def set_sample(age, failures):
            db.execute(
                "UPDATE health SET sampled=?,failures=? WHERE tenant=? AND endpoint=?",
                (round((now - age) * 1_000_000), failures, tenant, endpoint),
            )
            return inventory(db, tenant, now)[0]["health_status"]

        assert set_sample(90, 0) == "Recent"
        assert set_sample(90.01, 0) == "Stale"
        assert set_sample(0, 1) == "Recent with failures"
        assert set_sample(-0.01, 0) == "Clock ahead"
        db.execute("DELETE FROM health WHERE tenant=? AND endpoint=?", (tenant, endpoint))
        item = inventory(db, tenant, now)[0]
        assert item["health_status"] == "No sample"
        assert item["failures"] is None and item["written"] is None
        db.execute("INSERT INTO decommissioned VALUES(?,?,?)", (tenant, endpoint, int(now)))
        assert inventory(db, tenant, now)[0]["health_status"] == "Retired"
        db.rollback()


def run(d, browser, screenshot, heartbeat):
    source = d / "cases"
    source.mkdir()
    case = case_fixture(source)
    tenant = case["snapshot"]["tenant_id"]
    endpoint = case["snapshot"]["endpoint_id"]
    other = str(uuid.uuid4())
    secret = secrets.token_hex(18)
    server, skey = certificate(d, "web", "subjectAltName=IP:127.0.0.1")
    roles = {
        "Mira": "admin",
        "Kai": "analyst",
        "Lee": "viewer",
        "Outside": "admin",
        "Support": "support",
        "linux-lab-01": "relay",
    }
    clients = {name: certificate(d, name, "extendedKeyUsage=clientAuth") for name in roles}
    ca = d / "clients.pem"
    ca.write_bytes(b"".join(cert.read_bytes() for cert, _ in clients.values()))
    with closing(connect(d)) as db:
        db.executescript(SCHEMA)
        for name, role in roles.items():
            pin = digest(ssl.PEM_cert_to_DER_cert(clients[name][0].read_text()))
            enroll(
                db,
                other if name == "Outside" else tenant,
                name,
                role,
                pin,
                endpoint if role == "relay" else None,
                secret,
            )
        import_case(db, tenant, endpoint, wire(case))
        try:
            import_case(db, other, endpoint, wire(case))
        except ValueError:
            pass
        else:
            raise AssertionError("cross-tenant case accepted")
        db.commit()
    with Server(d, 0, server, skey, ca) as host:
        origin = "https://" + host.host
        thread = threading.Thread(target=host.serve_forever, daemon=True)
        thread.start()
        cookies = {}

        def api(name, path, body=None, code=200, site=origin):
            context = ssl.create_default_context(cafile=str(server))
            context.load_cert_chain(*clients[name])
            con = http.client.HTTPSConnection(*host.server_address, context=context, timeout=5)
            try:
                con.request(
                    "GET" if body is None else "POST",
                    "/api/" + path,
                    None if body is None else wire(body),
                    {
                        "Origin": site,
                        "Content-Type": "application/json",
                        "X-Watchpost": "1",
                        "Cookie": cookies.get(name, ""),
                    },
                )
                response = con.getresponse()
                assert response.status == code, (name, path, response.status)
                if response.getheader("Set-Cookie"):
                    cookies[name] = response.getheader("Set-Cookie").split(";")[0]
                return json.loads(response.read())
            finally:
                con.close()

        try:
            relay = Relay(*host.server_address, server, *clients["linux-lab-01"])
            if heartbeat:
                sample = json.loads(heartbeat.read_bytes())
            else:
                sample = {
                    "state": "running",
                    "session_id": str(uuid.uuid4()),
                    "sampled_at": "2026-01-01T00:00:00Z",
                    "kernel": {"reservation_failures": 0, "discarded": 0},
                    "counts": {
                        "invalid": 0,
                        "processing_failures": 0,
                        "write_failures": 0,
                        "written": 25,
                    },
                }
            assert relay.heartbeat(tenant, endpoint, sample) == relay.heartbeat(
                tenant, endpoint, sample
            )
            try:
                relay.heartbeat(tenant, endpoint, dict(sample, sampled_at="2020-01-01T00:00:00Z"))
            except ConnectionError:
                pass
            else:
                raise AssertionError("stale health accepted")
            health_status_checks(d, tenant, endpoint)
            directory = d / "journal"
            directory.mkdir()
            journal = Journal(directory, secrets.token_bytes(32), tenant, endpoint)
            task = str(uuid.uuid4())
            session = str(uuid.uuid4())
            for index in range(6):
                event = {
                    "version": "WP-LIVE-1",
                    "tenant_id": tenant,
                    "endpoint_id": endpoint,
                    "root_task_id": task,
                    "session_id": session,
                    "event_id": str(uuid.uuid4()),
                    "event_type": [
                        "process.exec",
                        "file.read",
                        "file.write",
                        "network.connect",
                        "file.open",
                        "file.write",
                    ][index],
                    "scope_verdict": "outside_declared_scope"
                    if index in (2, 3, 5)
                    else "within_declared_scope",
                }
                key = journal.append(event)
            assert journal.drain(relay) == 6
            journal.close()
            assert relay(key, wire(event)) == (key, digest(wire(event)))
            for wrong in (dict(event, tenant_id=other), dict(event, event_type="other")):
                try:
                    relay(key, wire(wrong))
                except ConnectionError:
                    continue
                raise AssertionError("invalid relay accepted")
            api("linux-lab-01", "dashboard", code=403)
            api("Mira", "dashboard", code=401)
            api("Mira", "login", {"password": secret}, 403, "https://example.invalid")
            api("Lee", "login", {"password": secrets.token_hex(16)}, 401)
            for name in ("Mira", "Outside", "Kai", "Lee"):
                api(name, "login", {"password": secret})
            api("Support", "login", {"password": secret}, 403)
            api("Outside", "support", {"name": "Support", "minutes": 15, "reason": "case-3"}, 400)
            api("Mira", "support", {"name": "Support", "minutes": 15, "reason": "case-3"})
            api("Support", "login", {"password": secret})
            api("Mira", "live", code=403)
            history_dir = d / "activity"
            history_dir.mkdir(mode=0o700)
            history_key = d / "history.key"
            history_key.write_bytes(os.urandom(32))
            history_key.chmod(0o600)
            history = History(history_dir, history_key, tenant, endpoint)
            host.live = example(tenant, endpoint, history)
            assert len(api("Mira", "live-history")["events"]) == 9
            api("Mira", "live-history?before=-1", code=400)
            for name in ("Lee", "Outside", "Support", "linux-lab-01"):
                api(name, "live", code=403)
                api(name, "live-history", code=403)
            assert api("Mira", "live")["total"] == 9
            assert len(api("Kai", "live")["examples"]) == 7
            assert "live_endpoint" not in api("Outside", "dashboard")
            grant = api("Support", "dashboard")
            assert grant["endpoints"] and not grant["items"] and "summary" not in grant
            api("Support", "record?id=" + key, code=403)
            api("Support", "audit", code=403)
            api("Mira", "support", {"name": "Support", "minutes": 0, "reason": "complete"})
            api("Support", "dashboard", code=403)
            assert api("Outside", "dashboard")["total"] == 0
            dashboard = api("Mira", "dashboard")
            assert dashboard["total"] == 7
            assert dashboard["summary"] == {
                "records": 7,
                "active": 4,
                "investigating": 0,
                "high": 4,
                "governance": 6,
            }
            assert sum(hour["events"] for hour in dashboard["trend"]) == 7
            assert sum(hour["alerts"] for hour in dashboard["trend"]) == 4
            if not heartbeat:
                assert dashboard["endpoints"][0]["health_status"] == "Stale"
            assert dashboard["endpoints"][0]["written"] == sample["counts"]["written"]
            assert api("Outside", "dashboard")["endpoints"] == []
            api("Outside", "record?id=" + key, code=403)
            api("Lee", "record?id=" + key, code=403)
            api("Kai", "audit", code=403)
            update = {"id": key, "status": "Investigating", "revision": 1}
            api("Lee", "triage", update, 403)
            api("Outside", "triage", update, 400)
            api("Kai", "triage", update)
            api("Kai", "triage", update, 400)
            api(
                "Kai",
                "propose",
                {"title": "Limit writes", "scope": "Review writes outside approved inodes"},
            )
            policy = api("Mira", "policies")[0]
            api("Mira", "review", {"id": policy["id"], "decision": "Approved"})
            api("Mira", "propose", {"title": "Review sandbox changes", "scope": "Require review"})
            own = next(p for p in api("Mira", "policies") if p["author"] == "Mira")
            api("Mira", "review", {"id": own["id"], "decision": "Approved"}, 400)
            api("Mira", "access", {"name": "Kai", "role": "disabled"})
            api("Kai", "dashboard", code=403)
            assert len(api("Mira", "export")) == 7
            assert api("Mira", "audit")
            with closing(connect(d)) as db:
                pin = digest(ssl.PEM_cert_to_DER_cert(clients["Lee"][0].read_text()))
                revoke(db, tenant, pin)
                db.commit()
                restored = d / "restore"
                restored.mkdir()
                backup(db, restored / "console.db")
            api("Lee", "dashboard", code=403)
            api("Mira", "access", {"name": "Lee", "role": "analyst"}, 400)
            with closing(connect(restored)) as db:
                assert (
                    db.execute("SELECT count(*) FROM records WHERE tenant=?", (tenant,)).fetchone()[0]
                    == 7
                )
                assert (
                    db.execute("SELECT enabled FROM identities WHERE pin=?", (pin,)).fetchone()[0] == -1
                )
                assert not db.execute("PRAGMA foreign_key_check").fetchall()
            print(
                "PASS collector health, stale sample rejection, certificate revocation and backup reopen"
            )
            print(
                "PASS relay receipt, deduplication, isolation, role changes, conflict handling, policy review and export"
            )
            recovery_checks(d, tenant, other)
            if browser:
                with closing(History(history_dir, history_key, tenant, endpoint, review=True)) as saved:
                    def review():
                        host.live = Stream(tenant, endpoint, 0)
                        host.live.history = saved
                        host.live.finish("History only")
                        history.close()

                    check_browser(
                        origin, clients["Mira"], secret, screenshot, clients["Support"], not heartbeat, review
                    )
            history.close()
            host.live = None
            import time

            with closing(connect(d)) as db:
                isolated = d / "isolated"
                isolated.mkdir()
                backup(db, isolated / "console.db", tenant)
                with closing(connect(isolated)) as clone:
                    assert clone.execute("SELECT count(*) FROM records").fetchone()[0] == 7
                    assert not clone.execute("SELECT 1 FROM identities").fetchone()
                    assert not clone.execute(
                        "SELECT 1 FROM audit WHERE tenant!=?", (tenant,)
                    ).fetchone()
                    assert not clone.execute(
                        "SELECT 1 FROM policies WHERE status='Approved'"
                    ).fetchone()
                selected = db.execute(
                    "SELECT * FROM records WHERE status='Observed' LIMIT 1"
                ).fetchone()
                event_id = selected["id"]
                # Make the synthetic sample unambiguously older than the retirement cutoff.
                db.execute(
                    "UPDATE records SET created=created-60 WHERE tenant=? AND id=?", (tenant, event_id)
                )
                db.commit()
                disposition(db, tenant, event_id, "hold", "test")
                db.commit()
                try:
                    disposition(db, tenant, event_id, "retire", "test", int(time.time()))
                except ValueError:
                    db.rollback()
                else:
                    raise AssertionError("retired held evidence")
                disposition(db, tenant, event_id, "release", "test")
                db.commit()
                disposition(db, tenant, event_id, "retire", "test", int(time.time()))
                db.commit()
                assert relay(event_id, selected["body"]) == (event_id, selected["hash"])
                assert not db.execute("SELECT 1 FROM records WHERE id=?", (event_id,)).fetchone()
            print("PASS temporary support, isolated recovery, retention hold and retired replay")
        finally:
            host.shutdown()
            thread.join(timeout=3)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--browser", action="store_true")
    parser.add_argument("--screenshot", type=Path)
    parser.add_argument("--heartbeat", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as temp:
        run(Path(temp), args.browser, args.screenshot, args.heartbeat)
