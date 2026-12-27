"""Gate pre-positioned, independently authorized Linux lab releases in waves."""

import argparse
import base64
import http.client
import os
import re
import ssl
import subprocess
import time
from contextlib import closing
from pathlib import Path

from .store import SCHEMA, audit, connect, digest, identifier, parse, reject, text, wire

FIELDS = {
    "version",
    "tenant",
    "release",
    "sequence",
    "operation",
    "manifest",
    "catalogue",
    "ticket",
    "expires",
    "targets",
    "batch",
    "timeout",
}
FINAL = ("Completed", "Cancelled", "Expired")


def read_plan(path):
    with path.open("rb") as f:
        raw = f.read(32769)
    if len(raw) > 32768:
        reject("plan too large")
    plan = parse(raw)
    if not isinstance(plan, dict) or set(plan) != FIELDS or plan["version"] != "WP-FLEET-1":
        reject("invalid plan schema")
    identifier(plan["tenant"])
    if any(type(plan[k]) is not int for k in ("sequence", "expires", "batch", "timeout")) or not (
        0 < plan["sequence"] < 2**63
        and time.time() < plan["expires"] <= time.time() + 86400
        and 1 <= plan["batch"] <= 64
        and 60 <= plan["timeout"] <= 3600
    ):
        reject("invalid release sequence, expiry or wave limits")
    targets = plan["targets"]
    if (
        not isinstance(targets, list)
        or not 1 <= len(targets) <= 512
        or len({identifier(i) for i in targets}) != len(targets)
    ):
        reject("expected unique enrolled targets")
    if not re.fullmatch("[a-z0-9][a-z0-9._-]{0,47}", plan["release"]):
        reject("invalid release")
    if plan["operation"] not in ("install", "rollback"):
        reject("invalid operation")
    for key in ("manifest", "catalogue", "ticket"):
        if key == "ticket" and plan["operation"] == "install":
            if plan[key] is not None:
                reject("unexpected ticket")
        elif not re.fullmatch("[a-f0-9]{64}", plan[key]):
            reject("expected SHA-256")
    return plan, digest(raw)


def row(db, tenant):
    return db.execute("SELECT * FROM campaigns WHERE tenant=?", (tenant,)).fetchone()


def set_state(db, tenant, status, reason, actor="console"):
    db.execute("UPDATE campaigns SET status=?,revision=revision+1 WHERE tenant=?", (status, tenant))
    audit(db, tenant, actor, "rollout " + status, row(db, tenant)["plan"] + " " + reason)


def open_wave(db, tenant, wave):
    db.execute(
        "UPDATE campaigns SET wave=?,opened=?,status='Running',revision=revision+1 WHERE tenant=?",
        (wave, int(time.time()), tenant),
    )
    db.execute(
        """UPDATE targets SET state='Ready', baseline=(
        SELECT session FROM health WHERE health.tenant=targets.tenant AND health.endpoint=targets.endpoint)
        WHERE tenant=? AND wave=? AND state IN ('Waiting','Failed')""",
        (tenant, wave),
    )
    audit(db, tenant, "console", "opened rollout wave", row(db, tenant)["plan"] + " " + str(wave))


def advance(db, tenant):
    current = row(db, tenant)
    if not current or current["status"] in FINAL:
        return
    now = time.time()
    if now >= current["expires"]:
        set_state(db, tenant, "Expired", "plan expired")
    elif current["status"] == "Running":
        if now < current["opened"] or now - current["opened"] >= current["timeout"]:
            set_state(db, tenant, "Paused", "wave timed out or clock regressed")
            return
        wave = current["wave"]
        if db.execute(
            "SELECT 1 FROM targets WHERE tenant=? AND wave=? AND state!='Healthy'", (tenant, wave)
        ).fetchone():
            return
        if db.execute(
            """SELECT 1 FROM targets t LEFT JOIN health h USING(tenant,endpoint)
            WHERE t.tenant=? AND t.wave=? AND (h.sampled IS NULL OR h.sampled<?
            OR h.sampled>? OR h.failures!=0 OR h.session=t.baseline)""",
            (tenant, wave, int((now - 90) * 1e6), int(now * 1e6)),
        ).fetchone():
            set_state(db, tenant, "Paused", "stale or degraded wave health")
            return
        if db.execute("SELECT 1 FROM targets WHERE tenant=? AND wave>?", (tenant, wave)).fetchone():
            open_wave(db, tenant, wave + 1)
        else:
            set_state(db, tenant, "Completed", "all targets reported fresh health")


def decommission(db, tenant, endpoint, reason):
    """Permanently retire an endpoint without deleting its evidence."""
    identifier(tenant)
    identifier(endpoint)
    text(reason, 160)
    db.execute("BEGIN IMMEDIATE")
    db.execute("INSERT INTO decommissioned VALUES(?,?,?)", (tenant, endpoint, int(time.time())))
    db.execute(
        "UPDATE identities SET enabled=-1 WHERE tenant=? AND endpoint=? AND role='relay'",
        (tenant, endpoint),
    )
    db.execute("DELETE FROM releases WHERE tenant=? AND endpoint=?", (tenant, endpoint))
    current = row(db, tenant)
    if (
        current
        and current["status"] not in FINAL
        and db.execute(
            "SELECT 1 FROM targets WHERE tenant=? AND endpoint=?", (tenant, endpoint)
        ).fetchone()
    ):
        set_state(db, tenant, "Cancelled", "target decommissioned " + endpoint, "local operator")
    audit(db, tenant, "local operator", "decommissioned endpoint", endpoint + " " + reason)


def schedule(db, plan, checksum):
    tenant = plan["tenant"]
    db.execute("BEGIN IMMEDIATE")
    advance(db, tenant)
    old = row(db, tenant)
    if old and old["plan"] == checksum:
        return
    if old and (old["status"] not in FINAL or old["sequence"] >= plan["sequence"]):
        reject("unfinished rollout or stale sequence")
    approval = db.execute(
        """SELECT p.id FROM policies p
        JOIN identities a ON a.tenant=p.tenant AND a.name=p.author
        JOIN identities r ON r.tenant=p.tenant AND r.name=p.reviewer
        WHERE p.tenant=? AND p.scope=? AND p.status='Approved' AND a.pin!=r.pin
        AND a.enabled=1 AND a.role IN ('analyst','admin') AND r.enabled=1 AND r.role='admin'""",
        (tenant, "WP-FLEET-1 " + checksum),
    ).fetchone()
    enrolled = {
        r[0]
        for r in db.execute(
            "SELECT endpoint FROM identities WHERE tenant=? AND role='relay' AND enabled=1", (tenant,)
        )
    }
    if not approval or not enrolled.issuperset(plan["targets"]):
        raise PermissionError("active separate approvals and enrolled targets required")
    db.execute("DELETE FROM targets WHERE tenant=?", (tenant,))
    db.execute(
        "INSERT OR REPLACE INTO campaigns VALUES(?,?,?,?,?,?,'Running',0,0,?,0)",
        (
            tenant,
            checksum,
            plan["release"],
            plan["operation"],
            plan["sequence"],
            plan["expires"],
            plan["timeout"],
        ),
    )
    # The first target is always the only canary.
    db.executemany(
        "INSERT INTO targets VALUES(?,?,?,'Waiting',NULL,NULL)",
        (
            (tenant, target, 0 if i == 0 else 1 + (i - 1) // plan["batch"])
            for i, target in enumerate(plan["targets"])
        ),
    )
    audit(db, tenant, "local operator", "scheduled rollout", checksum + " " + approval[0])
    open_wave(db, tenant, 0)


def control(db, user, body):
    tenant = user["tenant"]
    advance(db, tenant)
    current = row(db, tenant)
    if (
        not current
        or current["plan"] != body["plan"]
        or type(body["revision"]) is not int
        or current["revision"] != body["revision"]
        or current["wave"] != body["wave"]
    ):
        reject("stale campaign")
    action = body["action"]
    reason = text(body["reason"], 160)
    if action == "resume" and current["status"] == "Paused":
        audit(db, tenant, user["name"], "resumed rollout", current["plan"] + " " + reason)
        db.execute(
            "UPDATE targets SET state='Verified', verified=? WHERE tenant=? AND wave=? AND state IN ('Verified','Healthy')",
            (time.time(), tenant, current["wave"]),
        )
        open_wave(db, tenant, current["wave"])
    elif action == "pause" and current["status"] == "Running":
        set_state(db, tenant, "Paused", reason, user["name"])
    elif action == "cancel" and current["status"] not in FINAL:
        set_state(db, tenant, "Cancelled", reason, user["name"])
    else:
        reject("invalid campaign transition")
    return {"ok": True}


def report(db, tenant):
    current = row(db, tenant)
    if not current:
        return {}
    result = dict(current)
    result["targets"] = [
        dict(r)
        for r in db.execute(
            "SELECT endpoint,wave,state FROM targets WHERE tenant=? ORDER BY wave,endpoint", (tenant,)
        )
    ]
    return result


def health(db, user):
    tenant, endpoint = user["tenant"], user["endpoint"]
    advance(db, tenant)
    sample = db.execute(
        """SELECT h.*,t.baseline,t.verified,t.state FROM targets t JOIN health h USING(tenant,endpoint)
        JOIN campaigns c ON c.tenant=t.tenant AND t.wave=c.wave WHERE t.tenant=? AND t.endpoint=?
        AND t.state IN ('Verified','Healthy') AND c.status='Running'""",
        (tenant, endpoint),
    ).fetchone()
    if not sample or sample["session"] == sample["baseline"]:
        return
    at = sample["sampled"] / 1_000_000
    if not sample["verified"] < at <= time.time() or time.time() - at > 90:
        return
    if sample["failures"]:
        set_state(db, tenant, "Paused", "collector reported loss " + endpoint)
        return
    if sample["state"] == "Healthy":
        return
    db.execute("UPDATE targets SET state='Healthy' WHERE tenant=? AND endpoint=?", (tenant, endpoint))
    audit(db, tenant, user["name"], "post-rollout heartbeat", endpoint)
    advance(db, tenant)


def delivery(db, user, receipt):
    tenant, endpoint = user["tenant"], user["endpoint"]
    advance(db, tenant)
    target = db.execute(
        """SELECT t.state,t.wave,c.plan,c.status,c.wave AS active FROM targets t
             JOIN campaigns c USING(tenant) WHERE tenant=? AND endpoint=?""",
        (tenant, endpoint),
    ).fetchone()
    ready = (
        target
        and target["status"] == "Running"
        and target["wave"] == target["active"]
        and target["state"] == "Ready"
    )
    if receipt is None:
        return {"plan": target["plan"], "tenant": tenant, "endpoint": endpoint} if ready else {}
    if (
        not target
        or set(receipt) != {"plan", "result"}
        or receipt["plan"] != target["plan"]
        or receipt["result"] not in ("Verified", "Failed")
    ):
        reject("invalid report")
    status = receipt["result"]
    if target["state"] == status or (target["state"] == "Healthy" and status == "Verified"):
        return receipt
    if not ready:
        reject("assignment unavailable")
    db.execute(
        """UPDATE targets SET state=?,verified=?,baseline=(
        SELECT session FROM health WHERE tenant=? AND endpoint=?)
        WHERE tenant=? AND endpoint=?""",
        (status, time.time(), tenant, endpoint, tenant, endpoint),
    )
    audit(db, tenant, user["name"], "rollout " + status, target["plan"] + " " + endpoint)
    if status == "Failed":
        set_state(db, tenant, "Paused", "verification failed " + endpoint)
    return receipt


def checksum(path):
    with path.open("rb") as stream:
        data = stream.read(8193)
    if not 0 < len(data) <= 8192:
        reject("invalid local release document")
    return digest(data)


def match_document(path, expected, plan):
    with path.open("rb") as stream:
        raw = stream.read(8193)
    if len(raw) > 8192 or digest(raw) != expected:
        reject("unexpected release document")
    payload = parse(base64.b64decode(parse(raw)["payload"], validate=True))
    field = "to" if plan["operation"] == "rollback" else "release"
    if payload[field] != plan["release"] or payload["sequence"] != plan["sequence"]:
        reject("operation outside local plan")


def apply_local(args, plan):
    """Only run the local pinned installer. No server field supplies a path or command."""
    if os.geteuid() == 0 or args.floor < 1 or checksum(args.catalogue) != plan["catalogue"]:
        reject("use unprivileged signed catalogue mode")
    base = [
        args.installer.resolve(strict=True),
        "-root",
        args.root,
        "-public-key",
        args.public_key,
        "-catalogue",
        args.catalogue,
        "-catalogue-min-revision",
        str(args.floor),
    ]

    def run(*extra):
        return parse(subprocess.check_output(base + list(extra), timeout=30, stdin=subprocess.DEVNULL))

    target = plan["release"]
    manifest = args.root / ("release-" + target) / "release.json"
    state = args.root / "state.json"
    if state.exists():
        with state.open("rb") as stream:
            raw = stream.read(1025)
        if len(raw) > 1024:
            reject("oversized installation state")
        before = parse(raw)
        if before["high_water"] >= plan["sequence"]:
            if before["high_water"] != plan["sequence"] or before["active"] != target:
                reject("release sequence conflict")
            # An earlier attempt may have activated the release but lost its reply.
            result = run("verify")
        else:
            result = None
    else:
        result = None
    if result is None:
        if plan["operation"] == "install":
            if not args.bundle or checksum(args.bundle / "release.json") != plan["manifest"]:
                reject("unexpected release")
            match_document(args.bundle / "release.json", plan["manifest"], plan)
            operation = ("-bundle", args.bundle, "install")
        else:
            if (
                not args.ticket
                or checksum(args.ticket) != plan["ticket"]
                or checksum(manifest) != plan["manifest"]
            ):
                reject("unexpected rollback")
            match_document(args.ticket, plan["ticket"], plan)
            operation = ("-rollback-ticket", args.ticket, "rollback")
        if time.time() >= plan["expires"]:
            reject("expired rollout")
        result = run(*operation)
    if (
        result["active"] != target
        or result["high_water"] != plan["sequence"]
        or checksum(manifest) != plan["manifest"]
    ):
        reject("active release mismatch")


def poll(args, plan, checksum):
    if plan["tenant"] != identifier(args.tenant) or identifier(args.endpoint) not in plan["targets"]:
        reject("wrong local scope")
    ctx = ssl.create_default_context(cafile=args.ca)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(args.cert, args.key)

    def request(body=None):
        with closing(http.client.HTTPSConnection(args.host, args.port, context=ctx, timeout=8)) as conn:
            conn.request(
                "GET" if body is None else "POST",
                "/v1/rollout",
                None if body is None else wire(body),
                {"Content-Type": "application/json"},
            )
            response = conn.getresponse()
            data = response.read(4097)
            if response.status != 200 or len(data) > 4096:
                raise ConnectionError("rollout unavailable")
            return parse(data)

    offer = request()
    if not offer:
        return "idle"
    if offer != {"plan": checksum, "tenant": args.tenant, "endpoint": args.endpoint}:
        reject("unapproved assignment")
    receipt = {"plan": checksum, "result": "Verified"}
    try:
        apply_local(args, plan)
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
        request({"plan": checksum, "result": "Failed"})
        raise
    if request(receipt) != receipt:
        raise ConnectionError("unconfirmed rollout")
    return "verified"


def main():
    os.umask(0o077)
    cli = argparse.ArgumentParser()
    cli.add_argument("--plan", type=Path, required=True)
    commands = cli.add_subparsers(dest="mode", required=True)
    commands.add_parser("inspect")
    start = commands.add_parser("schedule")
    start.add_argument("--state", type=Path, required=True)
    client = commands.add_parser("poll")
    for name in (
        "installer",
        "root",
        "public-key",
        "catalogue",
        "ca",
        "cert",
        "key",
        "bundle",
        "ticket",
    ):
        client.add_argument("--" + name, type=Path, required=name not in ("bundle", "ticket"))
    client.add_argument("--floor", type=int, required=True)
    client.add_argument("--host", default="127.0.0.1")
    client.add_argument("--port", type=int, default=9443)
    client.add_argument("--tenant", required=True)
    client.add_argument("--endpoint", required=True)
    args = cli.parse_args()
    plan, checksum = read_plan(args.plan)
    if args.mode == "inspect":
        print("WP-FLEET-1 " + checksum)
    elif args.mode == "schedule":
        with closing(connect(args.state)) as db, db:
            db.executescript(SCHEMA)
            schedule(db, plan, checksum)
    else:
        print(poll(args, plan, checksum))


if __name__ == "__main__":
    main()
