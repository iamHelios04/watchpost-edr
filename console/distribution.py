"""Publish approved WP-BUNDLE-1 revisions and stage them for local task review."""

import argparse
import base64
import fcntl
import http.client
import os
import ssl
import stat
import tempfile
import time
from contextlib import closing
from pathlib import Path

from .store import SCHEMA, audit, connect, digest, identifier, parse, reject, wire


def verify(data, sig, root, tenant, endpoint, minimum):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    key = serialization.load_pem_public_key(root)
    if not isinstance(key, Ed25519PublicKey) or len(data) > 131072 or len(sig) != 64:
        reject("invalid task signer or size")
    try:
        key.verify(sig, data)
    except InvalidSignature:
        reject("invalid task bundle signature")
    bundle = parse(data)
    # All strings in this schema are ASCII identifiers. Escape sequences
    # would change the canonical bytes checked by the Go consumer.
    if b"\\" in data:
        reject("noncanonical task bundle")
    if (
        list(bundle) != ["version", "revision", "valid_from", "valid_until", "registry"]
        or bundle["version"] != "WP-BUNDLE-1"
    ):
        reject("unsupported task trust bundle")
    rev, start, end = (bundle[k] for k in ("revision", "valid_from", "valid_until"))
    if (
        any(type(n) is not int for n in (rev, start, end))
        or not 1 <= minimum <= rev < 2**63
        or not 0 < start <= time.time() < end
        or end - start > 86400
    ):
        reject("invalid task revision or validity")
    reg = bundle["registry"]
    if (
        list(reg) != ["version", "tenant_id", "endpoint_id", "authorities"]
        or reg["version"] != "WP-TRUST-1"
        or reg["tenant_id"] != identifier(tenant)
        or reg["endpoint_id"] != identifier(endpoint)
        or not isinstance(reg["authorities"], list)
        or len(reg["authorities"]) > 32
    ):
        reject("invalid bundle scope")
    seen = {key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()}
    for row in reg["authorities"]:
        value = row["public_key_hex"]
        if (
            list(row) != ["public_key_hex", "role", "valid_from", "valid_until", "revoked"]
            or len(value) != 64
            or bytes.fromhex(value).hex() != value
            or value in seen
            or row["role"] not in ("approval", "runtime")
            or type(row["revoked"]) is not bool
            or type(row["valid_from"]) is not int
            or type(row["valid_until"]) is not int
            or not 0 < row["valid_from"] < row["valid_until"] < 2**63
        ):
            reject("invalid task authority")
        seen.add(value)
    return rev, end


def publish(db, tenant, endpoint, data, sig, root):
    rev, end = verify(data, sig, root, tenant, endpoint, 1)
    checksum = digest(data)
    db.execute("BEGIN IMMEDIATE")
    policy = db.execute(
        """SELECT id FROM policies WHERE tenant=? AND status='Approved'
        AND author!=reviewer AND scope=? ORDER BY created DESC LIMIT 1""",
        (tenant, "WP-BUNDLE-1 " + endpoint + " " + checksum),
    ).fetchone()
    if (
        not policy
        or not db.execute(
            "SELECT 1 FROM identities WHERE tenant=? AND endpoint=? AND role='relay' AND enabled=1",
            (tenant, endpoint),
        ).fetchone()
    ):
        raise PermissionError("approved digest and active relay required")
    old = db.execute(
        "SELECT revision,hash FROM releases WHERE tenant=? AND endpoint=?", (tenant, endpoint)
    ).fetchone()
    if old:
        if old["hash"] == checksum:
            return
        if old["revision"] >= rev:
            reject("policy revision must increase")
    db.execute(
        "INSERT OR REPLACE INTO releases VALUES(?,?,?,?,?,?,?,?,NULL)",
        (tenant, endpoint, policy["id"], rev, end, checksum, data, sig),
    )
    audit(db, tenant, "local operator", "published task trust", endpoint + " " + checksum)


def delivery(db, user, receipt):
    scope = (user["tenant"], user["endpoint"])
    release = db.execute("SELECT * FROM releases WHERE tenant=? AND endpoint=?", scope).fetchone()
    if not release or release["expires"] <= time.time():
        if receipt is None:
            return {}
        reject("no active release")
    if receipt is None:
        return {
            "bundle": base64.b64encode(release["body"]).decode(),
            "signature": release["signature"].hex(),
        }
    if type(receipt.get("revision")) is not int or receipt != {
        "sha256": release["hash"],
        "revision": release["revision"],
    }:
        reject("stale acknowledgment")
    if release["staged"] is None:
        db.execute(
            "UPDATE releases SET staged=? WHERE tenant=? AND endpoint=?", (int(time.time()), *scope)
        )
        audit(db, user["tenant"], user["name"], "staged task trust", release["hash"])
    return receipt


def sync_dir(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def stage(directory, data, sig, root, tenant, endpoint, minimum):
    meta = directory.lstat()
    if (
        not stat.S_ISDIR(meta.st_mode)
        or stat.S_IMODE(meta.st_mode) != 0o700
        or meta.st_uid != os.geteuid()
    ):
        reject("private stage directory required")
    checksum = digest(data)
    with (directory / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        rev, _ = verify(data, sig, root, tenant, endpoint, minimum)
        current = directory / "current"
        name = f"{rev}-{checksum}"
        if current.is_symlink():
            selected = os.readlink(current)
            prior = int(selected.split("-")[0])
            if prior > rev or prior == rev and selected != name:
                reject("rollback or conflicting revision")
        version = directory / name
        if not version.exists():
            with os.scandir(directory) as entries:
                if sum(1 for entry in entries if entry.is_dir(follow_symlinks=False)) >= 256:
                    reject("stage capacity reached")
            with tempfile.TemporaryDirectory(dir=directory) as tmp:
                staging = Path(tmp) / "release"
                staging.mkdir()
                for file, content in (("bundle", data), ("bundle.sig", sig)):
                    with (staging / file).open("xb") as f:
                        f.write(content)
                        f.flush()
                        os.fsync(f.fileno())
                sync_dir(staging)
                staging.rename(version)
                sync_dir(directory)
        if (version / "bundle").read_bytes() != data or (version / "bundle.sig").read_bytes() != sig:
            reject("corrupt staged release")
        link = directory / ".pending"
        link.unlink(missing_ok=True)
        link.symlink_to(name)
        link.replace(current)
        sync_dir(directory)
    return {"revision": rev, "sha256": checksum}


def pull(args):
    ctx = ssl.create_default_context(cafile=args.ca)
    ctx.load_cert_chain(args.cert, args.key)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3

    def request(receipt=None):
        with closing(http.client.HTTPSConnection(args.host, args.port, context=ctx, timeout=5)) as con:
            con.request(
                "GET" if receipt is None else "POST",
                "/v1/task-trust",
                None if receipt is None else wire(receipt),
                {"Content-Type": "application/json"},
            )
            response = con.getresponse()
            raw = response.read(180001)
            if response.status != 200 or len(raw) > 180000:
                raise ConnectionError("unconfirmed trust delivery")
            return parse(raw)

    msg = request()
    if not msg:
        return
    receipt = stage(
        args.stage,
        base64.b64decode(msg["bundle"], validate=True),
        bytes.fromhex(msg["signature"]),
        args.root.read_bytes(),
        args.tenant,
        args.endpoint,
        args.minimum,
    )
    if request(receipt) != receipt:
        raise ConnectionError("trust acknowledgment mismatch")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    for name in ("tenant", "endpoint"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--root", type=Path, required=True)
    modes = parser.add_subparsers(dest="mode", required=True)
    upload = modes.add_parser("publish")
    upload.add_argument("--state", type=Path, required=True)
    upload.add_argument("bundle", type=Path)
    download = modes.add_parser("pull")
    download.add_argument("--interval", type=int, default=0)
    download.add_argument("--stage", type=Path, required=True)
    download.add_argument("--minimum", type=int, required=True)
    for name in ("ca", "cert", "key", "host"):
        download.add_argument("--" + name, required=True)
    download.add_argument("--port", type=int, default=9443)
    args = parser.parse_args()
    if args.mode == "pull":
        if args.interval == 0:
            pull(args)
            return
        if not 30 <= args.interval <= 86400:
            reject("poll interval must be between 30 and 86400 seconds")
        while True:
            try:
                pull(args)
            except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError) as exc:
                print("trust refresh failed", type(exc).__name__, flush=True)
            time.sleep(args.interval)
    else:
        with closing(connect(args.state)) as db, db:
            db.executescript(SCHEMA)
            publish(
                db,
                args.tenant,
                args.endpoint,
                args.bundle.read_bytes(),
                Path(str(args.bundle) + ".sig").read_bytes(),
                args.root.read_bytes(),
            )


if __name__ == "__main__":
    main()
