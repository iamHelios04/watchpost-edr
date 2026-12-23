#!/usr/bin/env python3
"""Exercise real dpkg transactions only in an unprivileged temporary lab root."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packaging/lab"))
import deb
from transaction import DOMAIN


def run(*cmd):
    subprocess.run(cmd, check=True, timeout=60)


def signed_lifecycle(base, private, public, other):
    area = base / "authorized"
    area.mkdir(mode=0o700)
    root = area / "root"
    root.mkdir(mode=0o700)
    database = root / "var/lib/dpkg"
    database.mkdir(parents=True)
    (database / "status").touch()
    (area / "operator.pem").write_bytes(public.read_bytes())
    (area / "root-id").write_text("isolated-helios-test")
    checkpoint = area / "transaction.json"
    checkpoint.write_text('{"revision":0,"digest":"","state":"complete","installed":"absent"}')
    marker = area / "operator-data"
    marker.write_text("preserved")
    script = deb.ROOT / "packaging/lab/transaction.py"

    def signed(revision, operation, previous, target, *, signer=private):
        archive = None if target == "absent" else base / deb.archive_name(target)
        sha = "" if archive is None else deb.manifest(archive, target).decode("ascii").splitlines()[1].split()[0]
        ticket = base / "ticket.json"
        signature = base / "ticket.sig"
        message = base / "sign-input"
        ticket.write_text(json.dumps({"operation": operation, "from": previous, "to": target, "revision": revision,
                                      "expires": int(time.time()) + 120, "sha256": sha,
                                      "root_id": "isolated-helios-test"}, sort_keys=True, separators=(",", ":")))
        message.write_bytes(DOMAIN + ticket.read_bytes())
        run("openssl", "pkeyutl", "-sign", "-inkey", signer, "-rawin", "-in", message, "-out", signature)
        return [sys.executable, "-B", script, area, ticket, signature, "--minimum", "1",
                *(("--archive", archive) if archive else ())]

    def deny(command):
        result = subprocess.run(command, timeout=60, capture_output=True)
        assert result.returncode != 0

    deny(signed(1, "install", "absent", "0.0.1", signer=other))
    for revision, op, old, new in (
        (1, "install", "absent", "0.0.1"), (2, "upgrade", "0.0.1", "0.0.2"),
        (3, "rollback", "0.0.2", "0.0.1"), (4, "remove", "0.0.1", "absent"),
    ):
        args = signed(revision, op, old, new)
        run(*args)
        run(*args)
        state = json.loads(checkpoint.read_bytes())
        assert (state["state"], state["installed"], state["revision"]) == ("complete", new, revision)
    deny(signed(1, "install", "absent", "0.0.1"))
    assert not (root / "usr/lib/helios").exists() and marker.read_text() == "preserved"
    print("PASS operator-signed install, upgrade, rollback, removal, idempotence and replay rejection")

def exercise(base):
    private = base / "private.pem"
    public = base / "public.pem"
    run("openssl", "genpkey", "-algorithm", "ed25519", "-out", private)
    run("openssl", "pkey", "-in", private, "-pubout", "-out", public)
    other = base / "other.pem"
    run("openssl", "genpkey", "-algorithm", "ed25519", "-out", base / "other.key")
    run("openssl", "pkey", "-in", base / "other.key", "-pubout", "-out", other)
    root = base / "isolated"
    db = root / "var/lib/dpkg"
    db.mkdir(parents=True)
    (db / "status").touch()
    command = ["dpkg", f"--root={root}", f"--log={base / 'dpkg.log'}", "--force-not-root", "--no-triggers"]
    for version in ("0.0.1", "0.0.2"):
        package = deb.build(base, version)
        message = base / "manifest"
        signature = base / "signature"
        message.write_bytes(deb.manifest(package, version))
        run("openssl", "pkeyutl", "-sign", "-inkey", private, "-rawin", "-in", message, "-out", signature)
        deb.authenticate(package, version, public, signature)
        try:
            deb.authenticate(package, version, other, signature)
        except subprocess.CalledProcessError:
            pass
        else:
            raise RuntimeError("wrong signing authority accepted")
        run(*command, "--install", package)
        for name in deb.BINARIES:
            assert (root / "usr/lib/helios" / name).read_bytes() == (deb.ROOT / "build" / name).read_bytes()
        for unit in deb.UNITS:
            if unit.endswith(".timer"):
                expected = "OnUnitActiveSec=15min" if unit == "helios-prune-history@.timer" else "OnUnitActiveSec=5min" if unit == "helios-identity@.timer" else "OnUnitActiveSec=15s"
                assert expected in (root / "usr/lib/systemd/system" / unit).read_text()
                continue
            assert "/usr/lib/helios/" in (root / "usr/lib/systemd/system" / unit).read_text()
        assert f"Version: {version}\n" in (db / "status").read_text()
        assert not (root / "etc/systemd/system").exists()
        copy = base / version
        copy.mkdir()
        replica = deb.build(copy, version)
        assert deb.manifest(replica, version) == message.read_bytes()
        with replica.open("ab") as stream:
            stream.write(b"changed")
        try:
            deb.authenticate(replica, version, public, signature)
        except subprocess.CalledProcessError:
            pass
        else:
            raise RuntimeError("tampered package accepted")
    run(*command, "--purge", deb.PACKAGE)
    assert not (root / "usr/lib/helios").exists()
    assert all(not (root / "usr/lib/systemd/system" / name).exists() for name in deb.UNITS)
    print("PASS reproducibility, signature, tamper rejection, isolated install, version upgrade and purge")
    signed_lifecycle(base, private, public, base / "other.key")


if __name__ == "__main__":
    if os.geteuid() == 0 or not __debug__:
        raise SystemExit("run as a non-root user with assertions enabled")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as temp:
        exercise(Path(temp))
