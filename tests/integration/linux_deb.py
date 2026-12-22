#!/usr/bin/env python3
"""Exercise real dpkg transactions only in an unprivileged temporary lab root."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packaging/lab"))
import deb


def run(*cmd):
    subprocess.run(cmd, check=True, timeout=60)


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


if __name__ == "__main__":
    if os.geteuid() == 0 or not __debug__:
        raise SystemExit("run as a non-root user with assertions enabled")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as temp:
        exercise(Path(temp))
