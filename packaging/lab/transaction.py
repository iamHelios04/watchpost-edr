#!/usr/bin/env python3
"""Operator-approved dpkg changes inside a private unprivileged lab root."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import time

import deb

ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
DOMAIN = b"HELIOS private dpkg transaction v1\0"


def read_file(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ValueError("invalid input type or size")
        data = stream.read(limit + 1)
        if len(data) != info.st_size:
            raise ValueError("input changed")
        return data


def command(*args):
    return subprocess.run(args, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, check=True, timeout=90).stdout


def publish(base, directory, data):
    with tempfile.NamedTemporaryFile(dir=base, delete=False) as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream)
    os.replace(stream.name, base / "transaction.json")
    os.fsync(directory)


def current(root):
    rows = command("/usr/bin/dpkg-query", f"--root={root}", "--show",
                   "--showformat=${Package} ${db:Status-Status} ${Version} ${Architecture}\n")
    if not rows:
        return "absent"
    fields = rows.decode("ascii").split()
    if len(fields) != 4 or fields[0] != deb.PACKAGE or fields[3] != "amd64":
        raise ValueError("expected a dedicated lab package database")
    if fields[1] == "config-files":
        return "absent"
    if fields[1] != "installed":
        return "interrupted"
    deb.archive_name(fields[2])
    return fields[2]


def transaction(args, directory):
    base = args.base
    root = base / "root"
    payload = read_file(args.ticket, 4096)
    with tempfile.TemporaryDirectory(dir=base) as work:
        stage = Path(work)
        message = stage / "message"
        message.write_bytes(DOMAIN + payload)
        command("/usr/bin/openssl", "pkeyutl", "-verify", "-pubin", "-inkey", base / "operator.pem",
                "-rawin", "-in", message, "-sigfile", args.signature)
        permit = json.loads(payload)
        if (set(permit) != {"operation", "from", "to", "revision", "expires", "sha256", "root_id"}
                or json.dumps(permit, sort_keys=True, separators=(",", ":")).encode() != payload
                or type(permit["revision"]) is not int or permit["revision"] < args.minimum
                or type(permit["expires"]) is not int or not time.time() < permit["expires"]
                or permit["root_id"] != read_file(base / "root-id", 128).decode("ascii").strip()
                or not permit["root_id"]):
            raise ValueError("invalid package authorization")
        old, new, action = permit["from"], permit["to"], permit["operation"]
        if old != "absent":
            deb.archive_name(old)
        if new != "absent":
            deb.archive_name(new)
        if old == new:
            raise ValueError("no package change")
        expected = ("install" if old == "absent" else "remove" if new == "absent"
                    else "upgrade" if int(new[4:]) > int(old[4:]) else "rollback")
        if action != expected:
            raise ValueError("wrong transition")
        if new == "absent":
            if permit["sha256"] != "":
                raise ValueError("unexpected removal artifact")
            operation = ["--remove", deb.PACKAGE]
        else:
            archive = stage / deb.archive_name(new)
            fd = os.open(args.archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as source, archive.open("xb") as target:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= deb.MAX_BYTES:
                    raise ValueError("invalid package input")
                digest = hashlib.sha256()
                remaining = info.st_size
                while remaining:
                    chunk = source.read(min(remaining, 65536))
                    if not chunk:
                        raise ValueError("short package read")
                    target.write(chunk)
                    remaining -= len(chunk)
                    digest.update(chunk)
                if source.read(1) or digest.hexdigest() != permit["sha256"]:
                    raise ValueError("unapproved package bytes")
            for field, value in (("Package", deb.PACKAGE), ("Version", new), ("Architecture", "amd64")):
                if command("/usr/bin/dpkg-deb", "--field", archive, field) != (value + "\n").encode():
                    raise ValueError("package identity mismatch")
            operation = ["--install", archive]
        prior = json.loads(read_file(base / "transaction.json", 4096))
        digest = hashlib.sha256(payload).hexdigest()
        if prior["revision"] > permit["revision"] or (
                prior["revision"] == permit["revision"] and prior["digest"] != digest):
            raise ValueError("package transaction rollback or conflict")
        same = prior["revision"] == permit["revision"]
        actual = current(root)
        if not same and (prior["state"] != "complete" or actual != old or prior["installed"] != old):
            raise ValueError("unexpected installed package or unresolved operation")
        if same and prior["state"] == "complete":
            if actual != new or prior["installed"] != new:
                raise ValueError("package drift after completion")
            return
        if actual not in {old, new, "interrupted"}:
            raise ValueError("unexpected package state")
        record = dict(revision=permit["revision"], digest=digest, state="pending", installed=old)
        publish(base, directory, json.dumps(record).encode())
        if actual != new:
            if time.time() >= permit["expires"]:
                raise ValueError("expired package authorization")
            command("/usr/bin/dpkg", f"--root={root}", f"--log={base / 'package.log'}",
                    "--force-not-root", "--no-triggers", *operation)
        if current(root) != new:
            raise ValueError("installation state unresolved")
        record.update(state="complete", installed=new)
        publish(base, directory, json.dumps(record).encode())


def main():
    parser = argparse.ArgumentParser()
    for name in ("base", "ticket", "signature"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--minimum", type=int, required=True)
    parser.add_argument("--archive", type=Path)
    args = parser.parse_args()
    if os.geteuid() == 0 or args.minimum < 1 or not args.base.is_absolute():
        raise ValueError("private unprivileged transaction required")
    os.umask(0o077)
    for path in (args.base, args.base / "root"):
        info = path.lstat()
        if (path.resolve() != path or not stat.S_ISDIR(info.st_mode) or
                info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError("unsafe private root")
    directory = os.open(args.base, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        transaction(args, directory)
    finally:
        os.close(directory)


if __name__ == "__main__":
    main()
