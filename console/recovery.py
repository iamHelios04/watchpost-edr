"""Encrypted offline transfer of tenant-only recovery snapshots."""

import argparse
import os
import stat
import struct
import tempfile
import time
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .archive import private_file
from .distribution import sync_dir
from .store import SCHEMA, audit, backup, connect, digest, identifier, reject

HEADER = struct.Struct(">8s36sQQ12s")
MAGIC = b"WPDR0001"
MAX_BYTES = 512 * 1024 * 1024
CHUNK = 256 * 1024


def private(directory):
    st = directory.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
        reject("private recovery directory required")


def transform(ctx, src, out, size):
    if not 1 <= size <= MAX_BYTES:
        reject("snapshot outside storage limit")
    while size:
        block = src.read(min(size, CHUNK))
        if not block:
            reject("short snapshot")
        size -= len(block)
        out.write(ctx.update(block))
    out.write(ctx.finalize())


def publish(staged, path):
    # Same-volume atomic create, including in the presence of another restorer.
    os.link(staged, path)
    sync_dir(path.parent)


def seal(state, tenant, key, path, generation):
    private(path.parent)
    if not 1 <= generation < 2**63 or len(key) != 32:
        reject("invalid generation or recovery key")
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        folder = Path(tmp)
        snapshot = folder / "console.db"
        with closing(connect(state)) as db, db:
            db.executescript(SCHEMA)
            backup(db, snapshot, identifier(tenant))
            audit(db, tenant, "local operator", "created recovery snapshot", str(generation))
        encrypted = folder / "sealed"
        nonce = os.urandom(12)
        header = HEADER.pack(MAGIC, tenant.encode(), generation, int(time.time()), nonce)
        ctx = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
        ctx.authenticate_additional_data(header)
        with snapshot.open("rb") as src, encrypted.open("xb") as out:
            out.write(header)
            transform(ctx, src, out, os.fstat(src.fileno()).st_size)
            out.write(ctx.tag)
            out.flush()
            os.fsync(out.fileno())
        publish(encrypted, path)


def inspect_snapshot(folder, tenant):
    with closing(connect(folder)) as db:
        db.execute("PRAGMA query_only=ON")
        if (
            db.execute("PRAGMA integrity_check").fetchone()[0] != "ok"
            or db.execute("PRAGMA foreign_key_check").fetchone()
        ):
            reject("database consistency check failed")
        for table in ("identities", "federation", "support", "releases", "campaigns", "targets"):
            if db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone():
                reject("snapshot contains active authority")
        for table in (
            "records",
            "holds",
            "retired",
            "endpoints",
            "decommissioned",
            "health",
            "policies",
            "audit",
            "usage",
        ):
            if db.execute(f"SELECT 1 FROM {table} WHERE tenant IS NOT ? LIMIT 1", (tenant,)).fetchone():
                reject("foreign recovery data")
        if not db.execute("SELECT 1 FROM audit WHERE tenant=?", (tenant,)).fetchone():
            reject("missing tenant")
        if db.execute("SELECT 1 FROM policies WHERE status IN ('Pending','Approved')").fetchone():
            reject("live approval in snapshot")
        count = 0
        for item in db.execute("SELECT body,hash FROM records"):
            if digest(item["body"]) != item["hash"]:
                reject("evidence digest mismatch")
            count += 1
        usage = db.execute("SELECT total FROM usage WHERE tenant=?", (tenant,)).fetchone()
        if (usage[0] if usage else 0) != count:
            reject("record count mismatch")
        return count


def restore(state, tenant, key, path, minimum, max_age):
    private(state)
    identifier(tenant)
    if any(state.iterdir()) or minimum < 1 or max_age < 1 or len(key) != 32:
        reject("expected empty state, protected generation floor, key and maximum age")
    with tempfile.TemporaryDirectory(dir=state) as tmp:
        folder = Path(tmp)
        snapshot = folder / "console.db"
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as src, snapshot.open("xb") as out:
            meta = os.fstat(src.fileno())
            if not stat.S_ISREG(meta.st_mode) or meta.st_size <= HEADER.size + 16:
                reject("expected a snapshot")
            header = src.read(HEADER.size)
            magic, scope, generation, created, nonce = HEADER.unpack(header)
            src.seek(-16, os.SEEK_END)
            tag = src.read(16)
            src.seek(HEADER.size)
            ctx = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
            ctx.authenticate_additional_data(header)
            # No SQLite access or publication until GCM finalization succeeds.
            transform(ctx, src, out, meta.st_size - HEADER.size - 16)
            if (
                magic != MAGIC
                or scope != tenant.encode()
                or generation < minimum
                or not 0 <= time.time() - created <= max_age
            ):
                reject("wrong scope, generation or snapshot age")
            out.flush()
            os.fsync(out.fileno())
        count = inspect_snapshot(folder, tenant)
        publish(snapshot, state / "console.db")
        return count


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--key", type=Path, required=True)
    modes = parser.add_subparsers(dest="operation", required=True)
    write = modes.add_parser("seal")
    write.add_argument("--generation", type=int, required=True)
    read = modes.add_parser("restore")
    read.add_argument("--minimum", type=int, required=True)
    read.add_argument("--max-age", type=int, required=True)
    for sub in (write, read):
        sub.add_argument("snapshot", type=Path)
    args = parser.parse_args()
    params = (args.state, args.tenant, private_file(args.key), args.snapshot)
    if args.operation == "seal":
        seal(*params, args.generation)
    else:
        print("verified records", restore(*params, args.minimum, args.max_age))


if __name__ == "__main__":
    main()
