#!/usr/bin/env python3
"""Build and authenticate private, inert amd64 lab archives."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = "helios-layer1-lab"
BINARIES = ("helios-agent", "helios-labrelease", "helios-labspool")
UNITS = ("helios-prune-history@.service", "helios-prune-history@.timer", "helios-rotate-history@.service", "helios-rotate-spool@.service", "helios-identity@.service", "helios-identity@.timer", "helios-health@.timer", "helios-health@.service", "helios-durable@.service", "helios-observe@.service", "helios-diagnostics.service")
MAX_BYTES = 64 << 20


def archive_name(version):
    if not re.fullmatch(r"0[.]0[.][1-9][0-9]{0,7}", version):
        raise ValueError("expected a lab version 0.0.N")
    return f"{PACKAGE}_{version}_amd64.deb"


def build(directory, version):
    archive = directory / archive_name(version)
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        tree = Path(temp) / "tree"
        control = tree / "DEBIAN"
        control.mkdir(parents=True)
        (control / "control").write_text(
            f"Package: {PACKAGE}\nVersion: {version}\nArchitecture: amd64\n"
            "Maintainer: HELIOS Lab <lab@helios.invalid>\nSection: admin\nPriority: optional\n"
            "Description: Private HELIOS Layer 1 laboratory tools and inactive service templates\n")
        destination = tree / "usr/lib/helios"
        destination.mkdir(parents=True)
        for name in BINARIES:
            target = destination / name
            shutil.copyfile(ROOT / "build" / name, target)
            target.chmod(0o755)
        units = tree / "usr/lib/systemd/system"
        units.mkdir(parents=True)
        for name in UNITS:
            text = (ROOT / "packaging/lab" / name).read_text()
            (units / name).write_text(text.replace("/usr/local/libexec/helios/", "/usr/lib/helios/"))
        docs = tree / "usr/share/doc" / PACKAGE
        docs.mkdir(parents=True)
        shutil.copyfile(ROOT / "THIRD_PARTY_NOTICES.md", docs / "THIRD_PARTY_NOTICES.md")
        for path in [tree, *tree.rglob("*")]:
            if path.is_dir():
                path.chmod(0o755)
            elif path.parent != destination:
                path.chmod(0o644)
        candidate = Path(temp) / "package.deb"
        subprocess.run(["dpkg-deb", "--root-owner-group", "--threads-max=1", "-Zgzip", "-z1",
                        "--build", tree, candidate], check=True, timeout=90,
                       env=dict(os.environ, SOURCE_DATE_EPOCH="1704067200", LC_ALL="C"))
        os.link(candidate, archive)
    return archive


def manifest(path, version):
    name = archive_name(version)
    if path.name != name or not 0 < path.stat().st_size <= MAX_BYTES:
        raise ValueError("invalid archive name or size")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return f"HELIOS lab deb v1\n{digest}  {name}\n".encode("ascii")


def authenticate(path, version, public, signature):
    # Verify the exact expected version and bytes before invoking any archive parser.
    with tempfile.TemporaryDirectory() as temp:
        message = Path(temp) / "manifest"
        message.write_bytes(manifest(path, version))
        subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", public, "-rawin",
                        "-in", message, "-sigfile", signature], check=True, timeout=5,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("build", "manifest", "verify"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("version")
    parser.add_argument("--public-key", type=Path)
    parser.add_argument("--signature", type=Path)
    args = parser.parse_args()
    archive = args.directory / archive_name(args.version)
    if args.action == "build":
        print(build(args.directory, args.version))
    elif args.action == "manifest":
        print(manifest(archive, args.version).decode("ascii"), end="")
    else:
        if not args.public_key or not args.signature:
            parser.error("verification requires --public-key and --signature")
        authenticate(archive, args.version, args.public_key, args.signature)


if __name__ == "__main__":
    main()
