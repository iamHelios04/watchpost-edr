#!/usr/bin/env python3
"""Install, witness and remove one signed service instance on the disposable guest."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import tempfile
import time
import uuid

from linux_exec_failures import bpf_ids
from linux_guest_boot import sample
from linux_release import envelope


UNIT_FILE = Path("/etc/systemd/system/helios-observe@.service")
EXECUTABLE = Path("/usr/local/libexec/helios/helios-labrelease")
TRUST = Path("/etc/helios-lab/release.pub")
INSTANCE_ROOT = Path("/var/lib/helios-lab")
USER = "helios-sensor"


def run(*args, capture=False):
    return subprocess.run(args, text=True, check=True, capture_output=capture, timeout=12).stdout


def unit(endpoint):
    return f"helios-observe@{endpoint}.service"


def install(endpoint, stage):
    for path in (UNIT_FILE, EXECUTABLE, TRUST, INSTANCE_ROOT):
        if path.exists() or path.is_symlink():
            raise RuntimeError(f"installation path already exists: {path}")
    try:
        pwd.getpwnam(USER)
    except KeyError:
        pass
    else:
        raise RuntimeError("dedicated account already exists")

    ids = {kind: sorted(values) for kind, values in bpf_ids().items()}
    parents = (EXECUTABLE.parent.parent, EXECUTABLE.parent, TRUST.parent, INSTANCE_ROOT)
    created = [str(path) for path in parents if not path.exists()]
    manifest = stage / "service-fixture.json"
    with manifest.open("x") as output:
        json.dump({"endpoint": endpoint, "initial_bpf": ids, "created_directories": created,
                   "initial_boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}, output)
    run("useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", USER)
    for name in created:
        path = Path(name)
        path.mkdir(mode=0o755)
        path.chmod(0o755)
    run("install", "-m", "0755", stage / "build/helios-labrelease", EXECUTABLE)
    run("install", "-m", "0644", stage / "packaging/lab/helios-observe@.service", UNIT_FILE)
    root = INSTANCE_ROOT / endpoint
    root.mkdir(mode=0o700)
    user = pwd.getpwnam(USER)
    os.chown(root, user.pw_uid, user.pw_gid)

    with tempfile.TemporaryDirectory() as work:
        directory = Path(work)
        directory.chmod(0o755)
        secret = directory / "secret"
        secret.mkdir(mode=0o700)
        key = secret / "signer"
        run("openssl", "genpkey", "-algorithm", "ED25519", "-out", key)
        public = subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"], timeout=5)
        prefix = bytes.fromhex("302a300506032b6570032100")
        assert public.startswith(prefix) and len(public) == len(prefix) + 32
        with TRUST.open("xb") as output:
            output.write(public[len(prefix):])
        TRUST.chmod(0o644)
        sha = {}
        for name in ("helios-agent", "helios-labspool"):
            artifact = directory / name
            shutil.copyfile(stage / "build" / name, artifact)
            artifact.chmod(0o644)
            sha[name] = hashlib.sha256(artifact.read_bytes()).hexdigest()
        payload = {"audience": "linux/amd64/lab", "release": "guest-one", "sequence": 1,
                   "expires": int(time.time()) + 7200, "sha256": sha}
        signed = directory / "release.json"
        signed.write_bytes(envelope(secret, key, b"HELIOS lab release v1", payload))
        signed.chmod(0o644)
        state = run("runuser", "-u", USER, "--", EXECUTABLE, "-root", root, "-public-key", TRUST,
                    "-bundle", directory, "install", capture=True)
        assert json.loads(state) == {"active": "guest-one", "high_water": 1}
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", unit(endpoint))


def checked_state(endpoint, stage):
    state = json.loads((stage / "service-fixture.json").read_text())
    if state["endpoint"] != endpoint:
        raise RuntimeError("instance did not match fixture state")
    return state


def live_check(endpoint):
    group = run("systemctl", "show", "--property=ControlGroup", "--value", unit(endpoint), capture=True).strip()
    assert group.startswith("/")
    population = Path("/sys/fs/cgroup") / group.lstrip("/") / "cgroup.procs"
    uid = pwd.getpwnam(USER).pw_uid
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        try:
            pids = population.read_text().split()
            if len(pids) != 2:
                time.sleep(0.2)
                continue
            checked = 0
            for pid in pids:
                for task in (Path("/proc") / pid / "task").iterdir():
                    status = dict(line.split(":", 1) for line in (task / "status").read_text().splitlines())
                    assert {int(value) for value in status["Uid"].split()} == {uid}
                    assert int(status["NoNewPrivs"]) == 1
                    checked += 1
                    if any(int(status[name], 16) for name in ("CapEff", "CapPrm", "CapInh", "CapAmb")):
                        break
                else:
                    continue
                break
            else:
                if checked >= 2:
                    return checked
        except FileNotFoundError:
            pass
        time.sleep(0.2)
    raise RuntimeError("non-root zero-capability supervisor and collector not witnessed")


def witness(endpoint, stage, previous):
    checked_state(endpoint, stage)
    checked = live_check(endpoint)
    stim = subprocess.Popen(["bash", "-ec", "for n in {1..40}; do /usr/bin/true; sleep 2; done"])
    try:
        receipt = sample(endpoint, 85)
    finally:
        stim.terminate()
        stim.wait(timeout=4)
    receipt["capability_free_threads"] = checked
    if previous:
        prior = json.loads(previous.read_text())
        assert prior["endpoint"] == endpoint and prior["user"] == USER
        assert prior["boot_id"] != receipt["boot_id"] and prior["reconciled_invocations"] >= 2
        receipt["reboot_verified"] = True
    print(json.dumps(receipt, sort_keys=True))


def remove(endpoint, stage):
    state = checked_state(endpoint, stage)
    owned = {kind: set() for kind in ("map", "prog", "link")}
    group = run("systemctl", "show", "--property=ControlGroup", "--value", unit(endpoint), capture=True).strip()
    if group.startswith("/"):
        try:
            pids = (Path("/sys/fs/cgroup") / group.lstrip("/") / "cgroup.procs").read_text().split()
        except FileNotFoundError:
            pids = []
        for pid in pids:
            try:
                for fd in (Path("/proc") / pid / "fdinfo").iterdir():
                    try:
                        for line in fd.read_text().splitlines():
                            key, sep, value = line.partition(":")
                            if sep and key in {"map_id", "prog_id", "link_id"}:
                                owned[key.split("_")[0]].add(int(value))
                    except FileNotFoundError:
                        continue
            except FileNotFoundError:
                continue
    run("systemctl", "disable", "--now", unit(endpoint))
    ids = bpf_ids()
    assert all(not (values & owned[kind]) for kind, values in ids.items())
    if state["initial_boot"] == Path("/proc/sys/kernel/random/boot_id").read_text().strip():
        assert all(not (values - set(state["initial_bpf"][kind])) for kind, values in ids.items())
    # Only the checked fixture instance and exact files installed by this test.
    UNIT_FILE.unlink()
    EXECUTABLE.unlink()
    TRUST.unlink()
    shutil.rmtree(INSTANCE_ROOT / endpoint)
    for name in reversed(state["created_directories"]):
        Path(name).rmdir()
    run("userdel", USER)
    run("systemctl", "daemon-reload")
    print(json.dumps({"removed": True, "owned_bpf_ids_checked": sum(map(len, owned.values())),
                      "remaining_bpf_counts": {kind: len(values) for kind, values in ids.items()}}))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("install", "witness", "remove"))
    parser.add_argument("endpoint", type=uuid.UUID)
    parser.add_argument("--previous", type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0 or args.endpoint.version != 4 or run("systemd-detect-virt", capture=True).strip() != "oracle":
        parser.error("requires authorized guest root on the disposable VirtualBox VM")
    endpoint = str(args.endpoint)
    stage = Path.cwd()
    if args.mode == "install":
        install(endpoint, stage)
    elif args.mode == "witness":
        witness(endpoint, stage, args.previous)
    else:
        remove(endpoint, stage)


if __name__ == "__main__":
    main()
