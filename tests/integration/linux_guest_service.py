#!/usr/bin/env python3
"""Install, witness and remove one signed service instance on the disposable guest."""

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import subprocess
import tempfile
import time
import uuid

from linux_exec import resource_sample
from linux_exec_failures import bpf_ids
from linux_guest_boot import sample
from linux_release import envelope


UNIT_FILE = Path("/etc/systemd/system/helios-observe@.service")
EXECUTABLE = Path("/usr/local/libexec/helios/helios-labrelease")
TRUST = Path("/etc/helios-lab/release.pub")
SPOOL_PROGRAM = EXECUTABLE.with_name("helios-labspool")
SPOOL_KEYS = TRUST.parent / "spool-keys"
SPOOL_ROOT = Path("/var/lib/helios-lab-spool")
INSTANCE_ROOT = Path("/var/lib/helios-lab")
USER = "helios-sensor"


def run(*args, capture=False, timeout=12):
    return subprocess.run(args, text=True, check=True, capture_output=capture, timeout=timeout).stdout


def unit(endpoint):
    return UNIT_FILE.name.replace("@.", f"@{endpoint}.")


def install(endpoint, stage, durable, release_seconds=7200, *, state_dir=None):
    # Check the staging layout before creating accounts or directories.
    artifacts = [stage / "build" / name for name in ("helios-agent", "helios-labrelease")]
    if durable:
        artifacts.append(stage / "build/helios-labspool")
    artifacts.append(stage / "packaging/lab" / UNIT_FILE.name)
    for artifact in artifacts:
        if not artifact.is_file() or artifact.stat().st_size == 0:
            raise RuntimeError(f"missing staged fixture artifact: {artifact}")
    paths = (UNIT_FILE, EXECUTABLE, TRUST, INSTANCE_ROOT)
    if durable:
        paths += (SPOOL_PROGRAM, SPOOL_KEYS, SPOOL_ROOT)
    for path in paths:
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
    manifest = (state_dir if state_dir is not None else stage) / "service-fixture.json"
    with manifest.open("x") as output:
        json.dump({"endpoint": endpoint, "initial_bpf": ids, "created_directories": created,
                   "initial_boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}, output)
    run("useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", USER)
    for name in created:
        path = Path(name)
        path.mkdir(mode=0o755)
        path.chmod(0o755)
    run("install", "-m", "0755", stage / "build/helios-labrelease", EXECUTABLE)
    run("install", "-m", "0644", stage / "packaging/lab" / UNIT_FILE.name, UNIT_FILE)
    if durable:
        SPOOL_KEYS.mkdir(mode=0o700)
        fd = os.open(SPOOL_KEYS / f"{endpoint}.key", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o400)
        with os.fdopen(fd, "wb") as output:
            output.write(os.urandom(32))
        run("install", "-m", "0755", stage / "build/helios-labspool", SPOOL_PROGRAM)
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
                   "expires": int(time.time()) + release_seconds, "sha256": sha}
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



def service_property(endpoint, name):
    return run("systemctl", "show", f"--property={name}", "--value", unit(endpoint), capture=True).strip()


def spool_command(endpoint, command, payload=None, next_key=None, check=True):
    uid = pwd.getpwnam(USER)
    args = [SPOOL_PROGRAM, "-directory", SPOOL_ROOT / endpoint,
            "-max-records", "4096", "-max-bytes", "16777216", "-max-age", "168h"]
    current = (SPOOL_KEYS / f"{endpoint}.key").read_bytes()
    keys = [("-key-fd", current)]
    if next_key is not None:
        keys.append(("-next-key-fd", next_key))
    with ExitStack() as stack:
        fds = []
        for arg, key in keys:
            read_key, write_key = os.pipe()
            stack.callback(os.close, read_key)
            with os.fdopen(write_key, "wb") as output:
                output.write(key)
            args.extend((arg, str(read_key)))
            fds.append(read_key)
        return subprocess.run(
            [*args, command], pass_fds=fds, user=uid.pw_uid, group=uid.pw_gid, input=payload,
            capture_output=True, check=check, timeout=45,
        )

def durable_replay(endpoint, observed_pids=None):
    result = spool_command(endpoint, "replay")
    lines = [json.loads(line) for line in result.stdout.splitlines()]
    assert all(e["host"]["endpoint_id"] == endpoint and e["type"] == "process.exec" for e in lines)
    ids = {e["event_id"] for e in lines}
    assert len(ids) == len(lines) == json.loads(result.stderr)["records"]
    if observed_pids is not None:
        matched = [e["process"]["pid"] for e in lines if e["process"]["pid"] in observed_pids]
        assert len(matched) == len(observed_pids) and set(matched) == observed_pids
    return ids, {e["session_id"] for e in lines}


def durable_witness(endpoint, stage, previous):
    checked_state(endpoint, stage)
    checked = live_check(endpoint)
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if previous:
        prior = json.loads(previous.read_text())
        assert prior["endpoint"] == endpoint and prior["boot_id"] != boot
    invocation = service_property(endpoint, "InvocationID")
    path = SPOOL_ROOT / endpoint
    assert path.stat().st_mode & 0o777 == 0o700
    assert (SPOOL_KEYS / f"{endpoint}.key").stat().st_mode & 0o777 == 0o400
    started = time.monotonic()
    for _ in range(26):
        run("/usr/bin/true")
        time.sleep(1)
    elapsed = time.monotonic() - started
    assert service_property(endpoint, "InvocationID") == invocation
    assert service_property(endpoint, "ActiveState") == "active"
    names = {record.stem.split("-", 1)[1] for record in path.glob("*.evt")}
    assert len(names) >= 26
    if not previous:
        run("systemctl", "kill", "--kill-whom=main", "--signal=SIGKILL", unit(endpoint))
        deadline = time.monotonic() + 18
        while time.monotonic() < deadline:
            if service_property(endpoint, "ActiveState") == "active":
                replacement = service_property(endpoint, "InvocationID")
                if replacement and replacement != invocation:
                    break
            time.sleep(0.4)
        else:
            raise RuntimeError("service did not recover after SIGKILL")
        assert int(service_property(endpoint, "NRestarts")) >= 1
        for _ in range(4):
            run("/usr/bin/true")
            time.sleep(0.3)
    run("systemctl", "stop", unit(endpoint))
    ids, sessions = durable_replay(endpoint)
    assert names <= ids and len(sessions) >= 2
    journal = run("journalctl", "-b", "-u", unit(endpoint), "-o", "cat", "--no-pager", capture=True)
    receipts = [json.loads(line) for line in journal.splitlines() if line.startswith('{"attempts":')]
    terminal = receipts[-1]
    durability = terminal["durability"]
    assert terminal["reconciled"] and terminal["events"] == durability["persisted"]
    assert not durability["unknown_tail"] and durability["unconfirmed"] == 0
    result = {"boot_id": boot, "endpoint": endpoint, "elapsed_seconds": round(elapsed, 2),
              "continuous_invocation": True, "threads_without_capabilities": checked,
              "pre_stop_record_count": len(names), "authenticated_replay_count": len(ids),
              "unique_sessions": len(sessions), "terminal_receipt": terminal}
    if previous:
        before = set((stage / "durable-previous-ids.txt").read_text().splitlines())
        assert before <= ids and len(ids) > len(before)
        result["prior_boot_ids_retained"] = len(before)
    else:
        assert "status=9/KILL" in journal
        result["crash_restart_verified"] = True
        (stage / "durable-previous-ids.txt").write_text("\n".join(sorted(ids)))
        run("systemctl", "start", unit(endpoint))
    print(json.dumps(result, sort_keys=True))



def durable_workload(stage):
    """Repeat a paced synthetic file/localhost/IPC/exec workload for 90 seconds."""
    pids = set()
    host_before = resource_sample(None)
    with tempfile.TemporaryFile(dir=stage) as file, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(2)
        started = time.monotonic()
        overruns = 0
        while time.monotonic() - started < 90:
            slot_start = time.monotonic()
            file.seek(0)
            file.write(b"x")
            file.seek(0)
            assert file.read(1) == b"x"
            a, b = socket.socketpair()
            with a, b, socket.create_connection(listener.getsockname(), timeout=2):
                listener.accept()[0].close()
            child = subprocess.Popen(["/usr/bin/true"])
            assert child.wait(timeout=2) == 0 and child.pid not in pids
            pids.add(child.pid)
            if len(pids) % 25 == 0:
                resource_sample(None)
            remaining = slot_start + 0.2 - time.monotonic()
            if remaining > 0:
                time.sleep(remaining)
            else:
                overruns += 1
    host_after = resource_sample(None)
    ticks, idle = host_after[0] - host_before[0], host_after[1] - host_before[1]
    assert 0 <= idle <= ticks and ticks > 0
    return pids, round(100 * (ticks - idle) / ticks, 3), overruns


def durable_benchmark(endpoint, stage):
    checked_state(endpoint, stage)
    run("systemctl", "stop", unit(endpoint))
    baseline_pids, baseline, baseline_overruns = durable_workload(stage)
    run("systemctl", "start", unit(endpoint))
    invocation = service_property(endpoint, "InvocationID")
    owned = service_bpf_ids(endpoint)
    assert owned["map"] and owned["prog"]
    before = int(service_property(endpoint, "CPUUsageNSec"))
    started = time.monotonic()
    pids, active, active_overruns = durable_workload(stage)
    elapsed = time.monotonic() - started
    assert service_property(endpoint, "InvocationID") == invocation
    cpu = int(service_property(endpoint, "CPUUsageNSec")) - before
    peak = int(service_property(endpoint, "MemoryPeak"))
    run("systemctl", "stop", unit(endpoint))
    ids, _ = durable_replay(endpoint, pids)
    check_bpf_cleanup(owned)
    journal = run("journalctl", "-b", "-u", unit(endpoint), "-o", "cat", "--no-pager", capture=True)
    terminal = [json.loads(line) for line in journal.splitlines() if line.startswith('{"attempts":')][-1]
    durable = terminal["durability"]
    assert terminal["reconciled"] and not durable["unknown_tail"]
    assert durable["kernel"]["submitted"] == durable["collector"]["written"] == durable["persisted"]
    assert durable["kernel"]["reservation_failures"] == durable["kernel"]["discarded"] == durable["unconfirmed"] == 0
    print(json.dumps({"baseline_host_cpu_pct": baseline, "active_host_cpu_pct": active,
                      "delta_host_cpu_percentage_points": round(active - baseline, 3),
                      "baseline_slot_overruns": baseline_overruns, "active_slot_overruns": active_overruns,
                      "service_cpu_pct_one_core": round(100 * cpu / 1e9 / elapsed, 3),
                      "active_seconds": round(elapsed, 2), "service_memory_peak_bytes": peak,
                      "controlled_exec_matched": len(pids), "baseline_controlled_exec": len(baseline_pids),
                      "authenticated_backlog": len(ids),
                      "owned_bpf_ids_cleaned": sum(map(len, owned.values())),
                      "terminal_receipt": terminal}, sort_keys=True))


def durable_rotate(endpoint, stage):
    checked_state(endpoint, stage)
    assert service_property(endpoint, "ActiveState") == "inactive"
    run("systemctl", "start", unit(endpoint))
    run("/usr/bin/true")
    time.sleep(0.7)
    run("systemctl", "stop", unit(endpoint))
    original, _ = durable_replay(endpoint)
    assert original
    next_key = os.urandom(32)
    key_path = SPOOL_KEYS / f"{endpoint}.key"
    staged = key_path.with_suffix(".next")
    fd = os.open(staged, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o400)
    with os.fdopen(fd, "wb") as output:
        output.write(next_key)
        output.flush()
        os.fsync(output.fileno())
    directory = os.open(SPOOL_KEYS, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
        result = spool_command(endpoint, "rotate-key", next_key=next_key)
        assert json.loads(result.stderr)["rotated_records"] == len(original)
        assert spool_command(endpoint, "replay", check=False).returncode != 0
        os.replace(staged, key_path)
        os.fsync(directory)
    finally:
        os.close(directory)
    ids, _ = durable_replay(endpoint)
    assert original == ids
    run("systemctl", "start", unit(endpoint))
    run("/usr/bin/true")
    time.sleep(0.7)
    run("systemctl", "stop", unit(endpoint))
    after, _ = durable_replay(endpoint)
    assert original < after
    print(json.dumps({"rotated_records": len(original), "old_key_rejected": True,
                      "retained_record_ids": len(ids), "new_events_after_service_restart": len(after - original)},
                     sort_keys=True))

def durable_pressure(endpoint, stage):
    checked_state(endpoint, stage)
    if service_property(endpoint, "ActiveState") == "active":
        run("/usr/bin/true")
        time.sleep(0.5)
        run("systemctl", "stop", unit(endpoint))
    assert service_property(endpoint, "ActiveState") == "inactive"
    original, _ = durable_replay(endpoint)
    assert 0 < len(original) < 4095
    template = json.loads(spool_command(endpoint, "replay").stdout.splitlines()[0])
    sample_ids = [str(uuid.uuid4()) for _ in range(4095 - len(original))]
    lines = b"".join(
        json.dumps(dict(template, event_id=identifier), separators=(",", ":")).encode() + b"\n"
        for identifier in sample_ids
    )
    result = spool_command(endpoint, "put", lines)
    assert json.loads(result.stderr)["records"] == len(sample_ids)
    baseline = service_property(endpoint, "InvocationID")
    run("systemctl", "reset-failed", unit(endpoint))
    run("systemctl", "start", "--no-block", unit(endpoint))
    deadline = time.monotonic() + 34
    while time.monotonic() < deadline:
        run("/usr/bin/true")
        if (service_property(endpoint, "ActiveState") == "failed" and
                int(service_property(endpoint, "NRestarts")) == 3):
            break
        time.sleep(0.3)
    else:
        raise RuntimeError("service did not hit the restart limit on a full spool")
    assert service_property(endpoint, "InvocationID") != baseline
    ids, _ = durable_replay(endpoint)
    assert len(ids) == 4096 and original <= ids and set(sample_ids) <= ids
    journal = run("journalctl", "-b", "-u", unit(endpoint), "-o", "cat", "--no-pager", capture=True)
    assert "Start request repeated too quickly." in journal
    receipts = [json.loads(line) for line in journal.splitlines() if line.startswith('{"attempts":')]
    errors = [r for r in receipts if r["durability"].get("failure") == "spool_full"]
    assert len(errors) == 3 and sum(r["durability"]["persisted"] for r in errors) == 1
    assert all(r["durability"]["unconfirmed"] == 1 and r["durability"]["unknown_tail"]
               and not r["reconciled"] for r in errors)
    print(json.dumps({"restart_limit_reached": True, "failed_invocations": len(errors),
                      "authenticated_records": len(ids), "original_records_preserved": len(original),
                      "unconfirmed_appends": sum(r["durability"]["unconfirmed"] for r in errors),
                      "new_records_synced_during_pressure": 1, "unknown_tail_reported": True}, sort_keys=True))

def service_bpf_ids(endpoint):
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
    return owned


def check_bpf_cleanup(owned):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        ids = bpf_ids()
        if all(not (values & owned[kind]) for kind, values in ids.items()):
            return ids
        time.sleep(0.2)
    raise RuntimeError("owned BPF objects remained after service stop")


def remove(endpoint, stage, durable):
    state = checked_state(endpoint, stage)
    owned = service_bpf_ids(endpoint)
    run("systemctl", "disable", "--now", unit(endpoint))
    ids = check_bpf_cleanup(owned)
    if service_property(endpoint, "ActiveState") == "failed":
        run("systemctl", "reset-failed", unit(endpoint))
    if not durable and state["initial_boot"] == Path("/proc/sys/kernel/random/boot_id").read_text().strip():
        assert all(not (values - set(state["initial_bpf"][kind])) for kind, values in ids.items())
    # Only the checked fixture instance and exact files installed by this test.
    UNIT_FILE.unlink()
    EXECUTABLE.unlink()
    TRUST.unlink()
    if durable:
        SPOOL_PROGRAM.unlink()
        (SPOOL_KEYS / f"{endpoint}.key").unlink()
        SPOOL_KEYS.rmdir()
        state_path = SPOOL_ROOT / endpoint
        if state_path.exists():
            shutil.rmtree(state_path)
        if SPOOL_ROOT.exists():
            SPOOL_ROOT.rmdir()
    shutil.rmtree(INSTANCE_ROOT / endpoint)
    for name in reversed(state["created_directories"]):
        Path(name).rmdir()
    run("userdel", USER)
    run("systemctl", "daemon-reload")
    print(json.dumps({"removed": True, "owned_bpf_ids_checked": sum(map(len, owned.values())),
                      "remaining_bpf_counts": {kind: len(values) for kind, values in ids.items()}}))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("install", "witness", "benchmark", "rotate", "pressure", "remove"))
    parser.add_argument("endpoint", type=uuid.UUID)
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--durable", action="store_true")
    args = parser.parse_args()
    if os.geteuid() != 0 or args.endpoint.version != 4 or run("systemd-detect-virt", capture=True).strip() != "oracle":
        parser.error("requires authorized guest root on the disposable VirtualBox VM")
    endpoint = str(args.endpoint)
    stage = Path.cwd()
    if args.durable:
        global UNIT_FILE
        UNIT_FILE = UNIT_FILE.with_name("helios-durable@.service")
    if args.mode == "install":
        install(endpoint, stage, args.durable)
    elif args.mode == "witness":
        if args.durable:
            durable_witness(endpoint, stage, args.previous)
        else:
            witness(endpoint, stage, args.previous)
    elif args.mode == "benchmark":
        if not args.durable:
            parser.error("benchmark mode requires the durable unit")
        durable_benchmark(endpoint, stage)
    elif args.mode == "rotate":
        if not args.durable:
            parser.error("rotation mode requires the durable unit")
        durable_rotate(endpoint, stage)
    elif args.mode == "pressure":
        if not args.durable:
            parser.error("pressure mode requires the durable unit")
        durable_pressure(endpoint, stage)
    else:
        remove(endpoint, stage, args.durable)


if __name__ == "__main__":
    main()
