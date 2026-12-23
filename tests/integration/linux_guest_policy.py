#!/usr/bin/env python3
"""Validate signed service withdrawal, syscall restrictions and BPF cleanup."""
import json
import os
from pathlib import Path
import pwd
import shlex
import subprocess
import tempfile
import time
import uuid

import linux_guest_service as fixture
from linux_guest_delivery import wait_for
from linux_release import envelope


def filters(pid):
    return {
        int(next(line.split()[1] for line in (thread / "status").read_text().splitlines()
                 if line.startswith("Seccomp_filters:")))
        for thread in (Path("/proc") / str(pid) / "task").iterdir()
    }


def main():
    assert os.geteuid() == 0 and fixture.run("systemd-detect-virt", capture=True).strip() == "oracle"
    os.umask(0o077)
    endpoint = str(uuid.uuid4())
    fixture.UNIT_FILE = fixture.UNIT_FILE.with_name("helios-durable@.service")
    unit = fixture.unit(endpoint)
    stage = Path.cwd()
    with tempfile.TemporaryDirectory(dir=stage, prefix="policy.") as work:
        root = Path(work)
        root.chmod(0o711)
        private = root / "private"
        private.mkdir()
        key, public, policy, checkpoint = (private / "operator.key", root / "operator.pub",
                                            root / "service.json", root / "checkpoint")
        fixture.run("openssl", "genpkey", "-algorithm", "ed25519", "-out", key)
        der = subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"], timeout=5)
        assert der.startswith(bytes.fromhex("302a300506032b6570032100")) and len(der) == 44
        public.write_bytes(der[-32:])
        public.chmod(0o644)
        fixture.install(endpoint, stage, True, state_dir=private)
        dropin = Path("/etc/systemd/system") / (unit + ".d")
        config = dropin / "policy-test.conf"
        try:
            fixture.run("systemctl", "stop", unit)
            account = pwd.getpwnam(fixture.USER)
            checkpoint.mkdir(mode=0o700)
            os.chown(checkpoint, account.pw_uid, account.pw_gid)
            base = next(line for line in fixture.UNIT_FILE.read_text().splitlines() if line.startswith("ExecStart="))
            tokens = [endpoint if token == "%i" else token.replace("/%i", "/" + endpoint)
                      for token in shlex.split(base.removeprefix("ExecStart="))]
            args = tokens[1:-1] + ["-seal-collector", "-service-policy", str(policy), "-service-policy-key", str(public),
                                   "-service-policy-state", str(checkpoint), "-service-policy-min", "1", "supervise"]
            now = int(time.time())
            doc = {"endpoint": endpoint, "revision": 1, "not_before": now - 1, "expires": now + 150,
                   "arguments": args}
            policy.write_bytes(envelope(private, key, b"HELIOS linux amd64 service v1", doc))
            policy.chmod(0o644)
            dropin.mkdir(mode=0o755)
            config.write_text("[Service]\nRestart=no\nExecStart=\n"
                              f"ReadWritePaths={checkpoint}\nExecStart={shlex.join([tokens[0], *args])}\n")
            fixture.run("systemctl", "daemon-reload")
            fixture.run("systemctl", "start", unit)
            threads = fixture.live_check(endpoint)
            main_pid = int(fixture.service_property(endpoint, "MainPID"))
            group = fixture.service_property(endpoint, "ControlGroup")
            [child] = {int(pid) for pid in (Path("/sys/fs/cgroup") / group.lstrip("/") / "cgroup.procs").read_text().split()} - {main_pid}
            assert min(filters(child)) > max(filters(main_pid)), "collector filter was not installed on every thread"
            owned = fixture.service_bpf_ids(endpoint)
            assert owned["map"] and owned["prog"]
            before = len(list((fixture.SPOOL_ROOT / endpoint).glob("*.evt")))
            for _ in range(5):
                fixture.run("/usr/bin/true")
            wait_for(lambda: len(list((fixture.SPOOL_ROOT / endpoint).glob("*.evt"))) >= before + 5,
                     8, "sealed collector did not persist the test workload")
            policy.unlink()
            wait_for(lambda: fixture.service_property(endpoint, "ActiveState") == "failed", 15,
                     "the service kept running after the authorization was withdrawn")
            fixture.check_bpf_cleanup(owned)
            denied = subprocess.run(["systemctl", "start", unit], capture_output=True, timeout=10)
            assert denied.returncode != 0 and fixture.service_property(endpoint, "MainPID") == "0"
            print(json.dumps({"signed_policy_withdrawal": True, "restart_denied": True,
                              "sealed_threads_observed": threads, "minimum_new_records": 5, "bpf_cleanup": True}))
        finally:
            config.unlink(missing_ok=True)
            if dropin.exists():
                dropin.rmdir()
            fixture.remove(endpoint, private, True)


if __name__ == "__main__":
    main()
