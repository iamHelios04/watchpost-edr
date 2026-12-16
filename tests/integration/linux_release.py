#!/usr/bin/env python3
"""Exercise signed activation and a bounded supervised collector in a private lab."""
import argparse
import base64
import hashlib
import json
import pathlib
import shutil
import subprocess
import tempfile
import time
import uuid

from linux_exec_failures import bpf_ids


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode()


def envelope(root, key, domain, payload):
    data = encode(payload)
    unsigned = root / "unsigned"
    unsigned.write_bytes(domain + b"\0" + data)
    signature = subprocess.check_output(
        ["openssl", "pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", unsigned]
    )
    return encode({
        "payload": base64.b64encode(data).decode(),
        "signature": base64.b64encode(signature).decode(),
    })


def run(agent, spool, release, use_systemd, prior_agent, drop_capabilities, crash_service, stop_service, notify, artifact_only):
    with tempfile.TemporaryDirectory(dir=".") as raw:
        lab = pathlib.Path(raw).resolve()
        key = lab / "signer"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key], check=True)
        public_der = subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"])
        prefix = bytes.fromhex("302a300506032b6570032100")
        assert public_der.startswith(prefix) and len(public_der) == len(prefix) + 32
        public = lab / "trusted"
        public.write_bytes(public_der[len(prefix):])
        root = lab / "installed"
        root.mkdir(mode=0o700)
        command = [release, "-root", root, "-public-key", public]
        expires = int(time.time()) + 120
        audience = "linux/amd64/lab"

        def operation(*args, passes=True):
            p = subprocess.run([*command, *args], capture_output=True, timeout=6)
            assert (p.returncode == 0) == passes, (args, p.returncode, p.stderr)
            return json.loads(p.stdout) if passes else None

        def bundle(version, sequence, collector):
            path = lab / version
            path.mkdir(mode=0o700)
            digests = {}
            for name, source in (("helios-agent", collector), ("helios-labspool", spool)):
                dest = path / name
                shutil.copyfile(source, dest)
                digests[name] = hashlib.sha256(dest.read_bytes()).hexdigest()
            payload = {"audience": audience, "release": version, "sequence": sequence,
                       "expires": expires, "sha256": digests}
            (path / "release.json").write_bytes(envelope(lab, key, b"HELIOS lab release v1", payload))
            return path

        first = bundle("one", 1, prior_agent or agent)
        assert operation("-bundle", first, "install")["active"] == "one"
        bad = bundle("bad", 2, agent)
        with (bad / "helios-agent").open("ab") as f:
            f.write(b"tamper")
        operation("-bundle", bad, "install", passes=False)
        assert operation("verify") == {"active": "one", "high_water": 1}
        second = bundle("two", 2, agent)
        distinct = (first / "helios-agent").read_bytes() != (second / "helios-agent").read_bytes()
        assert not prior_agent or distinct
        scratch = root / ".staged-release"
        scratch.mkdir(mode=0o700)
        (scratch / "helios-agent").write_bytes(b"interrupted")
        assert operation("-bundle", second, "install") == {"active": "two", "previous": "one", "high_water": 2}
        assert not scratch.exists()
        assert (root / "release-two" / "helios-agent").read_bytes() == pathlib.Path(agent).read_bytes()
        operation("-bundle", first, "install", passes=False)

        receipt = None
        restarted = 0
        denied_starts = 0
        if not artifact_only:
            endpoint = "1f7d4b67-091d-4026-a4fc-d481230b45ad"
            unit = f"helios-lab-audit-{uuid.uuid4().hex}.service"
            if use_systemd:
                prefix = [
                    "systemd-run", "--pipe", "--wait", "--collect", "--quiet",
                    "--unit", unit,
                    "--property", "CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_SYS_PTRACE",
                    "--property", "NoNewPrivileges=yes",
                    "--property", "RuntimeMaxSec=18s",
                    "--property", "TimeoutStopSec=4s",
                    "--property", "LimitCORE=0",
                ]
            else:
                prefix = ["setpriv", "--bounding-set=-all,+bpf,+perfmon,+sys_ptrace", "--no-new-privs"]
            if notify:
                prefix.extend(["--property", "Type=notify", "--property", "NotifyAccess=main",
                               "--property", "WatchdogSec=5s", "--property", "TimeoutStartSec=8s"])
                command.append("-systemd-notify")
            if crash_service:
                prefix.extend([
                    "--property", "Restart=on-failure", "--property", "RestartSec=1s",
                    "--property", "StartLimitBurst=2", "--property", "StartLimitIntervalSec=40s",
                ])
            if drop_capabilities:
                command.append("-drop-collector-capabilities")
            before = bpf_ids()
            supervised = subprocess.Popen([
                *prefix, *command, "-endpoint-id", endpoint, "-duration", "6s", "-attempts", "1" if drop_capabilities else "2", "supervise",
            ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            restarted = 0
            try:
                if crash_service:
                    deadline = time.monotonic() + 3
                    while time.monotonic() < deadline:
                        attached = bpf_ids()
                        if attached["link"] - before["link"]:
                            break
                        time.sleep(0.1)
                    else:
                        raise RuntimeError("service had no attached collector before crash")
                    subprocess.run(["systemctl", "kill", "--kill-whom=main", "--signal=SIGKILL", unit],
                                   check=True, timeout=3)
                    deadline = time.monotonic() + 4
                    while time.monotonic() < deadline:
                        raw = subprocess.check_output(
                            ["systemctl", "show", "--property=NRestarts", "--value", unit], timeout=3)
                        restarted = int(raw.strip() or b"0")
                        if restarted == 1:
                            break
                        time.sleep(0.1)
                    else:
                        raise RuntimeError("transient service did not restart after SIGKILL")
                time.sleep(2)
                for _ in range(5):
                    time.sleep(0.4)
                    subprocess.run(["/usr/bin/true"], check=True)
                if notify:
                    timing = subprocess.check_output([
                        "systemctl", "show", "--property=ActiveEnterTimestampMonotonic",
                        "--property=WatchdogTimestampMonotonic", unit,
                    ], timeout=3, text=True)
                    timestamps = {key: int(value) for key, value in
                                  (line.split("=", 1) for line in timing.splitlines())}
                    assert (timestamps["WatchdogTimestampMonotonic"] > timestamps["ActiveEnterTimestampMonotonic"] > 0), timestamps
                if stop_service:
                    subprocess.run(["systemctl", "kill", "--kill-whom=main", "--signal=SIGTERM", unit],
                                   check=True, timeout=3)
                stdout, stderr = supervised.communicate(timeout=14)
            finally:
                if supervised.poll() is None:
                    if use_systemd:
                        subprocess.run(["systemctl", "stop", unit], timeout=7)
                    supervised.kill()
                    supervised.communicate(timeout=4)
            assert supervised.returncode == 0, (supervised.returncode, stderr)
            receipt = json.loads(stdout)
            assert receipt["reconciled"] and receipt["heartbeats"] >= 2 and receipt["attempts"] == 1
            assert receipt["events"] >= 5, receipt
            after = bpf_ids()
            assert not any(after[kind] - before[kind] for kind in after), "residual BPF resources"
            denied = subprocess.run([
                "setpriv", "--bounding-set=-all", "--no-new-privs",
                *(arg for arg in command if arg != "-systemd-notify"),
                "-endpoint-id", endpoint, "-duration", "2s", "-attempts", "2", "supervise",
            ], capture_output=True, timeout=10)
            assert denied.returncode == 1 and json.loads(denied.stdout) == {
                "attempts": 2, "events": 0, "heartbeats": 0, "reconciled": False,
            }, (denied.returncode, denied.stdout, denied.stderr)
            after_denial = bpf_ids()
            assert not any(after_denial[kind] - before[kind] for kind in after_denial), "residual BPF resources"
            denied_starts = 2
        ticket = lab / "rollback"
        payload = {"audience": audience, "from": "two", "to": "one", "sequence": 3, "expires": expires}
        ticket.write_bytes(envelope(lab, key, b"HELIOS lab rollback v1", payload))
        assert operation("-rollback-ticket", ticket, "rollback") == {
            "active": "one", "previous": "two", "high_water": 3,
        }
        operation("-rollback-ticket", ticket, "rollback", passes=False)
        assert (root / "release-one" / "helios-agent").read_bytes() == pathlib.Path(prior_agent or agent).read_bytes()
        print(json.dumps({"signed_install": True, "signed_upgrade": True, "signed_rollback": True,
                          "distinct_binaries": distinct, "interrupted_stage_recovered": True,
                          "tamper_denied": True, "replay_denied": True, "systemd": use_systemd,
                          "supervision": receipt, "denied_start_attempts": denied_starts, "service_restarts": restarted, "graceful_stop": stop_service}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("agent", "spool", "release"):
        parser.add_argument(name, type=lambda path: str(pathlib.Path(path).resolve()))
    parser.add_argument("--systemd", action="store_true")
    parser.add_argument("--drop-capabilities", action="store_true")
    parser.add_argument("--prior-agent", type=lambda path: str(pathlib.Path(path).resolve()))
    parser.add_argument("--crash-service", action="store_true")
    parser.add_argument("--stop-service", action="store_true")
    parser.add_argument("--notify", action="store_true")
    parser.add_argument("--artifact-only", action="store_true",
                        help="test signed activation and rollback without loading a collector")
    args = parser.parse_args()
    if args.artifact_only and (args.systemd or args.drop_capabilities or args.crash_service or args.stop_service or args.notify):
        parser.error("artifact-only checks cannot request supervision")
    if (args.crash_service or args.stop_service or args.notify) and not args.systemd:
        parser.error("service signal tests require --systemd")
    run(args.agent, args.spool, args.release, args.systemd, args.prior_agent, args.drop_capabilities,
        args.crash_service, args.stop_service, args.notify, args.artifact_only)
