"""Exercise the non-root runtime boundary in a disposable systemd unit."""
import argparse
import json
import pwd
from pathlib import Path
import select
import subprocess
import uuid

from linux_exec_failures import bpf_ids


def main(binary, user):
    if pwd.getpwnam(user).pw_uid == 0:
        raise ValueError("requires a non-root account")
    unit = f"helios-lab-nonroot-{uuid.uuid4().hex}.service"
    caps = "CAP_BPF CAP_PERFMON CAP_SYS_PTRACE CAP_DAC_READ_SEARCH"
    before = bpf_ids()
    with subprocess.Popen([
        "systemd-run", "--pipe", "--wait", "--collect", "--quiet", "--unit", unit,
        f"--uid={user}", "--property", f"AmbientCapabilities={caps}",
        "--property", f"CapabilityBoundingSet={caps}", "--property", "NoNewPrivileges=yes",
        "--property", "LimitCORE=0", "--property", "RuntimeMaxSec=12s", "--property", "TimeoutStopSec=4s",
        str(Path(binary).resolve()), "-endpoint-id", "aa001122-7788-4999-8abc-001122334455",
        "-duration", "6s", "-health-interval", "1s", "-drop-capabilities",
    ], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            ready, _, _ = select.select([proc.stderr], [], [], 4)
            assert ready, "non-root readiness timed out"
            health = json.loads(proc.stderr.readline())
            assert health["state"] == "running", health
            pid = int(subprocess.check_output(
                ["systemctl", "show", "--property=MainPID", "--value", unit], timeout=2))
            assert pid > 0
            tasks = list(Path(f"/proc/{pid}/task").iterdir())
            assert tasks
            for task in tasks:
                status = dict(x.split(":", 1) for x in (task / "status").read_text().splitlines())
                assert all(int(u) != 0 for u in status["Uid"].split())
                assert all(int(status[k], 16) == 0 for k in ("CapEff", "CapPrm", "CapAmb", "CapInh"))
                assert int(status["NoNewPrivs"]) == 1
            witness = subprocess.Popen(["/usr/bin/true"])
            assert witness.wait(timeout=2) == 0
            rows, reports = proc.communicate(timeout=18)
            events = [json.loads(row) for row in rows.splitlines()]
            states = [json.loads(row) for row in reports.splitlines()]
            assert proc.returncode == 0 and states[-1]["state"] == "stopped" and states[-1]["reconciled"]
            assert any(e["process"]["pid"] == witness.pid and e["type"] == "process.exec" for e in events)
            assert any(h.get("sampled_at") and h.get("kernel") for h in states)
        finally:
            if proc.poll() is None:
                subprocess.run(["systemctl", "stop", unit], timeout=5)
    assert not any(bpf_ids()[kind] - ids for kind, ids in before.items())
    print(json.dumps({"nonroot": True, "threads": len(tasks), "records": len(events), "reconciled": True}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--user", default="helios")
    args = parser.parse_args()
    main(args.binary, args.user)
