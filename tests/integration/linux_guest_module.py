#!/usr/bin/env python3
"""Positive module lifecycle witness for a snapshot-verified disposable VM."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import uuid

from linux_exec import Session, check

NAME = "helios_lab_lifecycle"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("agent", type=Path)
    parser.add_argument("module", type=Path)
    parser.add_argument("--verified-snapshot", required=True, help="snapshot name or UUID confirmed by the VM operator")
    args = parser.parse_args()
    if not args.verified_snapshot.strip():
        parser.error("a confirmed snapshot reference is required")
    check(os.geteuid() == 0, "requires authorized guest root")
    check(subprocess.check_output(["systemd-detect-virt"], text=True, timeout=3).strip() == "oracle",
          "requires an authorized VirtualBox guest")
    module = args.module.resolve()
    installed = Path("/sys/module") / NAME
    check(module.name == f"{NAME}.ko" and not installed.exists(), "unexpected module or already loaded")
    check(subprocess.check_output(["modinfo", "-F", "name", module], text=True, timeout=3).strip() == NAME,
          "unexpected module identity")
    scope = Path("/sys/fs/cgroup") / f"helios-module-{uuid.uuid4().hex}"
    scope.mkdir()

    def stimulus(command):
        def join():
            (scope / "cgroup.procs").write_text(str(os.getpid()))

        subprocess.run(command, preexec_fn=join, timeout=5, check=True, capture_output=True)

    try:
        with Session(str(args.agent.resolve()), activity_group=scope.name) as session:
            session.ready()
            try:
                stimulus(["insmod", module])
                check(installed.is_dir(), "module initialization was not witnessed")
            finally:
                if installed.exists():
                    stimulus(["rmmod", NAME])
            check(not installed.exists(), "test module remains loaded")
            def events():
                return [e for e in session.events if e.get("type") == "kernel.module_lifecycle"]
            check(session.until(lambda: len(events()) >= 2, 3), "missing module lifecycle records")
            terminal, _ = session.finish()
            check(terminal["state"] == "stopped" and terminal["reconciled"], "module session did not reconcile")
            check([e["action"] for e in events()] == ["formed", "teardown"], "unexpected module actions")
            check(all(e["module"]["name"] == NAME and e["outcome"] == "observed" and
                      e["extensions"]["linux"]["cgroup_id"] == str(scope.stat().st_ino) for e in events()),
                  "module witness metadata did not match")
            print(json.dumps({"formed": 1, "teardown": 1, "module_removed": True, "reconciled": True}))
    finally:
        scope.rmdir()


if __name__ == "__main__":
    main()
