#!/usr/bin/env python3
"""Rehearse disk checkpoints by killing only a disposable fixture process."""
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile


def main(binary):
    phases = ("after-file-sync", "after-rename", "after-directory-sync")
    for phase in phases:
        with tempfile.TemporaryDirectory(prefix="helios-checkpoint-") as directory:
            argv = [binary, "-test.run=^TestGuestSpoolCheckpoint$", "-test.v", "-test.timeout=50s"]
            environment = dict(os.environ, HELIOS_GUEST_PHASE=phase, HELIOS_GUEST_SPOOL=directory,
                               HELIOS_GUEST_MODE="arm")
            with subprocess.Popen(argv, env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  bufsize=0) as child:
                try:
                    assert child.stdout.readline() == b"=== RUN   TestGuestSpoolCheckpoint\n"
                    assert select.select([child.stdout], [], [], 5)[0], "checkpoint timed out"
                    assert child.stdout.readline().strip() == f"HELIOS_CHECKPOINT {phase}".encode()
                finally:
                    child.kill()
                    child.wait(timeout=3)
                assert child.returncode == -9, "fixture did not stop at checkpoint"
            environment["HELIOS_GUEST_MODE"] = "recover"
            result = subprocess.run(argv, env=environment, timeout=8, capture_output=True, check=True)
            assert b"recovery verified" in result.stdout
    print(json.dumps({"process_kill_checkpoints_passed": list(phases)}))


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()))
