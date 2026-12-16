#!/usr/bin/env python3
"""Read-only witness for repeated collection across an authorized guest reboot."""

import argparse
import json
from pathlib import Path
import subprocess
import time
import uuid


def query(*args):
    return subprocess.check_output(args, text=True, timeout=5)


def sample(endpoint, wait):
    unit = f"helios-observe@{endpoint}.service"
    if query("systemctl", "is-enabled", unit).strip() != "enabled":
        raise RuntimeError("guest unit is not enabled")
    owner = query("systemctl", "show", "--property=User", "--value", unit).strip()
    if owner != "helios-sensor":
        raise RuntimeError("guest unit does not use dedicated unprivileged account")
    deadline = time.monotonic() + wait
    receipts = set()
    while time.monotonic() < deadline:
        out = query("journalctl", "-b", "-u", unit, "-o", "json", "--no-pager", "-n", "80")
        for row in out.splitlines():
            entry = json.loads(row)
            try:
                receipt = json.loads(entry.get("MESSAGE", ""))
            except (ValueError, TypeError):
                continue
            if (isinstance(receipt, dict) and receipt.get("reconciled") is True and
                    receipt.get("attempts") == 1 and receipt.get("heartbeats", 0) > 0 and
                    receipt.get("events", 0) > 0 and entry.get("_SYSTEMD_INVOCATION_ID")):
                receipts.add(entry["_SYSTEMD_INVOCATION_ID"])
        if len(receipts) >= 2:
            return {"endpoint": endpoint, "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                    "reconciled_invocations": len(receipts), "user": owner}
        time.sleep(2)
    raise RuntimeError("guest collection did not reconcile two sessions before deadline")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("endpoint", type=uuid.UUID)
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--wait", type=int, default=85, choices=range(1, 121), metavar="1..120")
    args = parser.parse_args()
    if args.endpoint.version != 4:
        parser.error("expected UUIDv4 endpoint")
    current = sample(str(args.endpoint), args.wait)
    if args.previous:
        with args.previous.open() as f:
            prior = json.loads(f.read(4096))
        if (prior["endpoint"] != current["endpoint"] or prior["user"] != current["user"] or
                prior["reconciled_invocations"] < 2 or prior["boot_id"] == current["boot_id"]):
            raise RuntimeError("independent same-endpoint reboot was not witnessed")
        current["reboot_verified"] = True
    print(json.dumps(current, sort_keys=True))


if __name__ == "__main__":
    main()
