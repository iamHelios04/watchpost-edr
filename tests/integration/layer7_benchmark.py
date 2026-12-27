"""Bounded local journal timing. No remote destination or endpoint collection."""
import hashlib
import json
from pathlib import Path
import resource
import secrets
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from task_journal import Journal


def run(directory):
    key = secrets.token_bytes(32)
    journal = Journal(directory, key, "synthetic", "fixture")
    durations = []
    start = time.monotonic()
    cpu = time.process_time()
    try:
        for seq in range(3000):
            delay = start + seq/50 - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            record = dict(version="WP-LIVE-1", tenant_id="synthetic", endpoint_id="fixture",
                          root_task_id="worker", event_id=str(seq), event_sha256=hashlib.sha256(str(seq).encode()).hexdigest(),
                          event_type=("file.read", "file.write", "network.connect")[seq % 3])
            before = time.monotonic()
            journal.append(record)
            durations.append((time.monotonic()-before)*1000)
        elapsed = time.monotonic()-start
        used = time.process_time()-cpu
        checkpoint = journal.verify()
    finally:
        journal.close()
    reopened = Journal(directory, key, "synthetic", "fixture")
    try:
        assert reopened.verify(checkpoint)[0] == 3000
    finally:
        reopened.close()
    durations.sort()
    print(json.dumps(dict(seconds=elapsed, records=checkpoint[0], cpu_seconds=used,
                          peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                          p50_ms=durations[1499], p99_ms=durations[2969], max_ms=durations[-1],
                          bytes=(Path(directory)/"journal.db").stat().st_size)))


with tempfile.TemporaryDirectory(dir="build") as directory:
    run(directory)
