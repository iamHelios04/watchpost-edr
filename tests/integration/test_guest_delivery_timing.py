"""Unprivileged timing regression checks for the disposable guest fixture."""
import io
import os
import json
from contextlib import redirect_stdout
from unittest import TestCase, mock

import linux_guest_delivery as delivery


class DeliveryTiming(TestCase):
    def test_pause_does_not_produce_catch_up_burst(self):
        clock = 0.0
        launches = []
        checks = []

        def sleep(seconds):
            nonlocal clock
            clock += seconds
            if len(launches) == 1:
                clock += 39

        def launch(_argv):
            launches.append(clock)
            proc = mock.MagicMock()
            proc.__enter__.return_value = proc
            proc.wait.return_value = 0
            proc.pid = len(launches)
            return proc

        output = io.StringIO()
        with mock.patch.object(delivery.time, "monotonic", lambda: clock), \
                mock.patch.object(delivery.time, "sleep", sleep), \
                mock.patch.object(delivery.subprocess, "Popen", launch), redirect_stdout(output):
            self.assertEqual(delivery.launches(5, 0.2, lambda: checks.append(len(launches))), set(range(1, 6)))
        self.assertEqual(checks, [0, 1])
        self.assertEqual(json.loads(output.getvalue())["delayed_launch_ms"], 39000)
        self.assertTrue(all(b - a >= 0.189 for a, b in zip(launches, launches[1:])))

    def test_independent_gap_record(self):
        stop = mock.Mock()
        stop.wait.side_effect = [False, False, True]
        output = io.StringIO()
        with mock.patch.object(delivery.time, "monotonic", side_effect=[0, 0.25, 39.25]), redirect_stdout(output):
            delivery.timing_witness(stop)
        gap, summary = map(json.loads, output.getvalue().splitlines())
        self.assertEqual(gap["guest_sample_gap_ms"], 39000)
        self.assertEqual(summary, {"guest_gaps_over_1s": 1, "max_guest_sample_interval_ms": 39000})

    def test_mixed_witness_requires_both_children_and_scope(self):
        records = {}
        for pid in (31, 32):
            for kind in ("process.create", "process.exec", "process.exit", "file.open", "file.read",
                         "file.write", "network.connect", "ipc.pipe", "ipc.socketpair"):
                records[(pid, kind)] = json.dumps({"type": kind, "process": {"pid": pid, "entity_id": str(pid),
                                                               "parent_entity_id": "parent", "ppid": os.getpid()},
                                                  "file": {"inode": "81"},
                                                  "extensions": {"linux": {"cgroup_id": "42"}}})
        delivery.verify_mixed(records, [31, 32], "81", "42")
        with self.assertRaises(AssertionError):
            delivery.verify_mixed(records, [31, 32], "81", "43")
        key = (31, "process.exec")
        original = records[key]
        for field, value in (("entity_id", "reused"), ("parent_entity_id", "other"), ("name", "unexpected")):
            changed = json.loads(original)
            changed["process"][field] = value
            records[key] = json.dumps(changed)
            with self.assertRaises(AssertionError):
                delivery.verify_mixed(records, [31, 32], "81", "42")
        records[key] = original
        del records[(32, "file.write")]
        with self.assertRaises(AssertionError):
            delivery.verify_mixed(records, [31, 32], "81", "42")
