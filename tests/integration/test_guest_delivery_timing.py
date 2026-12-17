"""Unprivileged timing regression checks for the disposable guest fixture."""
import io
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
