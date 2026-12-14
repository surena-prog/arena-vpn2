#!/usr/bin/env python3
"""Exercise the real EXIT handler without requiring Android or an emulator."""
import pathlib
import subprocess
import unittest

SCRIPT = pathlib.Path(__file__).with_name("network-regression.sh").read_text()
CLEANUP = SCRIPT[SCRIPT.index("cleanup() {\n"):SCRIPT.index("\ntrap cleanup EXIT")]


class CleanupTest(unittest.TestCase):
    def run_cleanup(self, status, failures):
        harness = f'''set -u
emulator_pid=123
LOGCAT_CAPTURE_PID=456
serial=test-device
failures={failures}
collect_state() {{ echo collect; }}
kill() {{ echo "kill $*"; }}
wait() {{ echo "wait $*"; }}
adb() {{ echo adb >> "$TRACE"; }}
{CLEANUP}
trap cleanup EXIT
exit {status}
'''
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            import os
            trace = pathlib.Path(directory) / "trace"
            result = subprocess.run(["bash", "-c", harness], text=True, capture_output=True,
                                    env={**os.environ, "TRACE": str(trace)})
            return result, trace.exists()

    def test_success_stops_capture_and_emulator(self):
        result, stopped = self.run_cleanup(0, 0)
        self.assertEqual(result.returncode, 0)
        self.assertNotIn("collect", result.stdout)
        self.assertIn("kill 456", result.stdout)
        self.assertTrue(stopped)

    def test_failure_collects_and_preserves_status(self):
        result, stopped = self.run_cleanup(7, 0)
        self.assertEqual(result.returncode, 7)
        self.assertIn("collect", result.stdout)
        self.assertTrue(stopped)

    def test_recorded_failure_collects_even_on_zero_exit(self):
        result, _ = self.run_cleanup(0, 1)
        self.assertIn("collect", result.stdout)

    def test_exit_handler_not_replaced(self):
        self.assertEqual(SCRIPT.count("trap cleanup EXIT"), 1)
        self.assertNotIn("2>/dev/null || true' EXIT", SCRIPT)


if __name__ == "__main__":
    unittest.main()
