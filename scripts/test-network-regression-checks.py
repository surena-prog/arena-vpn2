#!/usr/bin/env python3
"""Host-only tests for the live regression's failure-sensitive checks."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
SCRIPT = (ROOT / 'network-regression.sh').read_text()
TUN = SCRIPT[SCRIPT.index('tun_up() {'):SCRIPT.index('\nping_hint()')]


class Checks(unittest.TestCase):
    def test_tun_probe_never_treats_adb_failure_as_removed(self):
        for output, status, up, down in [
            ('lo\nwlan0\ntun0\n', 0, 0, 1),
            ('lo\nwlan0\n', 0, 1, 0),
            ('', 0, 1, 1),
            ('', 1, 1, 1),
            ('lo\ntun0-extra\n', 0, 1, 0),
        ]:
            shell = f'''serial=emulator
adb() {{ printf '%s' "$FAKE_OUTPUT"; return {status}; }}
{TUN}
tun_up; echo "up=$?"
tun_down; echo "down=$?"
'''
            result = subprocess.run(['bash', '-c', shell], capture_output=True, text=True,
                                    env={**os.environ, 'FAKE_OUTPUT': output}, check=True)
            self.assertEqual(result.stdout, f'up={up}\ndown={down}\n')

    def test_log_attribution(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'log.txt'
            for content, expected in [
                ('12-14 10:00:00.000 E/AndroidRuntime( 42): FATAL EXCEPTION: main\n'
                 '12-14 10:00:00.001 E/AndroidRuntime( 42): Process: com.arena.vpn.debug:vpn, PID: 42\n', 1),
                ('12-14 10:00:00.000 E/AndroidRuntime( 42): Process: com.other, PID: 42\n', 0),
                ('12-14 10:00:00.000 E/AndroidRuntime( 42): Process: com.arena.vpn.debugger, PID: 42\n', 0),
                ('', 2),
            ]:
                path.write_text(content)
                result = subprocess.run(['python3', str(ROOT / 'network-regression-check-log.py'), str(path),
                                         'com.arena.vpn.debug'], capture_output=True)
                self.assertEqual(result.returncode, expected)
            path.unlink()
            result = subprocess.run(['python3', str(ROOT / 'network-regression-check-log.py'), str(path),
                                     'com.arena.vpn.debug'], capture_output=True)
            self.assertEqual(result.returncode, 2)


if __name__ == '__main__':
    unittest.main()
