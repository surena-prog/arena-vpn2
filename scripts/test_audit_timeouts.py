#!/usr/bin/env python3
"""Device-free tests for reusable-workflow timeout validation."""
import contextlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("audit_lab", Path(__file__).with_name("audit-lab.py"))
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class TimeoutTests(unittest.TestCase):
    def check(self, files):
        with patch.object(audit, "_parsed_workflows", return_value=iter(files.items())):
            with contextlib.redirect_stdout(io.StringIO()):
                return audit.check_timeouts()

    def test_bounded_local_reusable_workflow(self):
        files = {
            ".github/workflows/caller.yml": {"jobs": {"call": {"uses": "./.github/workflows/callee.yml"}}},
            ".github/workflows/callee.yml": {"jobs": {"run": {"timeout-minutes": 18}}},
        }
        self.assertEqual(0, self.check(files))

    def test_timeout_on_caller_is_invalid(self):
        files = {".github/workflows/a.yml": {"jobs": {"call": {
            "uses": "./.github/workflows/b.yml", "timeout-minutes": 10}}},
            ".github/workflows/b.yml": {"jobs": {"run": {"timeout-minutes": 10}}}}
        self.assertEqual(1, self.check(files))

    def test_missing_timeout_in_callee_is_rejected(self):
        files = {".github/workflows/a.yml": {"jobs": {"call": {"uses": "./.github/workflows/b.yml"}}},
                 ".github/workflows/b.yml": {"jobs": {"run": {"runs-on": "ubuntu-latest"}}}}
        self.assertEqual(1, self.check(files))

    def test_unknown_external_and_recursive_workflows_fail_closed(self):
        for target in ("./.github/workflows/missing.yml", "owner/repo/.github/workflows/w.yml@abc", "./.github/workflows/a.yml"):
            with self.subTest(target=target):
                self.assertEqual(1, self.check({".github/workflows/a.yml": {"jobs": {"call": {"uses": target}}}}))

    def test_nested_local_workflows(self):
        files = {".github/workflows/a.yml": {"jobs": {"call": {"uses": "./.github/workflows/b.yml"}}},
                 ".github/workflows/b.yml": {"jobs": {"call": {"uses": "./.github/workflows/c.yml"}}},
                 ".github/workflows/c.yml": {"jobs": {"run": {"timeout-minutes": 5}}}}
        self.assertEqual(0, self.check(files))


if __name__ == "__main__":
    unittest.main()
