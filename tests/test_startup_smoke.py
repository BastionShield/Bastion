"""CLI import/argument smoke checks; these never start listeners or create databases."""
import os
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class StartupSmokeTests(unittest.TestCase):
    def run_help(self, script):
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [sys.executable, str(ROOT / script), "--help"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("usage:", result.stdout.lower())

    def test_live_cli_imports_and_help_without_starting_service(self):
        self.run_help("bastion.py")

    def test_demo_cli_imports_and_help_without_starting_service(self):
        self.run_help("demo/launcher.py")


if __name__ == "__main__":
    unittest.main()
