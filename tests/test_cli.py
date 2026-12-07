import json
import subprocess
import sys
import tempfile
import unittest


def run(*args, home):
    return subprocess.run([sys.executable, "-m", "bulla", "--home", home, *args],
                          capture_output=True, text=True, timeout=120)


class CLITests(unittest.TestCase):
    def test_tokenize_detokenize_verify(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            r = run("tokenize", "4111111111111111", "--tenant", "acme", home=d)
            self.assertEqual(r.returncode, 0, r.stderr)
            out = json.loads(r.stdout)
            r = run("detokenize", out["token"], "--tenant", "acme", home=d)
            self.assertEqual(json.loads(r.stdout)["value"], "4111111111111111")
            r = run("verify", "--receipt", json.dumps(out["receipt"]), home=d)
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertTrue(json.loads(r.stdout)["receipt_ok"])
            r = run("detokenize", out["token"], "--tenant", "other", home=d)
            self.assertEqual(r.returncode, 2)

    def test_ff1_refuses_small_domain(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            r = run("tokenize", "12345", "--mode", "ff1", home=d)
            self.assertEqual(r.returncode, 2)
            self.assertIn("domain", r.stderr)

    def test_demo_detects_everything(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            r = run("demo", "--keep", d, home=d)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("all tampering detected", r.stdout)


if __name__ == "__main__":
    unittest.main()
