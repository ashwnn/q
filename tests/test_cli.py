import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from q import cli
from q.finding import Finding


class CliTest(unittest.TestCase):
    def run_scan(self, d, findings, extra=""):
        cfg = Path(d) / "q.toml"
        cfg.write_text(f'[settings]\n{extra}\n[[targets]]\nurl = "https://t.test"\n')
        res = ({f.id: f for f in findings}, set(), [])
        buf = io.StringIO()
        with mock.patch.object(cli, "run", return_value=res), redirect_stdout(buf):
            code = cli.main(["-c", str(cfg), "scan"])
        return code, buf.getvalue()

    def test_baseline_then_no_change_then_new(self):
        a = Finding("s", "t.test", "a", "A", "low")
        with tempfile.TemporaryDirectory() as d:
            code, out = self.run_scan(d, [a])
            self.assertEqual(code, 10)
            self.assertIn("baseline", out)
            code, out = self.run_scan(d, [a])
            self.assertEqual((code, out), (0, "q: no changes (1 findings unchanged)\n"))
            code, out = self.run_scan(d, [a, Finding("s", "t.test", "b", "B", "high")])
            self.assertEqual(code, 10)
            self.assertIn("[high] t.test s: B", out)
            self.assertNotIn(": A", out)

    def test_ignore(self):
        a = Finding("s", "t.test", "a", "A", "low")
        with tempfile.TemporaryDirectory() as d:
            code, _ = self.run_scan(d, [a], 'ignore = ["s:a"]')
            self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
