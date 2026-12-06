import unittest

from q import diff
from q.finding import Finding


def idx(*fs):
    return {f.id: f for f in fs}


class DiffTest(unittest.TestCase):
    def test_new_changed_resolved(self):
        a = Finding("s", "t", "a", "A", "low", {"v": 1})
        b = Finding("s", "t", "b", "B", "high")
        a2 = Finding("s", "t", "a", "A", "low", {"v": 2})
        c = Finding("s", "t", "c", "C", "critical")
        d = diff.compute(idx(a, b), idx(a2, c))
        self.assertEqual([f.key for f in d.new], ["c"])
        self.assertEqual([f.key for f in d.resolved], ["b"])
        self.assertEqual(len(d.changed), 1)
        self.assertIn('"v":[1,2]', diff.render_md(d, [], False))

    def test_skipped_scanner_is_not_resolved(self):
        a = Finding("s", "t", "a", "A")
        d = diff.compute(idx(a), {}, {("s", "t")})
        self.assertTrue(d.empty)

    def test_no_change_is_one_line(self):
        a = Finding("s", "t", "a", "A")
        out = diff.render_md(diff.compute(idx(a), idx(a)), [], False)
        self.assertEqual(out.count("\n"), 1)


if __name__ == "__main__":
    unittest.main()
