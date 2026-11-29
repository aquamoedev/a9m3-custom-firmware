import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from audit_look_recovery import compare_parts


class ArchiveTest(unittest.TestCase):
    def test_archive_and_segments_have_separate_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "full"
            a, b = root / "a", root / "b"
            a.write_bytes(b"AB")
            b.write_bytes(b"CD")
            archive.write_bytes(b"ABCD")
            expected = hashlib.sha256(b"ABCD").hexdigest()
            layout = [("a", 2), ("b", 2)]
            def check(order=layout):
                return compare_parts(root, archive, order, expected)
            self.assertEqual(check(), expected)
            with self.assertRaises(ValueError):
                check(layout[::-1])
            archive.write_bytes(b"ABCDE")
            with self.assertRaises(ValueError):
                check()
            archive.write_bytes(b"AXCD")
            with self.assertRaises(ValueError):
                check()
            a.write_bytes(b"AX")
            with self.assertRaises(ValueError):
                check()  # archive and segments agree but are not the pinned original
            a.unlink()
            with self.assertRaises(FileNotFoundError):
                check()


if __name__ == "__main__":
    unittest.main()
