import runpy
import unittest
from pathlib import Path

check = runpy.run_path(str(Path(__file__).resolve().parents[2] / "tools/check_public_tree.py"))[
    "check"
]


class InventoryTests(unittest.TestCase):
    def test_public_files(self):
        self.assertEqual(check(b"100644 0 0\tREADME.md\0"), 1)

    def test_private_and_linked_files(self):
        for entry in (
            b"100644 0 0\t.env",
            b"100644 0 0\tconfig.local.yaml",
            b"100644 0 0\ttests/fixtures/private/sample.json",
            b"100644 0 0\tsrc/synology_dsm/credentials.key",
            b"120000 0 0\tREADME.md",
            b"160000 0 0\tdocs",
        ):
            with self.assertRaises(ValueError):
                check(entry)
