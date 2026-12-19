"""Exercise packaging gates without importing the product or requiring a local build."""

import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path


class DistributionTests(unittest.TestCase):
    def test_optimized_python_rejects_incomplete_wheel(self):
        checker = Path(__file__).resolve().parents[2] / "tools" / "check_distribution.py"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with zipfile.ZipFile(root / "fixture.whl", "w") as wheel:
                wheel.writestr("synology_dsm/__init__.py", b"")
            with tarfile.open(root / "fixture.tar.gz", "w:gz"):
                pass
            code = """
import runpy, sys
from pathlib import Path
check = runpy.run_path(sys.argv[1])["check_archives"]
check(Path.cwd(), Path.cwd())
"""
            for flags in ([], ["-O"]):
                with self.subTest(flags=flags):
                    result = subprocess.run(
                        [sys.executable, "-I", *flags, "-c", code, str(checker)],
                        cwd=tmp,
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("Missing required package files", result.stderr)

    def test_normalization_preserves_contents_and_removes_owner(self):
        import io
        import runpy

        checker = Path(__file__).resolve().parents[2] / "tools/check_distribution.py"
        normalize = runpy.run_path(str(checker))["normalize_sdist"]
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "fixture.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                member = tarfile.TarInfo("sample/README.md")
                member.uname = member.gname = "dummy"
                member.uid = member.gid = 1234
                member.size = 4
                tar.addfile(member, io.BytesIO(b"demo"))
            normalize(Path(tmp))
            with tarfile.open(archive) as tar:
                (entry,) = tar.getmembers()
                self.assertEqual((entry.uid, entry.gid, entry.uname, entry.gname), (0, 0, "", ""))
                self.assertEqual(tar.extractfile(entry).read(), b"demo")
