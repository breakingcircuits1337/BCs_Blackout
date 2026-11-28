import importlib.util
from pathlib import Path
import tempfile
import unittest

import blackout_brand as brand
import release_integrity

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("assemble_release", ROOT / "packaging" / "assemble_release.py")
assembly = importlib.util.module_from_spec(spec)
spec.loader.exec_module(assembly)

class ReleaseTests(unittest.TestCase):
    def test_brand_resources_and_installer_version(self):
        self.assertEqual(brand.PRODUCT, "BC's Blackout")
        self.assertIn("AppVersion=" + brand.VERSION, (ROOT / "packaging/windows.iss").read_text())
        self.assertTrue((ROOT / "blackout-mark.png").read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))
        icon = (ROOT / "packaging/blackout.ico").read_bytes()
        self.assertTrue(icon.startswith(b"\x00\x00\x01\x00"))
        count = int.from_bytes(icon[4:6], "little")
        self.assertEqual(count, 7)
        self.assertEqual([icon[6+16*i] or 256 for i in range(count)], [16,24,32,48,64,128,256])
        self.assertTrue((ROOT / "packaging/blackout.icns").read_bytes().startswith(b"icns"))
        svg = (ROOT / "blackout-mark.svg").read_text(encoding="utf-8")
        self.assertIn("mechanical griffin", svg)
        self.assertNotIn("<script", svg)

    def fixture(self, root):
        names = {"blackout-ubuntu-22.04": "linux-x86_64.tar.gz",
                 "blackout-windows-latest": "windows-amd64.zip",
                 "blackout-macos-latest": "darwin-arm64.tar.gz"}
        for folder, filename in names.items():
            path = root / folder
            path.mkdir(parents=True)
            (path / ("blackout-" + brand.VERSION + "-" + filename)).write_bytes(b"fixture")
            (path / "python-dependencies.cdx.json").write_bytes(b"{}")
            if "windows" in folder:
                (path / ("blackout-" + brand.VERSION + "-windows-setup.exe")).write_bytes(b"fixture")
            release_integrity.checksums(path)

    def test_assembly_and_distinct_sboms(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            stage = root / "stage"
            self.fixture(stage)
            output = root / "release"
            assembly.assemble(stage, output)
            self.assertEqual(len(list(output.iterdir())), 8)
            self.assertTrue((output / "linux-python-dependencies.cdx.json").is_file())
            self.assertTrue((output / "macos-python-dependencies.cdx.json").is_file())
            with self.assertRaises(ValueError):
                assembly.assemble(stage, output)

    def test_tamper_stops_release(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            stage = root / "stage"
            self.fixture(stage)
            path = stage / "blackout-windows-latest" / "python-dependencies.cdx.json"
            path.write_bytes(b"altered")
            with self.assertRaises(ValueError):
                assembly.assemble(stage, root / "release")
            self.assertFalse((root / "release").exists())

if __name__ == "__main__":
    unittest.main()
