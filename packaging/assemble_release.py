"""Validate CI-produced platform packages before creating a draft release."""
import hashlib
from pathlib import Path
import re
import shutil
import sys

# Keep the root module import independent of the current working directory.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import blackout_brand as brand
import release_integrity

PLATFORMS = {"blackout-ubuntu-22.04": "linux", "blackout-windows-latest": "windows",
             "blackout-macos-latest": "macos"}

def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()

def assemble(staging, output):
    staging, output = Path(staging), Path(output)
    if {p.name for p in staging.iterdir()} != set(PLATFORMS):
        raise ValueError("Expected exactly three platform artifact directories")
    if output.exists():
        raise ValueError("Output directory must not already exist")
    planned = []
    for folder_name, label in PLATFORMS.items():
        folder = staging / folder_name
        if folder.is_symlink() or not folder.is_dir():
            raise ValueError("Unexpected artifact directory")
        checksum = folder / "SHA256SUMS"
        if checksum.is_symlink() or not checksum.is_file():
            raise ValueError("Missing platform checksum")
        found = {}
        for line in checksum.read_text(encoding="utf-8").splitlines():
            match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9_.-]*)", line)
            if not match or match[2] in found:
                raise ValueError("Invalid platform checksum manifest")
            found[match[2]] = match[1]
        actual = {p.name for p in folder.iterdir()} - {"SHA256SUMS"}
        if set(found) != actual or "python-dependencies.cdx.json" not in found:
            raise ValueError("Platform artifact set mismatch")
        portable = {"linux": "linux", "windows": "windows", "macos": "darwin"}[label]
        prefix = "blackout-" + brand.VERSION + "-" + portable + "-"
        suffix = ".zip" if label == "windows" else ".tar.gz"
        bundles = [name for name in found if name.startswith(prefix) and name.endswith(suffix)]
        setup = "blackout-" + brand.VERSION + "-windows-setup.exe"
        expected = set(bundles) | {"python-dependencies.cdx.json"}
        if label == "windows":
            expected.add(setup)
        if len(bundles) != 1 or actual != expected:
            raise ValueError("Missing or unexpected platform package")
        for name, expected_digest in sorted(found.items()):
            path = folder / name
            if path.is_symlink() or not path.is_file() or digest(path) != expected_digest:
                raise ValueError("Artifact integrity verification failed")
            dest = label + "-python-dependencies.cdx.json" if name == "python-dependencies.cdx.json" else name
            planned.append((path, dest))
    if len({name for _,name in planned}) != len(planned):
        raise ValueError("Artifact filename collision")
    output.mkdir()
    for source, name in planned:
        shutil.copyfile(source, output / name)
    release_integrity.checksums(output)

if __name__ == "__main__":
    assemble(sys.argv[1], sys.argv[2])
