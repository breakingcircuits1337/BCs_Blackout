"""Build one native portable desktop bundle on the current OS."""
import argparse
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile

from desktop_core import ASSETS
import blackout_brand as brand

ROOT = Path(__file__).resolve().parent
NAME = brand.EXECUTABLE

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smoke-only", action="store_true", help="Run already built desktop smoke test")
    args = parser.parse_args()
    dist = ROOT / "dist"
    if not args.smoke_only:
        cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onedir",
               "--windowed", "--name", NAME]
        system = platform.system()
        if system in ("Windows", "Darwin"):
            icon = "blackout.ico" if system == "Windows" else "blackout.icns"
            cmd.extend(["--icon", str(ROOT / "packaging" / icon)])
        if system == "Darwin":
            cmd.extend(["--osx-bundle-identifier", "com.breakingcircuits.blackout"])
        for asset in ASSETS:
            cmd.extend(["--add-data", str(ROOT / asset) + ":."])
        cmd.extend(["--hidden-import", "cryptography.hazmat.primitives.ciphers.aead",
                    "--hidden-import", "cryptography.hazmat.primitives.kdf.scrypt",
                    str(ROOT / "desktop_app.py")])
        subprocess.run(cmd, cwd=ROOT, check=True)
    system = platform.system()
    if system == "Darwin":
        bundle = dist / (NAME + ".app")
        executable = bundle / "Contents" / "MacOS" / NAME
    else:
        bundle = dist / NAME
        executable = bundle / (NAME + (".exe" if system == "Windows" else ""))
    subprocess.run([str(executable), "--self-test"], check=True, timeout=120)
    if args.smoke_only:
        return
    release = ROOT / "release"
    release.mkdir(exist_ok=True)
    base = release / ("blackout-" + brand.VERSION + "-" + system.lower() + "-" + platform.machine().lower())
    if system == "Windows":
        shutil.make_archive(str(base), "zip", root_dir=bundle.parent, base_dir=bundle.name)
    else:
        with tarfile.open(str(base) + ".tar.gz", "w:gz") as archive:
            archive.add(bundle, arcname=bundle.name, recursive=True)
    print("Portable bundle built and resource/crypto smoke test passed.")

if __name__ == "__main__":
    main()
