"""Write SHA-256 checksums for release artifacts (not signatures)."""
import hashlib
from pathlib import Path
import sys

def checksums(folder):
    folder = Path(folder)
    entries = []
    for path in sorted(folder.iterdir()):
        if path.name == "SHA256SUMS" or not path.is_file():
            continue
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        entries.append(digest.hexdigest() + "  " + path.name)
    if not entries:
        raise ValueError("No release artifacts")
    (folder / "SHA256SUMS").write_text("\n".join(entries) + "\n", encoding="utf-8")
    return entries

if __name__ == "__main__":
    checksums(sys.argv[1])
