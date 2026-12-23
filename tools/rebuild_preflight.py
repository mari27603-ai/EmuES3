"""Read-only preflight for a user-supplied game archive."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import zipfile

def inspect_archive(path):
    with zipfile.ZipFile(path) as z:
        entries = z.infolist()
        names = [e.filename.replace("\\", "/") for e in entries]
        unsafe = [n for n in names if PurePosixPath(n).is_absolute()
                  or ".." in PurePosixPath(n).parts or ":" in n]
        executables = [n for n in names if n.lower().endswith("/mk_agp3_final.exe")
                       or n.lower() == "mk_agp3_final.exe"]
        resources = [n for n in names if "data" in n.lower().split("/")[:-1]]
        bad = z.testzip() if not unsafe else None
        return {"entries": len(entries), "uncompressed_bytes": sum(e.file_size for e in entries),
                "unsafe_paths": unsafe, "executables": executables,
                "resource_entries": len(resources), "crc_failed": bad,
                "passed": not unsafe and bad is None and len(executables) == 1 and bool(resources),
                "revision_verified": False}

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("archive", type=Path)
    a = p.parse_args()
    result = inspect_archive(a.archive)
    with a.archive.open("rb") as f:
        result["sha256"] = hashlib.file_digest(f, "sha256").hexdigest()
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["passed"] else 1)
