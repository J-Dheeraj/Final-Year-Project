"""Check the integrity of a closed archive without executing its contents."""
import argparse
import hashlib
import re
from pathlib import Path

from evidence_io import read_json, save_inventory


def inventory(root):
    files = {}
    runs = {}
    references = set()

    def visit(folder):
        for path in sorted(folder.iterdir()):
            if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
                raise ValueError(f"linked entry: {path}")
            if path.is_dir():
                visit(path)
                continue
            if not path.is_file():
                raise ValueError(f"non-regular entry: {path}")
            name = path.relative_to(root).as_posix()
            if path.name != "manifest.json":
                with path.open("rb") as stream:
                    h = hashlib.sha256()
                    for chunk in iter(lambda: stream.read(65536), b""):
                        h.update(chunk)
                    files[name] = h.hexdigest()
                continue
            raw = path.read_bytes()
            files[name] = hashlib.sha256(raw).hexdigest()
            doc = read_json(raw, path)
            if not isinstance(doc, dict):
                raise ValueError(f"{path}: expected an object")
            case, run = doc.get("cve_id"), doc.get("run_id")
            if not isinstance(case, str) or not re.fullmatch(r"CVE-\d{4}-\d{4,}", case):
                raise ValueError(f"{path}: invalid CVE ID")
            if not isinstance(run, str) or not run.strip():
                raise ValueError(f"{path}: missing run ID")
            artifacts = doc.get("artifacts", {})
            if not isinstance(artifacts, dict):
                raise ValueError(f"{path}: invalid artifact map")
            for field, value in artifacts.items():
                if value is None:
                    continue
                if not isinstance(value, str) or not value or "\\" in value or ":" in value:
                    raise ValueError(f"{path}: invalid reference {field}")
                if any(part in ("", ".", "..") for part in value.split("/")):
                    raise ValueError(f"{path}: unsafe reference {field}")
                if value == "manifest.json" or value.endswith("/manifest.json"):
                    raise ValueError(f"{path}: artifact cannot reference a manifest file")
                references.add((path.parent.relative_to(root) / value).as_posix())
            key = (run, case)
            if key in runs:
                raise ValueError(f"duplicate run and case: {runs[key]}, {name}")
            runs[key] = name

    visit(root)
    if not runs:
        raise ValueError("no manifest.json found")
    missing = references - files.keys()
    if missing:
        raise ValueError(f"missing referenced evidence: {sorted(missing)}")
    return {"schema": "study-archive-v1", "sha256": files}


def verify(current, baseline):
    if not isinstance(baseline, dict) or baseline.get("schema") != current["schema"]:
        raise ValueError("unexpected archive schema")
    old, new = baseline.get("sha256"), current["sha256"]
    if not isinstance(old, dict):
        raise ValueError("missing checksum map")
    if old != new:
        added = sorted(new.keys() - old.keys())
        removed = sorted(old.keys() - new.keys())
        changed = sorted(k for k in old.keys() & new.keys() if old[k] != new[k])
        raise ValueError(f"added={added}, removed={removed}, changed={changed}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--save", type=Path)
    mode.add_argument("--verify", type=Path)
    args = parser.parse_args()
    try:
        root = args.archive.resolve(strict=True)
        baseline = args.save or args.verify
        if baseline.resolve().is_relative_to(root):
            parser.error("keep the checksum inventory outside the archive")
        current = inventory(root)
        if args.save:
            save_inventory(baseline, current)
        else:
            verify(current, read_json(baseline.read_bytes(), baseline))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(f"Checked {len(current['sha256'])} archived files")


if __name__ == "__main__":
    main()
