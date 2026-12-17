"""Shared strict JSON and write-once storage for offline study evidence."""
import json
from pathlib import Path
from tempfile import NamedTemporaryFile


def reject_constant(value):
    raise ValueError(f"invalid JSON number {value}")


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field {key!r}")
        result[key] = value
    return result


def read_json(raw, path):
    try:
        return json.loads(raw, object_pairs_hook=unique_keys, parse_constant=reject_constant)
    except ValueError as exc:
        raise ValueError(f"{path}: {exc}") from exc


def save_inventory(path, reports):
    """Publish only complete inventories, never overwrite an existing baseline."""
    import os

    payload = json.dumps(reports, indent=2, sort_keys=True, allow_nan=False) + "\n"
    tmp = NamedTemporaryFile(dir=path.parent, delete=False)
    temp = Path(tmp.name)
    try:
        with tmp:
            tmp.write(payload.encode("utf-8"))
        if os.name == "nt":
            temp.rename(path)  # Windows rename refuses an existing destination.
        else:
            os.link(temp, path)
    finally:
        temp.unlink(missing_ok=True)
