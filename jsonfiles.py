"""Small JSON file helpers shared by the pipeline and the verdict engine.

Two kinds of files are read here. The case's own files (state.json, inventory.json) are written by the host. Files in
output/ are written inside the sandbox, where the sample may be administrator: they can be gigabytes long, be a link to
somewhere else, or hold values that crash whatever stores them later. Those go through read_untrusted_*."""
import json
import math
import os
from pathlib import Path
from typing import Any, List


def _read_json(path: Path) -> Any:
    if not path.exists():
        return None
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            return json.load(f)
    except Exception:
        return None


def _write_json(path: Path, data: Any) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    # errors="replace": a lone surrogate in some text must not make the whole analysis unsaveable
    with open(tmp, "w", encoding="utf-8", errors="replace") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


# ------------------------------------------------------------------ files written inside the sandbox
_REPARSE_POINT = 0x400
UNTRUSTED_JSON_MAX = 64 * 1024 * 1024
UNTRUSTED_TEXT_MAX = 1024 * 1024
_MAX_STR = 32768                # the longest command line Windows allows
_MAX_KEY = 200
_MAX_DEPTH = 12
_MAX_NODES = 400_000


def is_link(path: Path) -> bool:
    """True for symbolic links, junctions and every other reparse point (and for a path that cannot be checked)."""
    try:
        st = os.lstat(path)
    except OSError:
        return True
    return os.path.islink(path) or bool(getattr(st, "st_file_attributes", 0) & _REPARSE_POINT)


def is_own_file(path: Path) -> bool:
    """A regular file that is really there: following a link the sample left would read a file of the host."""
    return not is_link(path) and path.is_file()


def clean_untrusted(data: Any) -> Any:
    """A copy of parsed JSON holding only values that can be stored and shown: no NaN / Infinity (invalid JSON for the
    browser), no lone surrogates (cannot be written as UTF-8), no endless texts, no bottomless nesting."""
    left = [_MAX_NODES]

    def walk(v: Any, depth: int) -> Any:
        left[0] -= 1
        if left[0] < 0 or depth > _MAX_DEPTH:
            return None
        if isinstance(v, str):
            return v[:_MAX_STR].encode("utf-8", "replace").decode("utf-8")
        if isinstance(v, bool) or v is None:
            return v
        if isinstance(v, int):
            return v if -(2 ** 63) <= v < 2 ** 63 else None
        if isinstance(v, float):
            return v if math.isfinite(v) else None
        if isinstance(v, list):
            out: List[Any] = []
            for x in v:
                if left[0] <= 0:
                    break
                out.append(walk(x, depth + 1))
            return out
        if isinstance(v, dict):
            return {walk(str(k)[:_MAX_KEY], depth): walk(x, depth + 1) for k, x in v.items() if left[0] > 0}
        return None

    return walk(data, 0)


def read_untrusted_json(path: Path, max_bytes: int = UNTRUSTED_JSON_MAX) -> Any:
    """A JSON file from output/, or None when it is missing, being written, a link, too big or not valid."""
    try:
        if not is_own_file(path) or path.stat().st_size > max_bytes:
            return None
        with open(path, "rb") as f:
            raw = f.read(max_bytes + 1)
        return clean_untrusted(json.loads(raw.decode("utf-8-sig"))) if len(raw) <= max_bytes else None
    except Exception:  # noqa: BLE001 - locked while written, invalid, nested too deep: read again at the next poll
        return None


def read_untrusted_text(path: Path, max_bytes: int = UNTRUSTED_TEXT_MAX) -> str:
    """The first max_bytes of a text file from output/. "" when it cannot be read: Windows locks a file while the
    sandbox writes it, which must not abort the analysis."""
    try:
        if not is_own_file(path):
            return ""
        with open(path, "rb") as f:
            return f.read(max_bytes).decode("utf-8", "replace").strip()
    except OSError:
        return ""
