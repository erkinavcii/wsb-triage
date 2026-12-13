"""Run a set of samples through a local SafeBox and compare the results with expectations.

The script never opens or runs a sample itself. It only sends each path to the local
SafeBox panel (the same API the panel and the context menu use), waits for the analysis
to finish, and reads the verdict back. Samples are the ones you already keep on the
analysis machine; nothing is downloaded.

Manifest (CSV, UTF-8, header row). Only `path` is required:

    path,password,expected,family,triage_score,triage_family,note
    D:\\bench\\agenttesla.zip,infected,malicious,AgentTesla,10,agenttesla,
    D:\\bench\\7z2501-x64.exe,,benign,,1,,official installer

- expected: malicious / benign (used for detection and false-positive rates)
- family: the family you know the sample belongs to (optional)
- triage_score, triage_family: what a reference sandbox reported for the same SHA-256
  (look the hash up there yourself; optional)

Usage (on the Windows machine where SafeBox runs):

    python tools\\benchmark.py manifest.csv --out bench-results
    python tools\\benchmark.py manifest.csv --dry-run          # only check the manifest

Results: bench-results\\results.csv (one row per sample) and bench-results\\summary.md
(aggregate table, hashes only, safe to publish).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

PORT = int(os.environ.get("SAFEBOX_PORT", "8765"))
TOKEN_FILE = Path(os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_RUNTIME_DIR")
                  or tempfile.gettempdir()) / "SafeBox" / "session.token"
TERMINAL = {"done", "error", "cancelled", "interrupted", "waiting_sandbox"}
LEVEL_RANK = {"green": 0, "pending": 0, "yellow": 1, "red": 2}


# ---------------------------------------------------------------- manifest

def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:          # read only; the file is never executed or opened by a program
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_manifest(path: Path) -> List[Dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as f:
        rows = [{(k or "").strip().lower(): (v or "").strip() for k, v in r.items()} for r in csv.DictReader(f)]
    out: List[Dict[str, str]] = []
    for i, r in enumerate(rows, 2):
        if not r.get("path"):
            raise ValueError(f"line {i}: 'path' is empty")
        exp = r.get("expected", "").lower()
        if exp not in ("", "malicious", "benign"):
            raise ValueError(f"line {i}: expected must be malicious, benign or empty, not {exp!r}")
        r["expected"] = exp
        out.append(r)
    return out


# ---------------------------------------------------------------- SafeBox API

class SafeBox:
    def __init__(self, base_url: str, token: str):
        self.base = base_url.rstrip("/")
        self.token = token

    def _req(self, method: str, path: str, body: Optional[dict] = None) -> Any:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json", "X-SafeBox-Token": self.token})
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def start(self, path: str, password: str, opts: Dict[str, Any]) -> str:
        return self._req("POST", "/api/jobs", {"path": path, "password": password, **opts})["id"]

    def state(self, case_id: str) -> Dict[str, Any]:
        return self._req("GET", f"/api/jobs/{case_id}")


def wait_for(sb: SafeBox, case_id: str, timeout_s: float, poll_s: float = 15.0) -> Dict[str, Any]:
    deadline = time.time() + timeout_s
    st: Dict[str, Any] = {}
    while time.time() < deadline:
        st = sb.state(case_id)
        if st.get("status") in TERMINAL:
            return st
        time.sleep(poll_s)
    st["status"] = "timeout"
    return st


# ---------------------------------------------------------------- scoring

def norm_family(name: str) -> str:
    return "".join(ch for ch in (name or "").lower() if ch.isalnum())


def result_row(entry: Dict[str, str], sha256: str, st: Dict[str, Any], seconds: float) -> Dict[str, Any]:
    v = st.get("verdict") or {}
    fams = [f.get("family", "") for f in v.get("families") or []]
    known = {norm_family(entry.get("family", "")), norm_family(entry.get("triage_family", ""))} - {""}
    return {
        "sha256": sha256,
        "expected": entry.get("expected", ""),
        "status": st.get("status", ""),
        "level": v.get("level", ""),
        "score": v.get("score") if v.get("score") is not None else "",
        "incomplete": bool(v.get("incomplete")),
        "red_count": len(v.get("red") or []),
        "attack": " ".join(t.get("id", "") for t in v.get("attack") or []),
        "families": " ".join(fams),
        "family_match": (any(norm_family(f) in known for f in fams) if known and fams else ""),
        "triage_score": entry.get("triage_score", ""),
        "triage_family": entry.get("triage_family", ""),
        "seconds": round(seconds),
        "case_id": st.get("id", ""),
    }


def _pct(n: int, d: int) -> str:
    return f"{n}/{d} ({100 * n / d:.0f}%)" if d else "n/a"


def summarize(rows: List[Dict[str, Any]], red_threshold: int = 7) -> str:
    """Markdown summary. A sample counts as detected when SafeBox says red or its score >= red_threshold."""
    def detected(r):
        try:
            return r["level"] == "red" or (r["score"] != "" and int(r["score"]) >= red_threshold)
        except (TypeError, ValueError):
            return r["level"] == "red"

    done = [r for r in rows if r["status"] == "done" and not r["incomplete"]]
    mal = [r for r in done if r["expected"] == "malicious"]
    ben = [r for r in done if r["expected"] == "benign"]
    fam_rows = [r for r in done if r["family_match"] != ""]
    tri = [r for r in done if r["triage_score"] not in ("", None) and r["score"] not in ("", None)]
    tri_agree = [r for r in tri if (int(r["triage_score"]) >= red_threshold) == detected(r)]
    diffs = [abs(int(r["score"]) - int(r["triage_score"])) for r in tri]

    lines = [
        "# SafeBox benchmark",
        "",
        f"Samples: {len(rows)}, finished with a complete result: {len(done)}, "
        f"not finished or incomplete: {len(rows) - len(done)}.",
        "",
        "| Measure | Result |",
        "|---|---|",
        f"| Malicious samples detected (red or score ≥ {red_threshold}) | {_pct(sum(map(detected, mal)), len(mal))} |",
        f"| Benign samples wrongly marked (false positives) | {_pct(sum(map(detected, ben)), len(ben))} |",
        f"| Family named correctly (where a family was known and SafeBox named one) | "
        f"{_pct(sum(1 for r in fam_rows if r['family_match']), len(fam_rows))} |",
        f"| Same malicious/clean call as the reference sandbox | {_pct(len(tri_agree), len(tri))} |",
        "| Average score difference from the reference sandbox | "
        + (f"{sum(diffs) / len(diffs):.1f} points" if diffs else "n/a") + " |",
        "",
        "| SHA-256 | Expected | SafeBox | Score | Families | Reference score | Reference family |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(f"| `{r['sha256'][:16]}…` | {r['expected'] or '-'} | {r['level'] or r['status']} | "
                     f"{r['score'] if r['score'] != '' else '-'} | {r['families'] or '-'} | "
                     f"{r['triage_score'] or '-'} | {r['triage_family'] or '-'} |")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- main

def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("manifest", type=Path)
    ap.add_argument("--out", type=Path, default=Path("bench-results"))
    ap.add_argument("--url", default=f"http://127.0.0.1:{PORT}")
    ap.add_argument("--duration", type=int, default=5, help="minutes the sample runs in the sandbox (default 5)")
    ap.add_argument("--timeout", type=int, default=45, help="minutes to wait for one analysis (default 45)")
    ap.add_argument("--offline", action="store_true", help="FakeNet: no internet for the sample")
    ap.add_argument("--https", action="store_true", help="decrypt HTTPS inside the sandbox")
    ap.add_argument("--vt-upload", action="store_true", help="let SafeBox upload unknown files to VirusTotal (off by default)")
    ap.add_argument("--static-only", action="store_true", help="skip the sandbox")
    ap.add_argument("--red-threshold", type=int, default=7)
    ap.add_argument("--dry-run", action="store_true", help="only check the manifest and hash the files")
    a = ap.parse_args(argv)

    entries = read_manifest(a.manifest)
    hashes: List[str] = []
    for e in entries:
        p = Path(e["path"])
        if not p.exists():
            print(f"missing: {p}", file=sys.stderr)
            return 2
        hashes.append(e.get("sha256") or (sha256_of(p) if p.is_file() else ""))
    print(f"{len(entries)} entries OK: "
          f"{sum(e['expected'] == 'malicious' for e in entries)} malicious, "
          f"{sum(e['expected'] == 'benign' for e in entries)} benign")
    if a.dry_run:
        return 0

    token = TOKEN_FILE.read_text(encoding="utf-8").strip() if TOKEN_FILE.exists() else ""
    if not token:
        print("SafeBox is not running (no session token). Start it with Baslat.bat first.", file=sys.stderr)
        return 2
    sb = SafeBox(a.url, token)
    opts = {"run_sandbox": not a.static_only, "duration_min": a.duration, "vt_upload": a.vt_upload,
            "fake_net": a.offline, "network": not a.offline, "decrypt_https": a.https,
            "notify": False, "simulate_user": True}

    a.out.mkdir(parents=True, exist_ok=True)
    rows: List[Dict[str, Any]] = []
    for i, (e, h) in enumerate(zip(entries, hashes), 1):
        print(f"[{i}/{len(entries)}] {h[:16] or e['path']} ...", flush=True)
        t0 = time.time()
        try:
            cid = sb.start(str(Path(e["path"]).resolve()), e.get("password", ""), opts)
            st = wait_for(sb, cid, a.timeout * 60)
        except (urllib.error.URLError, OSError, KeyError, ValueError) as ex:
            st = {"status": f"error: {ex}"}
        rows.append(result_row(e, h, st, time.time() - t0))
        print(f"    -> {rows[-1]['level'] or rows[-1]['status']} {rows[-1]['score']}", flush=True)
        with (a.out / "results.csv").open("w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)

    (a.out / "summary.md").write_text(summarize(rows, a.red_threshold), encoding="utf-8")
    print(f"Wrote {a.out / 'results.csv'} and {a.out / 'summary.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
