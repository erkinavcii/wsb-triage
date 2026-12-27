"""SafeBox automatic analysis pipeline.

extract -> inventory (hash + Authenticode) -> static (PE/strings) -> VirusTotal -> Windows Sandbox -> report

Each analysis is a "case" folder under cases/:
    input/   sample copy / extracted archive (mapped read-only into the sandbox)
    tools/   monitor script + config (read-only in the sandbox; host writes stop.flag here)
    output/  written by the sandbox: live.json, behavior.json, capture.pcapng, timeline.log
    state.json, inventory.json, report.md
"""
import csv
import hashlib
import hmac
import io
import ipaddress
import json
import math
import os
import re
import secrets
import shutil
import struct
import subprocess
import tempfile
import threading
import time
import traceback
import uuid
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import analyzer
import backend_i18n as bi
import doc_inspect
import mail_inspect
import flare_tools
import intel_client
import patch_diff
import sandbox_manager as sbm
import vt_client
import yara_scanner

# Split out of this file; every name is imported back so pipeline.<name> keeps working.
from addresses import (  # noqa: F401  (re-exported: other modules and the tests use pipeline.<name>)
    ABUSED, ADOBE, _C2_HOST_RX, _C2_KEY_RX, _C2_SKIP_KEY_RX, _C2_URL_RX, CLASS_ABUSED, CLASS_CLOUD, CLASS_TELEMETRY,
    CLASS_UNKNOWN, _clean_ip, _config_c2, domain_class, _FILE_EXT_TAIL, _match, NOISE, _NOISE_DOMAIN_CLASSES,
    SHARED_CLOUD, TELEMETRY, _valid_c2_host,
)
from jsonfiles import (  # noqa: F401  (re-exported: other modules and the tests use pipeline.<name>)
    _read_json, _write_json, clean_untrusted, is_link, is_own_file, read_untrusted_json, read_untrusted_text,
)
from verdict import (  # noqa: F401  (re-exported: other modules and the tests use pipeline.<name>)
    _ADDR_SKIP_CLASSES, _address_crosscheck, _ATTACK_MAP, _attack_techniques, _BASELINE_NOTE, _BROWSER_ENGINE_RX,
    _BROWSER_SERVICE_HOST_RX, _composite_rules, _compute_verdict, compute_verdict, CRACK_FORMAT_CATEGORIES,
    _crack_points, CRACK_SPOOF_TYPES, CRACK_YARA_RULES, _CRASH_CODES, _crash_note, _CRASH_RX, _DOM_TOK_RX,
    _edge_noise, _EDGE_PATH_RX, _EDGE_PROC_NAMES, _EDGE_SHORTCUT_RX, _ENGINE_NOTE, _extract_fakenet_targets,
    _FAKENET_FILE_EXT_SKIP, _FAST_FAIL, _file_has_malware_signals, _flare_files, _flare_findings, _HOST_HDR_RX,
    _host_matches, _INJECT_HOSTS, _install_pending, _INSTALLER_NAME_RX, _installer_never_started,
    _is_windows_bits_job, _is_wsb_noise_dropped_file, _is_wsb_noise_mode_change, _is_wsb_noise_service,
    _is_wsb_noise_task, _KNOWN_BAD_RX, _LAUNCHER_NAME_RX, _MEM_SKIP_CLASSES, _MEM_URL_RX, _MITM_DRIVER_RX, _norm_host,
    _pid, _proc_args, _RANSOM_CMD_RX, _score, _SCRIPT_ENGINE_RX, _SETUP_CANCEL_BTN_RX, _SETUP_DONE_BTN_RX,
    _SETUP_PROMPT_BTN_RX, SEVERE_RX, _split_memory_findings, _TEMP_AUTOSTART_RX, TOOL_RX, _url_findings, _URL_RX,
    _USER_DIR_RX, _WSB_NOISE_DROPPED_RX, _WSB_NOISE_MODE_CHANGE_RX, _WSB_NOISE_SERVICE_RX, _WSB_NOISE_TASK_RX,
)
from reporting import (  # noqa: F401  (re-exported: other modules and the tests use pipeline.<name>)
    collect_iocs, compare_jobs, _csv_safe, escape_html, export_iocs_csv, export_iocs_stix, _HTML_REPORT_WORDS,
    _ioc_text, _proc_tree_lines, render_html_report, _render_inline_md, _render_plain_bold, _SHA256_RE, _stix_escape,
    write_html_report, write_report,
)

BASE_DIR = Path(__file__).parent.resolve()
CASES_DIR = BASE_DIR / "cases"
CASES_DIR.mkdir(parents=True, exist_ok=True)
MONITOR_SCRIPT = BASE_DIR / "sandbox" / "Inside-Sandbox.ps1"
NO_WINDOW = 0x08000000 if os.name == "nt" else 0      # the flag exists only on Windows

ARCHIVE_EXT = {".rar", ".zip", ".7z", ".001", ".cab", ".iso", ".gz", ".tgz", ".tar", ".xz", ".bz2"}
SCRIPT_EXT = {".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".jar", ".msi", ".scr", ".com", ".reg", ".pif"}
DOC_EXT = {".lnk"} | doc_inspect.DOCUMENT_EXT | mail_inspect.MAIL_EXT
# Not programs, but opening them can start one; the sandbox opens them when the sample has nothing better.
OPENABLE_EXT = {".html", ".htm", ".xhtml", ".shtml", ".svg", ".pdf", ".mht", ".mhtml", ".url", ".cpl", ".chm", ".msc"}
RUNNABLE_EXT = SCRIPT_EXT | {".exe", ".dll"} | OPENABLE_EXT
NAME_RX = re.compile(r"crack|patch|activat|keygen|loader|inject|amtlib|genp|unlock|bypass|kms|serial|license", re.I)

STAGES = [
    ("extract", "Dosyayı hazırla / arşivi aç"),
    ("inventory", "Hash & dijital imza"),
    ("static", "Statik analiz (PE, metin izleri)"),
    ("vt", "VirusTotal"),
    ("sandbox", "Windows Sandbox (canlı izleme)"),
    ("report", "Ağ özeti & rapor"),
]

DEFAULT_OPTIONS = {
    "password": "",
    "target": "",
    "target_args": "",
    "dll_export": "",
    "duration_min": 10,
    "network": True,
    # Off: only hashes are looked up. Unknown programs are uploaded to VirusTotal only when the user turns this on.
    "vt_upload": False,
    "max_vt": 12,
    "run_sandbox": True,
    "keep_sandbox_open": False,
    # Delete the disc image extracted on the host (image_root) once the sandbox is closed; a re-run extracts it again
    "delete_image_root": False,
    "show_sandbox_window": False,
    "enable_vgpu": False,
    "decrypt_https": False,
    "url": "",
    "simulate_user": True,
    "notify": True,
    "memory_mb": 4096,
    "run_as_standard_user": False,
    "seed_honeyfiles": True,
    "fake_net": False,
    "run_download": False,          # link mode: run the downloaded file in the sandbox
    # The user advances the installer: window on screen, no auto-clicks, "I finished the install" ends the run a bit later
    "manual_install": False,
    "sandbox_backend": "wsb",
    "vbox_vm": "",
    "vbox_snapshot": "",
    "vbox_user": "",
    "vbox_password": "",
}

COPY_INTO_SANDBOX_MAX_MB = 1024   # samples above this run directly from the read-only mapped folder
MAX_UNPACK_RATIO = 1000            # unpacked/packed above this (and > 1 GB) = zip bomb
DISK_RESERVE_BYTES = 2 * 1024 ** 3  # keep this much free when extracting
TSHARK_TIMEOUT_SEC = 300          # per tshark query; a timeout gives a partial network summary, not a failed analysis
SIGCHECK_BATCH = 500              # files per Authenticode check run
MONITOR_START_SEC = 300           # no sign of the monitor this long after launch -> the sandbox opened but never ran it
# output/ is a folder of the host the sandbox can write to: a sample could fill the disk through it. Well above what the
# monitor writes itself (dumps, downloads, dropped files and screenshots stay under 1.2 GB; the captures are counted by
# the free disk space only).
OUTPUT_FLOOD_BYTES = 2 * 1024 ** 3
OUTPUT_FLOOD_FILES = 3000
OUTPUT_MIN_FREE_BYTES = 2 * 1024 ** 3
MONITOR_DEAD_SEC = 180            # no live.json update for this long while observing -> monitor considered killed
AV_SETTLE_SEC = 3                 # pause before hashing so real-time antivirus can quarantine files first

JOBS: Dict[str, "Job"] = {}
JOBS_LOCK = threading.Lock()
SANDBOX_LOCK = threading.Lock()


class PipelineError(Exception):
    pass


class Cancelled(Exception):
    """Raised at a safe point after the user pressed 'İptal'."""


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ======================================================================== Job
class Job:
    def __init__(self, case_dir: Path, state: Dict[str, Any], password: str = "", vbox_password: str = ""):
        self.case_dir = case_dir
        self.state = state
        self.lock = threading.RLock()
        # Set by request_cancel and never cleared: stops the VirusTotal thread that runs next to the sandbox
        # (the sandbox stage consumes state["cancel_requested"] to finish early with partial results).
        self.cancel_event = threading.Event()
        # Passwords live only in memory: never in state.json, never in API responses.
        self.password = password
        self.vbox_password = vbox_password

    def check_cancel(self) -> None:
        if self.state.get("cancel_requested"):
            raise Cancelled()

    def snapshot(self) -> Dict[str, Any]:
        """Deep copy of the state that is safe to serialize while worker threads keep changing it."""
        for _ in range(20):
            try:
                with self.lock:
                    return json.loads(json.dumps(self.state, ensure_ascii=False))
            except RuntimeError:          # "dictionary changed size during iteration" from an unlocked writer
                time.sleep(0.01)
        with self.lock:
            return json.loads(json.dumps(self.state, ensure_ascii=False))

    @property
    def id(self) -> str:
        return self.state["id"]

    def opt(self, key: str) -> Any:
        return self.state["options"].get(key, DEFAULT_OPTIONS.get(key))

    @property
    def input_dir(self) -> Path:
        """Sample root: the user's own folder (mapped read-only, never copied) or case/input for files/archives."""
        p = self.state.get("input_path")
        return Path(p) if p else self.case_dir / "input"

    @property
    def output_dir(self) -> Path:
        return self.case_dir / "output"

    @property
    def tools_dir(self) -> Path:
        return self.case_dir / "tools"

    @property
    def unpacked_dir(self) -> Path:
        """Extracted installer payloads (MSI/NSIS/SFX) inspected statically without altering sandbox input."""
        return self.case_dir / "unpacked"

    def save(self) -> None:
        snap = self.snapshot()
        with self.lock:
            _write_json(self.case_dir / "state.json", snap)

    def log(self, msg: str) -> None:
        with self.lock:
            self.state["log"].append({"t": datetime.now().strftime("%H:%M:%S"), "msg": msg})
            self.state["log"] = self.state["log"][-300:]
        self.save()

    def stage(self, key: str, status: str, msg: Optional[str] = None) -> None:
        with self.lock:
            st = self.state["stages"][key]
            st["status"] = status
            if msg is not None:
                st["msg"] = msg
            if status == "running" and not st.get("started"):
                st["started"] = _now()
            if status in ("done", "error", "skipped", "unavailable"):
                st["ended"] = _now()
        self.save()

    def summary(self) -> Dict[str, Any]:
        s = self.state
        return {"id": s["id"], "sample": s["sample"], "created": s["created"], "status": s["status"],
                "verdict": (s.get("verdict") or {}).get("level", "pending")}


def _new_state(case_id: str, sample: str, options: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": case_id,
        "sample": sample,
        "created": _now(),
        "status": "running",
        "options": options,
        "stages": {k: {"label": label, "status": "pending", "msg": ""} for k, label in STAGES},
        "log": [],
        "inventory": {},
        "static": [],
        "vt": [],
        "sandbox": {"live": None, "status_text": ""},
        "behavior": None,
        "network": None,
        "verdict": {"level": "pending", "red": [], "notes": []},
    }


_URL_BAD_CHARS = re.compile(r"[\s\x00-\x1f\x7f\"'`<>^|\\{}]")


def parse_url_sample(text: str) -> Optional[str]:
    """A link to analyze instead of a file ("https://..."). Returns the URL, None for a path, or raises for a bad link.
    The URL is passed to Edge inside the sandbox on a command line, so quotes/spaces/backslashes are refused."""
    s = (text or "").strip().strip('"').strip("'")
    if not re.match(r"^[a-z][a-z0-9+.-]*://", s, re.I):
        return None
    u = urlparse(s)
    if u.scheme.lower() not in ("http", "https"):
        raise PipelineError("Sadece http:// ve https:// bağlantıları incelenebilir.")
    if not u.hostname or len(s) > 2000 or _URL_BAD_CHARS.search(s):
        raise PipelineError("Bağlantı geçersiz (boşluk, tırnak ya da ters bölü içeremez; en fazla 2000 karakter).")
    if "@" in (u.netloc or ""):
        raise PipelineError("Kullanıcı adı/şifre içeren bağlantılar kabul edilmiyor (bilgileriniz sandbox'a gitmesin).")
    return s


def create_job(sample_path: str, options: Optional[Dict[str, Any]] = None) -> Job:
    url = parse_url_sample(sample_path)
    src = Path(sample_path.strip().strip('"').strip("'")) if not url else None
    if src is not None and not src.exists():
        raise PipelineError(f"Dosya veya klasör bulunamadı: {src}")
    opts = dict(DEFAULT_OPTIONS)
    opts.update({k: v for k, v in (options or {}).items() if k in DEFAULT_OPTIONS and v is not None})
    if url:
        # Link analysis: the link is opened in Edge inside the sandbox. It needs internet; HTTPS decryption shows the
        # redirect chain and requests (Edge trusts the decryptor's CA); the auto-clicker stays off on web pages.
        opts.update({"url": url, "network": True, "decrypt_https": True, "simulate_user": False, "target": ""})
    try:
        opts["memory_mb"] = max(1024, min(65536, int(opts.get("memory_mb") or 4096)))
    except (TypeError, ValueError):
        opts["memory_mb"] = 4096
    try:
        opts["duration_min"] = max(1, min(180, int(opts.get("duration_min") or 10)))
    except (TypeError, ValueError):
        opts["duration_min"] = 10
    password = opts.pop("password", "") or ""
    opts["has_password"] = bool(password)
    vbox_password = opts.pop("vbox_password", "") or ""
    opts["has_vbox_password"] = bool(vbox_password)
    opts["sandbox_backend"] = "vbox" if opts.get("sandbox_backend") == "vbox" else "wsb"
    safe = re.sub(r"[^\w.-]", "_", (urlparse(url).hostname or "url") if url else src.name)[:40] or "sample"
    case_id = f"{datetime.now().strftime('%Y%m%d-%H%M%S')}_{safe}"
    if (CASES_DIR / case_id).exists():      # two jobs for the same file within one second
        case_id = f"{case_id}_{uuid.uuid4().hex[:4]}"
    case_dir = CASES_DIR / case_id
    for sub in ("input", "output", "tools"):
        (case_dir / sub).mkdir(parents=True, exist_ok=True)
    job = Job(case_dir, _new_state(case_id, url or str(src.resolve()), opts), password, vbox_password=vbox_password)
    if url:
        job.state["mode"] = "url"
    job.save()
    with JOBS_LOCK:
        JOBS[case_id] = job
    threading.Thread(target=run_job, args=(job,), daemon=True, name=f"job-{case_id}").start()
    return job


def get_job(case_id: str) -> Optional[Job]:
    with JOBS_LOCK:
        if case_id in JOBS:
            return JOBS[case_id]
    case_dir = CASES_DIR / case_id
    if not re.fullmatch(r"[\w.-]+", case_id) or not case_dir.is_dir():
        return None
    state = _read_json(case_dir / "state.json")
    if not state:
        return None
    job = Job(case_dir, state)
    with JOBS_LOCK:
        JOBS[case_id] = job
    return job


def is_sample_file(path: Path) -> bool:
    """True if path is a file inside some analysis' sample root (case input folder or the user's mapped folder)."""
    path = Path(path).resolve()
    if not path.is_file():
        return False
    roots = [CASES_DIR.resolve()]
    for d in CASES_DIR.iterdir():
        st = _read_json(d / "state.json") if d.is_dir() else None
        if st and st.get("input_path"):
            roots.append(Path(st["input_path"]).resolve())
    return any(r == path or r in path.parents for r in roots)


_SUMMARIES: Dict[str, Tuple[int, Dict[str, Any]]] = {}      # case id -> (state.json's time, summary)


def list_jobs(limit: int = 300) -> List[Dict[str, Any]]:
    """The newest cases for the panel's list and its search box. Finished cases are read once; keeping every full state
    in memory only for its name and verdict would cost hundreds of MB with many cases."""
    out = []
    for d in sorted((x for x in CASES_DIR.iterdir() if x.is_dir()), reverse=True)[:limit]:
        with JOBS_LOCK:
            live = JOBS.get(d.name)
        if live:
            out.append(live.summary())
            continue
        try:
            stamp = (d / "state.json").stat().st_mtime_ns
        except OSError:
            continue
        kept = _SUMMARIES.get(d.name)
        if not kept or kept[0] != stamp:
            state = _read_json(d / "state.json")
            if not state:
                continue
            try:
                kept = (stamp, Job(d, state).summary())
            except (KeyError, TypeError):
                continue                       # a half-written or very old record must not hide the others
            _SUMMARIES[d.name] = kept
        out.append(kept[1])
    return out


def _close_leftover_environment(case_dir: Path, state: Dict[str, Any], wait_sec: float = 12.0) -> bool:
    """The server stopped (crash, closed window) while a sandbox was open: the sample is still running in there and nobody
    watches it. Closed only when this case's own monitor is writing right now, so a sandbox the user opened is safe."""
    if state.get("options", {}).get("keep_sandbox_open"):
        return False
    live = case_dir / "output" / "live.json"

    def stamp() -> int:
        try:
            return live.stat().st_mtime_ns
        except OSError:
            return 0

    first, deadline = stamp(), time.time() + wait_sec
    if not first:
        return False
    while stamp() == first:                    # the monitor writes every 5 s
        if time.time() >= deadline:
            return False
        time.sleep(0.5)
    if str(state.get("options", {}).get("sandbox_backend") or "") == "vbox":
        sbm.vbox_stop_and_restore(str(state["options"].get("vbox_vm") or ""), str(state["options"].get("vbox_snapshot") or ""))
    else:
        sbm.stop_sandbox(None)
    job = get_job(case_dir.name)
    if job:
        job.log("Sunucu kapandığında açık kalan sandbox bulundu ve kapatıldı.")
    return True


def load_interrupted() -> None:
    """Marks cases that were running when the server stopped, and closes a sandbox one of them left open."""
    for d in CASES_DIR.iterdir():
        state = _read_json(d / "state.json") if d.is_dir() else None
        if state and state.get("status") == "running":
            if ((state.get("stages") or {}).get("sandbox") or {}).get("status") == "running":
                threading.Thread(target=_close_leftover_environment, args=(d, state), daemon=True, name=f"leftover-{d.name}").start()
            state["status"] = "interrupted"
            for st in state["stages"].values():
                if st["status"] == "running":
                    st["status"] = "error"
                    st["msg"] = "Sunucu kapandığı için yarıda kaldı."
            _write_json(d / "state.json", state)


# ======================================================================== runner
def _mark_cancelled(job: Job, current: Optional[str]) -> None:
    job.log("Analiz kullanıcı tarafından iptal edildi.")
    for key, st in job.state["stages"].items():
        if st["status"] in ("pending", "running", "queued", "waiting"):
            job.stage(key, "skipped", "İptal edildi." if key == current or st["status"] != "pending" else "İptal nedeniyle atlandı.")
    job.state["status"] = "cancelled"
    job.state.pop("cancel_requested", None)


def stage_vt_url(job: Job) -> None:
    """VirusTotal's existing report for the link (address only; nothing is submitted)."""
    key = vt_client.get_api_key()
    url = str(job.opt("url") or "")
    if not key:
        job.stage("vt", "skipped", "API anahtarı yok: bağlantı VirusTotal'da sorgulanmadı.")
        return
    job.stage("vt", "running", "Bağlantı VirusTotal'da sorgulanıyor (sadece adres gönderilir)...")
    try:
        res = vt_client.lookup_url(url, key)
    except Exception as e:  # noqa: BLE001 - quota/network: the sandbox part still runs
        job.state["url_vt"] = {"error": str(e)[:200]}
        job.stage("vt", "error", f"VirusTotal sorgusu yapılamadı: {e}")
        return
    job.state["url_vt"] = res or {"not_found": True}
    if not res:
        job.stage("vt", "done", "Bağlantı VirusTotal'da daha önce taranmamış.")
    else:
        job.stage("vt", "done", f"VirusTotal: {res['malicious']} motor zararlı, {res['suspicious']} şüpheli dedi.")


DOWNLOADS_DIR = "downloads"
_DOWNLOAD_RX = re.compile(r"^(?P<idx>\d{2})_(?P<name>[A-Za-z0-9_][A-Za-z0-9_. ()\[\]-]{0,119})\.xdl$")
_DOWNLOAD_MAX = 128 * 1024 * 1024
_XDL_MAX_FILES = 40              # the monitor saves at most 20 downloads and 25 dropped files
_XDL_MAX_TOTAL = 512 * 1024 * 1024


DROPPED_DIR = "dropped"
# Folders in the case folder that hold files brought out of the sandbox (the panel may preview them).
EXTRACTED_DIRS = ("downloads", "dropped", "scriptblocks")


def _collect_xdl(job: Job, out: Path, subdir: str, dest_name: str) -> List[Path]:
    """Files the monitor copied out XOR-encoded (output/<subdir>/NN_name.xdl): link downloads or files the sample
    dropped. Decoded into the case folder (never next to the user's files) for static analysis; never run on the
    host. The host antivirus may remove a decoded file: that is reported, not hidden."""
    d = out / subdir
    got: List[Path] = []
    if not d.is_dir() or is_link(d):
        return got
    dest = job.case_dir / dest_name
    total = 0
    try:
        for p in sorted(d.iterdir()):
            m = _DOWNLOAD_RX.match(p.name)
            if not m or not is_own_file(p) or p.stat().st_size > _DOWNLOAD_MAX:
                continue
            total += p.stat().st_size
            if len(got) >= _XDL_MAX_FILES or total > _XDL_MAX_TOTAL:
                break
            dest.mkdir(exist_ok=True)
            target = dest / f"{m.group('idx')}_{m.group('name')}"
            target.write_bytes(_xor_decode(p.read_bytes(), MEMDUMP_KEY))
            _mark_from_internet(target)
            got.append(target)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return got


def _collect_downloads(job: Job, out: Path) -> List[Path]:
    return _collect_xdl(job, out, DOWNLOADS_DIR, "downloads")


def _analyze_extracted(job: Job, paths: List[Path], tag: str, state_key: str, vt_lookup: bool) -> None:
    """Static analysis + signatures + family/config (+ VirusTotal hash lookup) for files brought out of the sandbox;
    results join the normal static list (marked [tag]) so the usual verdict rules apply."""
    if not paths:
        return
    job.stage("sandbox", "running", f"{len(paths)} dosya ({tag}) inceleniyor (çalıştırılmadan)...")
    time.sleep(AV_SETTLE_SEC)                     # give the host antivirus its chance, then see what is left
    sigs: Dict[str, Dict[str, str]] = {}
    try:
        sigs, _ = check_signatures(job.case_dir, [str(p) for p in paths if p.exists()])
    except Exception as e:  # noqa: BLE001
        job.log(f"{tag} dosyaların imzası kontrol edilemedi: {e}")
    items, results = [], []
    for p in paths[:25]:
        name = p.name[3:]
        item: Dict[str, Any] = {"name": name, "size": p.stat().st_size if p.exists() else 0}
        if not p.exists():
            item["missing"] = True
            items.append(item)
            continue
        item["sha256"] = hashlib.sha256(p.read_bytes()).hexdigest()
        try:
            res = analyzer.analyze_single_file(str(p), sigs.get(str(p)) or {"status": "Unknown", "message": "", "signer": "", "issuer": ""})
            res["rel"] = f"[{tag}] {name}"
            results.append(res)
        except Exception as e:  # noqa: BLE001
            job.log(f"{tag} dosya incelenemedi ({name}): {e}")
        items.append(item)
    job.state[state_key] = items
    job.state["static"] = sorted((job.state.get("static") or []) + results, key=lambda x: -x["risk_score"])
    extracted_too_big: List[str] = []
    flare_cands = _flare_candidates(results, FLARE_EXTRACTED_MAX_FILES, extracted_too_big)
    if extracted_too_big:
        with job.lock:
            fl_state = job.state.setdefault("flare", {})
            fl_state["too_big"] = (fl_state.get("too_big") or []) + extracted_too_big
    if flare_cands and flare_available():
        job.stage("sandbox", "running", f"{tag} dosyalar capa / FLOSS ile inceleniyor ({len(flare_cands)})...")
        run_flare(job, flare_cands, FLARE_EXTRACTED_BUDGET_SEC, append=True)
    if config_extractor_available():
        cands = [{"label": r["rel"], "path": r["file_path"]} for r in results
                 if (r.get("pe_info") or {}).get("is_pe") and Path(r["file_path"]).stat().st_size <= _FAMILY_MAX_BYTES]
        fam = run_config_extractor(cands) if cands else {"ok": True, "results": []}
        if fam.get("ok"):
            hits = [r for r in fam.get("results") or [] if r.get("families") or r.get("generic")]
            st = job.state.setdefault("families", {"status": "done"})
            st["status"] = "done"
            st["static"] = (st.get("static") or []) + hits
    key = vt_client.get_api_key() if vt_lookup else ""
    if key:
        for item in items:
            if not item.get("sha256"):
                continue
            e = {"rel": f"[{tag}] {item['name']}", "sha256": item["sha256"], "size": item["size"], "status": "Sırada",
                 "result": None, "gui_url": f"https://www.virustotal.com/gui/file/{item['sha256']}"}
            try:
                e["result"] = vt_client.lookup(item["sha256"], key)
                e["status"] = "VT'de kayıtlı" if e["result"] else f"VT'de yok ({tag} dosya; yüklenmedi)"
            except Exception as ex:  # noqa: BLE001
                e["status"] = f"Hata: {ex}"
            job.state.setdefault("vt", []).append(e)
    job.log(f"{tag} dosyalar: {', '.join(d['name'] + (' (kayboldu)' if d.get('missing') else '') for d in items)}")


def _analyze_downloads(job: Job, paths: List[Path]) -> None:
    _analyze_extracted(job, paths, "indirilen", "downloads", vt_lookup=True)


_SCRIPTBLOCK_MAX_FILE = 4 * 1024 * 1024
# Blocks powershell.exe itself runs around -Command / -EncodedCommand (seen live: "$global:?" for the exit status).
_POWERSHELL_HOST_BLOCKS = {"$global:?", "prompt", "exit $LASTEXITCODE"}


def _analyze_scriptblocks(job: Job, out: Path) -> None:
    """PowerShell script blocks (event 4104) the sample's PowerShell processes ran, as PowerShell saw them after its own
    decoding: obfuscated / -EncodedCommand scripts arrive as plain code. Each goes through the normal static analysis
    (deobfuscation, YARA, string rules). scriptblocks.json is written inside the sandbox: untrusted data."""
    p = out / "scriptblocks.json"
    data = read_untrusted_json(p, _SCRIPTBLOCK_MAX_FILE)
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return
    dest = job.case_dir / "scriptblocks"
    blocks, results = [], []
    for i, b in enumerate([x for x in data if isinstance(x, dict)][:100]):
        text = b.get("Text")
        if not isinstance(text, str) or not text.strip() or text.strip() in _POWERSHELL_HOST_BLOCKS:
            continue
        pid = b.get("Pid") if isinstance(b.get("Pid"), int) else 0
        dest.mkdir(exist_ok=True)
        f = dest / f"{i:02d}_pid{pid}.ps1"
        f.write_text(text[:524288], encoding="utf-8")
        _mark_from_internet(f)
        blocks.append({"pid": pid, "path": str(b.get("Path") or "")[:300], "chars": len(text),
                       "parts": b.get("Parts") if isinstance(b.get("Parts"), int) else 1, "preview": text[:300]})
        try:
            res = analyzer.analyze_single_file(str(f), {"status": "NotSigned", "message": "", "signer": "", "issuer": ""})
            res["rel"] = f"[PowerShell betiği] pid {pid} #{i + 1}"
            results.append(res)
        except Exception as e:  # noqa: BLE001
            job.log(f"PowerShell betiği incelenemedi (#{i + 1}): {e}")
    job.state["scriptblocks"] = blocks
    if results:
        job.state["static"] = sorted((job.state.get("static") or []) + results, key=lambda x: -x["risk_score"])
    if blocks:
        job.log(f"Örneğin PowerShell süreçleri {len(blocks)} betik bloğu çalıştırdı (4104); çözülmüş hâlleri incelendi.")


def _start_vt_thread(job: Job) -> threading.Thread:
    """VirusTotal lookups next to the sandbox. The sandbox does not use their results, and the free API allows only
    4 requests a minute, so 16 files used to delay the sandbox by ~4 minutes. Errors stay in the VT stage."""
    def worker():
        try:
            stage_vt(job, stop=job.cancel_event)
        except Cancelled:
            job.stage("vt", "skipped", "İptal edildi.")
        except Exception as e:  # noqa: BLE001 - reported on the stage; the sandbox result is still worth keeping
            job.log(f"HATA (vt): {e}")
            job.stage("vt", "error", str(e))
            traceback.print_exc()
        finally:
            compute_verdict(job)
    th = threading.Thread(target=worker, name=f"vt-{job.id}", daemon=True)
    th.start()
    return th


def _join_vt_thread(job: Job, th: threading.Thread) -> None:
    if th.is_alive():
        job.stage("report", "running", "VirusTotal sonuçları bekleniyor (sandbox bitti)...")
        job.log("Sandbox bitti; rapor için VirusTotal sorgularının bitmesi bekleniyor.")
    while th.is_alive():
        th.join(1)


# ---------------------------------------------------------------- capa / FLOSS (flare_tools)
FLARE_MAX_FILES = 4                 # riskiest unsigned programs of the sample
FLARE_BUDGET_SEC = 600              # runs next to the sandbox (10 minutes by default)
FLARE_EXTRACTED_MAX_FILES = 2       # files brought out of the sandbox (downloads, dropped)
FLARE_EXTRACTED_BUDGET_SEC = 300


def flare_available() -> bool:
    return flare_tools.capa_available() or flare_tools.floss_available()


def _flare_candidates(results: List[Dict[str, Any]], limit: int, too_big: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """Unsigned / broken-signature programs small enough for capa, riskiest first. Validly signed files are left out:
    capa lists dozens of capabilities for any real program. Larger ones are named in too_big (they would only time out)."""
    out: List[Dict[str, Any]] = []
    for st in sorted(results, key=lambda x: -(x.get("risk_score") or 0)):
        if not (st.get("pe_info") or {}).get("is_pe") or (st.get("signature") or {}).get("status") == "Valid":
            continue
        path = st.get("file_path")
        if not path or not Path(path).is_file():
            continue
        label = st.get("rel") or Path(path).name
        size = int(st.get("file_size") or 0)
        if size > flare_tools.CAPA_MAX_BYTES:
            if too_big is not None and len(too_big) < 20:
                too_big.append(label)
            continue
        out.append({"label": label, "path": path, "size": size})
        if len(out) >= limit:
            break
    return out


def _floss_extras(floss: Dict[str, Any]) -> None:
    """String rules over the strings FLOSS rebuilt, and the addresses among them."""
    text = "\n".join(str(x) for k in ("decoded", "stack", "tight") for x in floss.get(k) or [])
    floss["findings"] = analyzer.match_string_signatures(text) if text else []
    floss["urls"] = flare_tools.floss_urls(floss)


def run_flare(job: Job, cands: List[Dict[str, Any]], budget: int, append: bool = False) -> None:
    def should_stop() -> bool:
        return job.cancel_event.is_set() or bool(job.state.get("cancel_requested"))

    def progress(msg: str) -> None:
        with job.lock:
            job.state.setdefault("flare", {})["msg"] = msg

    with job.lock:
        fl = job.state.setdefault("flare", {})
        fl["status"] = "running"
        fl["msg"] = f"{len(cands)} dosya inceleniyor..."
    t0 = time.monotonic()
    res = flare_tools.analyze_files(cands, job.case_dir / "flare", should_stop, budget, progress)
    for r in res:
        if (r.get("floss") or {}).get("status") == "done":
            _floss_extras(r["floss"])
    with job.lock:
        fl = job.state.setdefault("flare", {})
        fl["files"] = ((fl.get("files") or []) if append else []) + res
        fl["status"] = "done"
        fl["msg"] = f"{len(fl['files'])} dosya incelendi ({int(time.monotonic() - t0)} sn)."
        fl["capa"] = flare_tools.capa_available()
        fl["floss"] = flare_tools.floss_available()
    job.log("capa / FLOSS: " + ", ".join(
        f"{r['label']} (capa {(r.get('capa') or {}).get('status', '-')}, FLOSS {(r.get('floss') or {}).get('status', '-')})"
        for r in res))


def stage_flare(job: Job) -> None:
    if not flare_available():
        job.state["flare"] = {"status": "unavailable"}
        return
    too_big: List[str] = []
    cands = _flare_candidates(job.state.get("static") or [], FLARE_MAX_FILES, too_big)
    if not cands:
        job.state["flare"] = {"status": "done", "files": [], "too_big": too_big,
                              "msg": "İmzasız programlar capa / FLOSS için çok büyük." if too_big else "İmzasız program yok; capa / FLOSS gerekmedi."}
        return
    job.state["flare"] = {"too_big": too_big}
    run_flare(job, cands, FLARE_BUDGET_SEC, append=True)


def _start_flare_thread(job: Job) -> threading.Thread:
    """capa / FLOSS take minutes; they run next to VirusTotal and the sandbox and are awaited before the report."""
    def worker():
        try:
            stage_flare(job)
        except Exception as e:  # noqa: BLE001 - optional step; never fail the analysis
            job.log(f"capa / FLOSS hata verdi: {e}")
            with job.lock:
                job.state["flare"] = {"status": "error", "error": str(e)[:300]}
            traceback.print_exc()
        finally:
            compute_verdict(job)
            job.save()
    th = threading.Thread(target=worker, name=f"flare-{job.id}", daemon=True)
    th.start()
    return th


def _join_flare_thread(job: Job, th: Optional[threading.Thread]) -> None:
    if th is None:
        return
    if th.is_alive():
        job.stage("report", "running", "capa / FLOSS sonuçları bekleniyor...")
    while th.is_alive():
        th.join(1)


def run_job(job: Job) -> None:
    current = None
    vt_thread: Optional[threading.Thread] = None
    flare_thread: Optional[threading.Thread] = None
    try:
        if job.state.get("mode") == "url":
            for key in ("extract", "inventory", "static"):
                job.stage(key, "skipped", "Bağlantı analizi: dosya yok (indirilen dosyalar sandbox'tan sonra incelenir).")
            current = "vt"
            stage_vt_url(job)
            compute_verdict(job)
        for key, fn in (() if job.state.get("mode") == "url" else
                        (("extract", stage_extract), ("inventory", stage_inventory), ("static", stage_static))):
            job.check_cancel()
            current = key
            fn(job)
            compute_verdict(job)
        if job.state.get("mode") != "url":
            flare_thread = _start_flare_thread(job)
        job.check_cancel()
        if job.state.get("mode") == "url":
            current = "sandbox"
            if job.opt("run_sandbox"):
                stage_sandbox(job)
            else:
                job.stage("sandbox", "waiting", "Hazır. Bağlantıyı izole ortamda açmak için 'Sandbox'ta Çalıştır' butonuna basın.")
        elif job.opt("run_sandbox"):
            vt_thread = _start_vt_thread(job)
            current = "sandbox"
            stage_sandbox(job)
            _join_vt_thread(job, vt_thread)
        else:
            current = "vt"
            stage_vt(job)
            compute_verdict(job)
            job.check_cancel()
            current = "sandbox"
            job.stage("sandbox", "waiting", "Hazır. Örneği izole ortamda çalıştırmak için 'Sandbox'ta Çalıştır' butonuna basın.")
        current = "report"
        _join_flare_thread(job, flare_thread)
        stage_report(job)
        job.state["status"] = "waiting_sandbox" if job.state["stages"]["sandbox"]["status"] == "waiting" else "done"
    except Cancelled:
        job.cancel_event.set()
        for th in (vt_thread, flare_thread):
            if th is not None:
                th.join(30)
        _mark_cancelled(job, current)
    except Exception as e:
        job.log(f"HATA ({current}): {e}")
        if current:
            job.stage(current, "error", str(e))
        if vt_thread is not None or flare_thread is not None:
            if vt_thread is not None:
                _join_vt_thread(job, vt_thread)          # VirusTotal results are still useful after a sandbox error
            _join_flare_thread(job, flare_thread)
            if job.state["stages"]["report"]["status"] == "running":
                job.stage("report", "pending", "")
        job.state["status"] = "error"
        traceback.print_exc()
    finally:
        try:
            compute_verdict(job)
        except Exception as e:  # noqa: BLE001 - the state must be saved, or the analysis shows as running forever
            traceback.print_exc()
            job.log(f"Sonuç hesaplanamadı: {e}")
        job.save()
        if job.state.get("status") in ("done", "waiting_sandbox", "error"):
            _maybe_notify_job(job)


_NOTIFY_PS = (
    "Add-Type -AssemblyName System.Windows.Forms, System.Drawing; "
    "$n = New-Object System.Windows.Forms.NotifyIcon; "
    "$ic = $env:SAFEBOX_NOTIFY_ICON; "
    "$n.Icon = if ($ic -eq 'Error') { [System.Drawing.SystemIcons]::Error } "
    "elseif ($ic -eq 'Warning') { [System.Drawing.SystemIcons]::Warning } "
    "else { [System.Drawing.SystemIcons]::Information }; "
    "$n.BalloonTipIcon = $ic; "
    "$n.BalloonTipTitle = [string]$env:SAFEBOX_NOTIFY_TITLE; "
    "$n.BalloonTipText = [string]$env:SAFEBOX_NOTIFY_MSG; "
    "$n.Visible = $true; $n.ShowBalloonTip(7000); Start-Sleep -Seconds 7; $n.Dispose()"
)


_NOTIFY_ALLOW = True


def notify_desktop(title: str, message: str, level: str = "info") -> bool:
    """Fires a non-blocking Windows system tray notification using constant PowerShell + env vars."""
    if os.name != "nt" or not _NOTIFY_ALLOW:
        return False
    icon = {"red": "Error", "error": "Error", "yellow": "Warning", "warning": "Warning"}.get(level, "Info")
    env = os.environ.copy()
    env["SAFEBOX_NOTIFY_TITLE"] = re.sub(r"[\r\n\x00]+", " ", str(title or "SafeBox"))[:80]
    env["SAFEBOX_NOTIFY_MSG"] = re.sub(r"[\r\n\x00]+", " ", str(message or ""))[:220]
    env["SAFEBOX_NOTIFY_ICON"] = icon
    try:
        subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", _NOTIFY_PS],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=NO_WINDOW,
        )
        return True
    except OSError:
        return False


def _maybe_notify_job(job: Job) -> None:
    if not job.opt("notify"):
        return
    s = job.snapshot()
    v = s.get("verdict") or {}
    lvl = v.get("level") or "pending"
    sample_name = Path(s.get("sample") or "örnek").name
    st = s.get("status")
    if lvl == "red":
        first = (v.get("red") or ["Kırmızı bayrak tespit edildi"])[0]
        notify_desktop(f"SafeBox KRİTİK: {sample_name}", first, level="red")
    elif st == "error":
        notify_desktop(f"SafeBox hata: {sample_name}", "Analiz hata ile sonlandı; ayrıntılar için panele bakın.", level="error")
    elif lvl == "yellow":
        first = (v.get("notes") or [("Crack/lisans müdahalesine özgü değişiklikler: " + v["crack"][0]) if v.get("crack") else "İncelenmesi gereken bulgular var"])[0]
        notify_desktop(f"SafeBox inceleme: {sample_name}", first, level="yellow")
    elif st == "done":
        notify_desktop(f"SafeBox tamamlandı: {sample_name}", "Otomatik kontroller kırmızı bayrak bulmadı.", level="info")


def request_cancel(job: Job) -> None:
    """Stops a running analysis at the next safe point. A running sandbox is ended early (results so far are kept)."""
    with job.lock:
        if job.state["status"] != "running":
            raise PipelineError("Bu analiz çalışmıyor.")
        job.state["cancel_requested"] = True
        job.cancel_event.set()
    if job.state["stages"]["sandbox"]["status"] == "running":
        request_stop(job)
    job.log("İptal isteği alındı.")


def delete_job(case_id: str) -> None:
    job = get_job(case_id)
    if not job:
        raise PipelineError("Analiz bulunamadı.")
    if job.state["status"] == "running":
        raise PipelineError("Çalışan bir analiz silinemez; önce iptal edin.")
    case_dir = job.case_dir.resolve()
    if case_dir.parent != CASES_DIR.resolve():          # never delete anything outside cases/
        raise PipelineError("Geçersiz analiz klasörü.")
    sample = Path(job.state.get("sample", ""))
    with JOBS_LOCK:
        JOBS.pop(case_id, None)
    shutil.rmtree(case_dir, ignore_errors=True)
    # a file dropped onto the panel lives in uploads/<name>/: remove it too if no other analysis uses it
    uploads = (BASE_DIR / "uploads").resolve()
    try:
        sample_res = sample.resolve()
        up_dir = sample_res.parent
    except OSError:
        return
    # several files/folders dropped together live in uploads/batch_<id>/ and the sample is that folder itself
    if sample_res.parent == uploads and sample_res.name.startswith("batch_"):
        if not any((_read_json(d / "state.json") or {}).get("sample") == str(sample) for d in CASES_DIR.iterdir() if d.is_dir()):
            shutil.rmtree(sample_res, ignore_errors=True)
        return
    if up_dir.parent == uploads and not any(
            (_read_json(d / "state.json") or {}).get("sample") == str(sample) for d in CASES_DIR.iterdir() if d.is_dir()):
        shutil.rmtree(up_dir, ignore_errors=True)


def cleanup_jobs(days: int) -> List[str]:
    """Deletes finished analyses older than `days` days. Returns the deleted ids."""
    limit = time.time() - days * 86400
    removed = []
    for d in list(CASES_DIR.iterdir()):
        st = _read_json(d / "state.json") if d.is_dir() else None
        if not st or st.get("status") == "running":
            continue
        try:
            created = datetime.strptime(st["created"], "%Y-%m-%d %H:%M:%S").timestamp()
        except (KeyError, ValueError):
            continue
        if created < limit:
            try:
                delete_job(d.name)
                removed.append(d.name)
            except PipelineError:
                pass
    return removed


_SANDBOX_OVERRIDE_KEYS = {
    "target", "target_args", "dll_export", "duration_min", "memory_mb",
    "network", "keep_sandbox_open", "delete_image_root", "show_sandbox_window", "enable_vgpu", "decrypt_https", "simulate_user", "run_as_standard_user",
    "seed_honeyfiles", "fake_net", "run_download", "manual_install", "sandbox_backend", "vbox_vm", "vbox_snapshot", "vbox_user",
}


_DEPRIO_NAME_RX = re.compile(r"(uninst|unins\d|crash|helper|vc_?redist|vcredist|dotnet|ndp\d|directx|dxsetup|redist|updater|elevat|report|cleanup|repair)", re.I)


def list_runnable_targets(job: Job) -> List[str]:
    """Relative paths of runnable candidates, most likely first. Paths are relative to the folder the sandbox gets as
    its input: job.input_dir, or the extracted disc image when the input holds only an .iso/.img."""
    inp = job.input_dir
    if not inp.is_dir():
        return []
    cands = [p for p in inp.rglob("*") if p.is_file() and p.suffix.lower() in RUNNABLE_EXT]
    if not any(p.suffix.lower() not in OPENABLE_EXT for p in cands):       # a ReadMe.html next to the .iso is not the sample
        img_root = _image_root_for(job)
        if img_root and img_root.is_dir():
            inp = img_root
            cands = [p for p in inp.rglob("*") if p.is_file() and p.suffix.lower() in RUNNABLE_EXT]
        elif img_root:
            # The extracted image was deleted after the last run (delete_image_root): show the list kept from then. A
            # re-run extracts the image again, so these paths are valid again when the sandbox starts.
            kept = (job.state.get("sandbox") or {}).get("image_targets")
            if isinstance(kept, list):
                return [str(t) for t in kept if isinstance(t, str)][:100]

    def sort_key(p: Path):
        ext = p.suffix.lower()
        if ext == ".dll":
            rank = 10
        elif ext in OPENABLE_EXT:
            rank = 11
        elif _DEPRIO_NAME_RX.search(p.name):
            rank = 9
        elif _INSTALLER_NAME_RX.search(p.name):
            rank = 0
        elif _LAUNCHER_NAME_RX.search(p.name):
            rank = 1
        elif NAME_RX.search(p.name):
            rank = 2
        else:
            rank = 5
        rel = p.relative_to(inp)
        return (rank, 0 if ext in (".exe", ".msi") else 1, len(rel.parts), -p.stat().st_size)

    cands.sort(key=sort_key)
    return [str(p.relative_to(inp)) for p in cands[:100]]


def runnable_targets_for_panel(job: Job) -> List[str]:
    """list_runnable_targets, but walking the sample's folder at most every 20 seconds: the panel asks every second or two
    while an analysis runs, and a game's folder holds thousands of files."""
    now = time.monotonic()
    key = (job.state.get("status"), str(job.input_dir))
    kept = getattr(job, "_targets_kept", None)
    if kept and kept[0] == key and now - kept[1] < 20:
        return kept[2]
    found = list_runnable_targets(job)
    job._targets_kept = (key, now, found)
    return found


def start_sandbox_later(job: Job, overrides: Optional[Dict[str, Any]] = None) -> None:
    # Check-and-set under the job lock: a double click, or a click while the job is queued/running, must not start a
    # second sandbox thread on the same case folder.
    with job.lock:
        if job.state["status"] == "running" or job.state["stages"]["sandbox"]["status"] in ("running", "queued"):
            raise PipelineError("Bu analiz zaten çalışıyor ya da sandbox sırasında bekliyor.")
        if overrides:
            opts = job.state.setdefault("options", dict(DEFAULT_OPTIONS))
            for k in _SANDBOX_OVERRIDE_KEYS:
                if k in overrides and overrides[k] is not None:
                    opts[k] = overrides[k]
            try:
                opts["memory_mb"] = max(1024, min(65536, int(opts.get("memory_mb") or 4096)))
            except (TypeError, ValueError):
                opts["memory_mb"] = 4096
            try:
                opts["duration_min"] = max(1, min(180, int(opts.get("duration_min") or 10)))
            except (TypeError, ValueError):
                opts["duration_min"] = 10
            opts["sandbox_backend"] = "vbox" if opts.get("sandbox_backend") == "vbox" else "wsb"
            if overrides.get("vbox_password"):
                job.vbox_password = str(overrides["vbox_password"])
                opts["has_vbox_password"] = True
            opts.pop("vbox_password", None)
            opts.pop("password", None)
        job.state["status"] = "running"
        job.state["stages"]["sandbox"]["status"] = "queued"
        job.state["stages"]["sandbox"]["msg"] = "Başlatılıyor..."
    job.save()

    def _run():
        try:
            stage_sandbox(job)
            stage_report(job)
            job.state["status"] = "done"
        except Cancelled:
            _mark_cancelled(job, "sandbox")
        except Exception as e:
            job.log(f"HATA (sandbox): {e}")
            job.stage("sandbox", "error", str(e))
            job.state["status"] = "error"
        finally:
            compute_verdict(job)
            job.save()
            if job.state.get("status") in ("done", "error"):
                _maybe_notify_job(job)
    threading.Thread(target=_run, daemon=True).start()


# ======================================================================== 1. extract
def _seven_zip_version(exe: str) -> Optional[float]:
    try:
        out = subprocess.run([exe], capture_output=True, text=True, timeout=10, errors="replace", creationflags=NO_WINDOW).stdout
        m = re.search(r"7-Zip\s+(?:\(\w\)\s+)?(\d+)\.(\d+)", out)
        return float(f"{m.group(1)}.{m.group(2)}") if m else None
    except Exception:
        return None


def _check_unpacked_size(job: Job, total: int, src: Path) -> None:
    """Refuse archives that would fill the disk (zip bombs, or simply too big for the free space)."""
    packed = max(1, _archive_set_size(src))
    free = shutil.disk_usage(job.case_dir).free
    gb = lambda n: f"{n / 1024 ** 3:.1f} GB" if n >= 1024 ** 3 else f"{n / 1024 ** 2:.1f} MB"  # noqa: E731
    if total > MAX_UNPACK_RATIO * packed and total > 1024 ** 3:
        raise PipelineError(f"Arşiv açılınca {gb(total)} olacak ama kendisi {gb(packed)} ({total // packed}x). "
                            "Bu bir zip bombası olabilir, açılmadı.")
    if total + DISK_RESERVE_BYTES > free:
        raise PipelineError(f"Arşiv açılınca {gb(total)} olacak, diskte {gb(free)} boş alan var "
                            f"({gb(DISK_RESERVE_BYTES)} pay bırakılıyor). Yer açıp tekrar deneyin.")
    job.log(f"Arşiv açılınca yaklaşık {gb(total)} olacak; diskte {gb(free)} boş alan var.")


def _archive_set_size(src: Path) -> int:
    """Size of the archive including all volumes of a multi-part set."""
    name = src.name
    for rx in (r"^(.*\.part)\d+(\.rar)$", r"^(.*)\.\d{3}$"):
        m = re.match(rx, name, re.I)
        if m:
            stem = re.escape(m.group(1))
            pat = re.compile(stem + (r"\d+" + re.escape(m.group(2)) if m.lastindex == 2 else r"\.\d{3}") + "$", re.I)
            return sum(p.stat().st_size for p in src.parent.iterdir() if p.is_file() and pat.match(p.name))
    return src.stat().st_size


INSTALLER_EXT = {".msi", ".msix", ".cab", ".exe", ".asar"}
MAX_INSTALLER_UNPACK_BYTES = 512 * 1024 * 1024
_NON_CONTAINER_7Z_TYPES = {"pe", "elf", "macho", "coff", "te"}
_ASAR_KEEP_EXT = {".js", ".mjs", ".cjs", ".ts", ".json", ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".hta"}


def _unpack_asar(cand: Path, dest_dir: Path) -> int:
    """Pure-Python Electron .asar archive extractor (capped at 200 files / 50 MB with path-traversal guard)."""
    try:
        fsize = cand.stat().st_size
        if fsize < 20 or fsize > MAX_INSTALLER_UNPACK_BYTES:
            return 0
        with open(cand, "rb") as f:
            hdr = f.read(16)
            if len(hdr) < 16 or struct.unpack_from("<I", hdr, 0)[0] != 4:
                return 0
            hdr_size = struct.unpack_from("<I", hdr, 4)[0]
            json_len = struct.unpack_from("<I", hdr, 12)[0]
            if hdr_size < 8 or hdr_size > 16 * 1024 * 1024 or json_len == 0 or json_len > hdr_size:
                return 0
            data_offset = 8 + hdr_size
            if data_offset >= fsize:
                return 0
            manifest_raw = f.read(json_len).decode("utf-8", errors="strict")
            manifest = json.loads(manifest_raw)
            files_root = (manifest or {}).get("files")
            if not isinstance(files_root, dict):
                return 0

            dest_dir.mkdir(parents=True, exist_ok=True)
            root_resolved = dest_dir.resolve()
            extracted = 0
            total_written = 0
            stack = [(files_root, Path("."))]
            while stack and extracted < 200 and total_written < 50 * 1024 * 1024:
                node, rel = stack.pop()
                for name, meta in node.items():
                    if not isinstance(meta, dict):
                        continue
                    safe_rel = rel / name
                    if isinstance(meta.get("files"), dict):
                        stack.append((meta["files"], safe_rel))
                        continue
                    if "offset" not in meta or "size" not in meta:
                        continue
                    if Path(name).suffix.lower() not in _ASAR_KEEP_EXT:
                        continue
                    try:
                        off = int(meta["offset"])
                        sz = int(meta["size"])
                    except (TypeError, ValueError):
                        continue
                    if off < 0 or sz <= 0 or sz > 10 * 1024 * 1024 or data_offset + off + sz > fsize:
                        continue
                    target = (root_resolved / safe_rel).resolve()
                    if target != root_resolved and root_resolved not in target.parents:
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    f.seek(data_offset + off)
                    chunk = f.read(sz)
                    target.write_bytes(chunk)
                    extracted += 1
                    total_written += len(chunk)
                    if extracted >= 200 or total_written >= 50 * 1024 * 1024:
                        break
            return extracted
    except Exception:
        return 0


def _unpack_inno(job: Job, cand: Path, dest_dir: Path) -> int:
    inno = sbm.innoextract_path()
    if not inno:
        try:
            head = cand.read_bytes()[:4 * 1024 * 1024]
            if b"Inno Setup" in head:
                job.log(f"'{cand.name}' Inno Setup kurulumu görünüyor; içeriği açmak için PATH'e innoextract.exe ekleyebilirsiniz.")
        except OSError:
            pass
        return 0
    dest_dir.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run([inno, "-e", "-s", "-d", str(dest_dir), str(cand)], capture_output=True, text=True,
                       timeout=300, errors="replace", creationflags=NO_WINDOW)
        return sum(1 for p in dest_dir.rglob("*") if p.is_file())
    except Exception:
        return 0


def _unpack_one_installer(job: Job, sz: str, cand: Path, dest_dir: Path, depth: int = 0) -> int:
    """Uses 7-Zip / ASAR / innoextract to unpack installer containers for static/VT inspection.
    Never unpacks bare PE section tables (Type = PE only). Returns extracted file count."""
    if cand.suffix.lower() == ".asar":
        return _unpack_asar(cand, dest_dir)
    if not sz:
        return _unpack_inno(job, cand, dest_dir) if cand.suffix.lower() == ".exe" else 0
    try:
        lp = subprocess.run([sz, "l", "-slt", "-p", str(cand)], capture_output=True, text=True,
                            timeout=120, errors="replace", creationflags=NO_WINDOW)
    except Exception:
        return 0
    if lp.returncode != 0:
        return _unpack_inno(job, cand, dest_dir) if cand.suffix.lower() == ".exe" else 0
    types = [m.strip() for m in re.findall(r"^Type = (.+)$", lp.stdout or "", re.M)]
    if not types or all(t.lower() in _NON_CONTAINER_7Z_TYPES for t in types):
        return _unpack_inno(job, cand, dest_dir) if cand.suffix.lower() == ".exe" else 0
    body = (lp.stdout or "").split("\n----------", 1)[-1]
    total_size = sum(int(x) for x in re.findall(r"^Size = (\d+)", body, re.M))
    _check_unpacked_size(job, total_size, cand)
    dest_dir.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run([sz, "x", "-y", "-p", f"-o{dest_dir}", str(cand)], capture_output=True,
                       text=True, timeout=600, errors="replace", creationflags=NO_WINDOW)
    except Exception as e:
        job.log(f"Kurulum içi açma atlandı ({cand.name}): {e}")
        return 0
    if depth == 0:
        # MSI Compound containers often wrap their actual files in inner .cab streams.
        cabs = [p for p in dest_dir.rglob("*.cab") if p.is_file() and p.stat().st_size <= MAX_INSTALLER_UNPACK_BYTES][:3]
        for idx, cab in enumerate(cabs, 1):
            _unpack_one_installer(job, sz, cab, dest_dir / f"_cab_{idx}_{cab.stem}", depth=1)
    return sum(1 for p in dest_dir.rglob("*") if p.is_file())


def _unpack_installers(job: Job, inp: Path) -> int:
    """Inspects MSI/NSIS/SFX/ASAR/Inno installers in input_dir and extracts inner payloads into unpacked_dir."""
    sz = sbm.seven_zip_path()
    cands = sorted(
        (p for p in inp.rglob("*")
         if p.is_file() and p.suffix.lower() in INSTALLER_EXT and p.stat().st_size <= MAX_INSTALLER_UNPACK_BYTES),
        key=lambda p: (0 if p.suffix.lower() == ".asar" else 1, p.stat().st_size),
    )[:5]
    unpacked_total = 0
    for idx, cand in enumerate(cands, 1):
        job.check_cancel()
        safe_cand = re.sub(r"[^\w.-]", "_", cand.name)[:40]
        sub = job.unpacked_dir / f"{idx}_{safe_cand}"
        try:
            n = _unpack_one_installer(job, sz, cand, sub)
        except PipelineError as e:
            # "would fill the disk": this installer is left packed, the rest of the analysis goes on
            job.log(f"Kurulum paketinin içi açılmadı ({cand.name}): {e}")
            _not_unpacked(job, cand, inp, "too_big")
            n = 0
        if n > 0:
            unpacked_total += n
            job.log(f"Kurulum paketinin içi açıldı ({cand.name}): {n} dosya çıkarıldı -> static/VT envanterine eklenecek.")
        elif sub.exists() and not any(sub.rglob("*")):
            shutil.rmtree(sub, ignore_errors=True)
    return unpacked_total


NESTED_SMALL_ARCHIVE_BYTES = 32 * 1024 * 1024
NESTED_SMALL_MAX_EXTRACTED_BYTES = 128 * 1024 * 1024
NESTED_MAX_ARCHIVE_BYTES = 10 * 1024 ** 3
NESTED_INNER_SMALL_ARCHIVE_BYTES = 64 * 1024 * 1024
NESTED_LARGE_MAX_ENTRIES = 40
NESTED_LARGE_MAX_EXTRACTED_BYTES = 650 * 1024 * 1024
NESTED_TEMP_INNER_ARC_MAX_BYTES = 4 * 1024 ** 3
NESTED_LARGE_INNER_ARCHIVE_LIMIT = 4

_NESTED_SCRIPT_EXT = {".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".wsf", ".hta", ".reg", ".lnk", ".msi"}
_NESTED_CONFIG_EXT = {".pimx", ".iss"}
_NESTED_SIG_NAME_RX = re.compile(r"(runonce|patch.*\.log|unlicensed|blocker|crack|keygen|amtlib)", re.I)
_NESTED_INNER_ARC_RX = re.compile(r"(phsp|core|unpp|crack|patch|activat|setup|install|app)", re.I)
_NESTED_ASSET_ARC_RX = re.compile(r"(models|profile|cameraraw|assets|fonts|presets|samples|help|locale|_[a-z]{2}_[A-Z]{2}_)", re.I)
_NESTED_HIGH_ARC_RX = re.compile(r"(unpp|unlicensed|blocker|crack|patch|activat|keygen|core)", re.I)
_NESTED_EXE_KW_RX = re.compile(r"(photoshop|setup|install|patch|crack|loader)", re.I)
_VENDOR_JS_RX = re.compile(r"(^|[\\/])(jquery(\.min)?|bootstrap(\.min)?|carousel)\.js$", re.I)
_CONFIG_FILE_NAME_RX = re.compile(r"(patch.*\.log|runonce.*)", re.I)
_NON_EXEC_DATA_EXT = {
    ".txt", ".md", ".rtf", ".json", ".xml", ".css", ".html", ".htm", ".svg",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".woff", ".woff2", ".ttf",
    ".exv", ".map", ".yml", ".yaml", ".nfo", ".sfv", ".md5", ".sha",
}


def _clean_archive_entry_path(raw_path: str) -> Optional[str]:
    """Validates and normalizes an archive member path, returning None on traversal/invalid paths."""
    if not raw_path or "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        return None
    stripped = raw_path.strip().lstrip("/\\")
    if not stripped:
        return None
    parts = [p for p in re.split(r"[/\\]+", stripped) if p and p != "."]
    if not parts or any(p == ".." for p in parts) or ":" in parts[0]:
        return None
    return "/".join(parts)


def _parse_7z_slt_entries(stdout: str) -> List[Dict[str, Any]]:
    """Parses `7z l -slt` stdout into file entries with path and uncompressed size."""
    body = (stdout or "").split("\n----------", 1)[-1]
    entries: List[Dict[str, Any]] = []
    for block in re.split(r"\r?\n\r?\n", body):
        kv: Dict[str, str] = {}
        for line in block.splitlines():
            if " = " in line:
                k, v = line.split(" = ", 1)
                kv[k.strip()] = v.strip()
        raw_path = kv.get("Path", "")
        if not raw_path:
            continue
        is_dir = kv.get("Folder") == "+" or kv.get("Attributes", "").startswith("D")
        if is_dir:
            continue
        clean = _clean_archive_entry_path(raw_path)
        if not clean:
            continue
        try:
            sz = max(0, int(kv.get("Size") or 0))
        except ValueError:
            sz = 0
        entries.append({
            "clean": clean,
            "list_path": raw_path.strip().lstrip("/\\"),
            "size": sz,
        })
    return entries


def _select_large_archive_entries(
    entries: List[Dict[str, Any]], depth: int, max_depth: int, free_bytes: int
) -> List[Dict[str, Any]]:
    """Selects up to 40 high-signal entries (capped at 650 MB and DISK_RESERVE_BYTES) from a large archive."""
    budget_bytes = min(NESTED_LARGE_MAX_EXTRACTED_BYTES, max(0, free_bytes - DISK_RESERVE_BYTES))
    if budget_bytes <= 0:
        return []

    tier_scripts: List[tuple] = []
    tier_small_arcs: List[tuple] = []
    tier_low_small_arcs: List[tuple] = []
    tier_large_arcs: List[tuple] = []
    tier_exes: List[tuple] = []
    tier_configs: List[tuple] = []

    for e in entries:
        clean = e["clean"]
        p = PurePosixPath(clean)
        name = p.name
        ext = p.suffix.lower()
        sz = e["size"]
        pdepth = len(p.parts)

        if ext in _NESTED_SCRIPT_EXT or _CONFIG_FILE_NAME_RX.search(name) or (
            ext not in _NON_EXEC_DATA_EXT and ext not in ARCHIVE_EXT and (NAME_RX.search(name) or _NESTED_SIG_NAME_RX.search(name))
        ):
            tier_scripts.append(((0 if _NESTED_SIG_NAME_RX.search(name) else 1, pdepth, sz, clean.lower()), e))
            continue

        if depth < max_depth and ext in ARCHIVE_EXT and not is_later_volume(name) and sz <= NESTED_MAX_ARCHIVE_BYTES:
            is_asset_or_locale = bool(_NESTED_ASSET_ARC_RX.search(clean)) and not bool(_NESTED_HIGH_ARC_RX.search(clean))
            if sz <= NESTED_INNER_SMALL_ARCHIVE_BYTES:
                if is_asset_or_locale:
                    tier_low_small_arcs.append(((pdepth, sz, clean.lower()), e))
                else:
                    tier_small_arcs.append(((0 if _NESTED_HIGH_ARC_RX.search(clean) else (1 if _NESTED_INNER_ARC_RX.search(clean) else 2), pdepth, sz, clean.lower()), e))
            elif not is_asset_or_locale and _NESTED_INNER_ARC_RX.search(clean):
                marked = {**e, "_large_inner_arc": True}
                tier_large_arcs.append(((0 if NAME_RX.search(clean) else 1, 0 if _NESTED_HIGH_ARC_RX.search(clean) else 1, pdepth, sz, clean.lower()), marked))
            continue

        if ext in {".exe", ".sys"} or (ext == ".dll" and (name.lower() in analyzer.SUSPICIOUS_FILENAMES or NAME_RX.search(name))):
            is_huge_node = 1 if (name.lower() == "node.exe" and sz > 50 * 1024 * 1024) else 0
            has_kw = 0 if _NESTED_EXE_KW_RX.search(clean) else 1
            is_susp_dll = 0 if (ext == ".dll" or NAME_RX.search(name)) else 1
            tier_exes.append(((is_huge_node, has_kw, is_susp_dll, pdepth, sz, clean.lower()), e))
            continue

        if ext in _NESTED_CONFIG_EXT:
            tier_configs.append(((pdepth, sz, clean.lower()), e))

    tier_scripts.sort(key=lambda x: x[0])
    tier_small_arcs.sort(key=lambda x: x[0])
    tier_low_small_arcs.sort(key=lambda x: x[0])
    tier_large_arcs.sort(key=lambda x: x[0])
    tier_exes.sort(key=lambda x: x[0])
    tier_configs.sort(key=lambda x: x[0])

    ordered = (
        [e for _, e in tier_scripts]
        + [e for _, e in tier_exes[:20]]
        + [e for _, e in tier_large_arcs[:NESTED_LARGE_INNER_ARCHIVE_LIMIT]]
        + [e for _, e in tier_small_arcs[:10]]
        + [e for _, e in tier_exes[20:]]
        + [e for _, e in tier_configs]
        + [e for _, e in tier_small_arcs[10:]]
        + [e for _, e in tier_low_small_arcs[:4]]
    )

    selected: List[Dict[str, Any]] = []
    seen_paths: set = set()
    used_bytes = 0
    oversized_arc_used = False
    oversized_arc_bytes = 0
    for e in ordered:
        if len(selected) >= NESTED_LARGE_MAX_ENTRIES:
            break
        key = e["clean"].lower()
        if key in seen_paths:
            continue
        sz = e["size"]
        if used_bytes + sz <= budget_bytes:
            seen_paths.add(key)
            selected.append(e)
            used_bytes += sz
        elif (
            e.get("_large_inner_arc")
            and not oversized_arc_used
            and sz <= NESTED_TEMP_INNER_ARC_MAX_BYTES
            and (used_bytes + sz) <= max(0, free_bytes - DISK_RESERVE_BYTES - 1024 ** 3)
        ):
            seen_paths.add(key)
            selected.append(e)
            oversized_arc_used = True
            oversized_arc_bytes = sz
    _ = oversized_arc_bytes
    return selected


def _extract_zip_members(
    zf: zipfile.ZipFile, items: List[tuple], dest_root: Path, pw: str, byte_cap: int
) -> int:
    """Streams selected ZipInfo entries into dest_root with zip-slip and total byte guards."""
    pwd_bytes = pw.encode() if pw else None
    extracted = 0
    total_written = 0
    dest_root.mkdir(parents=True, exist_ok=True)
    for info, clean in items:
        target = (dest_root / clean).resolve()
        if target != dest_root and dest_root not in target.parents:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info, pwd=pwd_bytes) as src_f, open(target, "wb") as dst_f:
            while True:
                chunk = src_f.read(1024 * 1024)
                if not chunk:
                    break
                total_written += len(chunk)
                if total_written > byte_cap:
                    break
                dst_f.write(chunk)
        extracted += 1
        if total_written > byte_cap:
            break
    return extracted


def _extract_7z_selected(job: Job, sz: str, arc: Path, dest_dir: Path, list_paths: List[str], pw: str) -> int:
    """Extracts only validated relative paths from an archive using 7-Zip @listfile."""
    if not sz or not list_paths:
        return 0
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_root = dest_dir.resolve()
    safe_paths: List[str] = []
    for lp in list_paths:
        clean = _clean_archive_entry_path(lp)
        if not clean:
            continue
        target = (dest_root / clean).resolve()
        if target != dest_root and dest_root not in target.parents:
            continue
        stripped = lp.strip().lstrip("/\\")
        if stripped and "\x00" not in stripped and "\n" not in stripped and "\r" not in stripped:
            safe_paths.append(stripped)
    if not safe_paths:
        return 0
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix=".txt", dir=job.case_dir, delete=False
        ) as tf:
            tf.write("\n".join(safe_paths) + "\n")
            tmp_path = Path(tf.name)
        cmd = [sz, "x", "-y", "-scsUTF-8", f"-p{pw or 'no-password'}", f"-o{dest_dir}", str(arc), f"@{tmp_path}"]
        subprocess.run(cmd, capture_output=True, text=True, timeout=1800, errors="replace", creationflags=NO_WINDOW)
        return sum(1 for p in dest_dir.rglob("*") if p.is_file())
    except Exception as e:
        job.log(f"Seçici 7-Zip açma hatası ({arc.name}): {e}")
        return 0
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _unpack_small_nested(job: Job, sz: str, arc: Path, dest_dir: Path, pw: str, limit: int = NESTED_SMALL_MAX_EXTRACTED_BYTES) -> int:
    """Extracts all files from a small (<= 32 MB) nested archive safely. Returns -1 if unpacked they are over the limit
    (128 MB unless given)."""
    if arc.suffix.lower() == ".zip":
        try:
            with zipfile.ZipFile(arc) as zf:
                items: List[tuple] = []
                total_sz = 0
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    clean = _clean_archive_entry_path(info.filename)
                    if not clean:
                        job.log(f"İç arşivde güvenli olmayan yol atlandı ({arc.name}): {info.filename}")
                        return 0
                    total_sz += max(0, info.file_size)
                    items.append((info, clean))
                if not items:
                    return 0
                _check_unpacked_size(job, total_sz, arc)
                if total_sz > limit:
                    return -1
                return _extract_zip_members(zf, items, dest_dir, pw, limit)
        except (NotImplementedError, RuntimeError, zipfile.BadZipFile):
            if not sz:
                return 0
    if not sz:
        return 0
    try:
        lp = subprocess.run(
            [sz, "l", "-slt", f"-p{pw or 'no-password'}", str(arc)],
            capture_output=True, text=True, timeout=120, errors="replace", creationflags=NO_WINDOW,
        )
    except Exception:
        return 0
    if lp.returncode != 0:
        return 0
    entries = _parse_7z_slt_entries(lp.stdout or "")
    if not entries:
        return 0
    total_sz = sum(e["size"] for e in entries)
    _check_unpacked_size(job, total_sz, arc)
    if total_sz > limit:
        return -1
    dest_dir.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(
            [sz, "x", "-y", f"-p{pw or 'no-password'}", f"-o{dest_dir}", str(arc)],
            capture_output=True, text=True, timeout=max(600, total_sz // (5 * 1024 ** 2)), errors="replace", creationflags=NO_WINDOW,
        )
    except Exception as e:
        job.log(f"Küçük iç arşiv açılamadı ({arc.name}): {e}")
        return 0
    return sum(1 for p in dest_dir.rglob("*") if p.is_file())


def _unpack_large_nested(
    job: Job, sz: str, arc: Path, dest_dir: Path, pw: str, depth: int, max_depth: int
) -> int:
    """Lists entries of a large (> 32 MB) archive without full extraction and extracts only high-signal targets."""
    free_bytes = shutil.disk_usage(job.case_dir).free
    if arc.suffix.lower() == ".zip":
        try:
            with zipfile.ZipFile(arc) as zf:
                entries: List[Dict[str, Any]] = []
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    clean = _clean_archive_entry_path(info.filename)
                    if not clean:
                        continue
                    entries.append({"clean": clean, "list_path": info.filename.lstrip("/\\"), "size": max(0, info.file_size), "zip_info": info})
                selected = _select_large_archive_entries(entries, depth, max_depth, free_bytes)
                if not selected:
                    return 0
                _check_unpacked_size(job, sum(e["size"] for e in selected), arc)
                byte_cap = NESTED_LARGE_MAX_EXTRACTED_BYTES + sum(
                    e["size"] for e in selected if e.get("_large_inner_arc") and e["size"] > NESTED_LARGE_MAX_EXTRACTED_BYTES
                )
                try:
                    return _extract_zip_members(
                        zf, [(e["zip_info"], e["clean"]) for e in selected], dest_dir, pw, byte_cap
                    )
                except (NotImplementedError, RuntimeError):
                    if not sz:
                        return 0
                    return _extract_7z_selected(job, sz, arc, dest_dir, [e["list_path"] for e in selected], pw)
        except zipfile.BadZipFile:
            if not sz:
                return 0
    if not sz:
        return 0
    try:
        lp = subprocess.run(
            [sz, "l", "-slt", f"-p{pw or 'no-password'}", str(arc)],
            capture_output=True, text=True, timeout=600, errors="replace", creationflags=NO_WINDOW,
        )
    except Exception as e:
        job.log(f"Büyük arşiv listelenemedi ({arc.name}): {e}")
        return 0
    if lp.returncode != 0:
        return 0
    entries = _parse_7z_slt_entries(lp.stdout or "")
    selected = _select_large_archive_entries(entries, depth, max_depth, free_bytes)
    if not selected:
        return 0
    _check_unpacked_size(job, sum(e["size"] for e in selected), arc)
    return _extract_7z_selected(job, sz, arc, dest_dir, [e["list_path"] for e in selected], pw)


# ---------------------------------------------------------------- passwords of inner archives
# "infected" is the convention for malware samples. Fake downloads and cracks carry their real content in a locked
# archive (so scanners cannot look inside) and give the password next to it: "Pass 1234.txt", "Password: 2025".
_USUAL_PASSWORDS = ("infected",)
_PASSWORD_NAME_RX = re.compile(r"(?:pass(?:word|code|wd)?|pw|parola|şifre|sifre)[\s_=:-]*([^\s]{2,40})$", re.I)
_NOT_PASSWORDS = {"is", "for", "the", "protected", "file", "files", "archive", "rar", "zip", "txt", "dosyası", "yok", "none"}
_MAX_PASSWORD_TRIES = 8


def _password_candidates(job: Job, inp: Path) -> List[str]:
    """The password the user entered, the usual one, then what small text files and e-mails of the download name as password."""
    out: List[str] = [p for p in (job.password or "", *_USUAL_PASSWORDS) if p]
    texts = 0
    for p in sorted(x for x in inp.rglob("*") if x.suffix.lower() in {".txt", ".nfo", ".url", ".md"} | mail_inspect.MAIL_EXT):
        if texts >= 20 or not p.is_file():
            continue
        texts += 1
        found = _PASSWORD_NAME_RX.findall(p.stem)
        try:
            if p.suffix.lower() in mail_inspect.MAIL_EXT:
                mail = mail_inspect.read(p)
                text = mail.text[:65536] if mail else ""
            else:
                text = p.read_bytes().decode("utf-8", "replace") if p.stat().st_size <= 65536 else ""
            # "password required": without ":" or "is" only something with a digit counts
            found += [word for sep, word in mail_inspect.PASSWORD_LINE_RX.findall(text) if sep or any(c.isdigit() for c in word)]
        except OSError:
            pass
        for f in found:
            f = f.strip().rstrip(".,;")
            if len(f) >= 2 and f.lower() not in _NOT_PASSWORDS and f.isprintable() and f not in out:
                out.append(f)
    return out[:_MAX_PASSWORD_TRIES]


def _archive_opens(sz: str, arc: Path, pw: str) -> Optional[bool]:
    """Whether the archive's content can be read with this password ("" = none): True / False, None = cannot tell (not
    an archive, damaged, no 7-Zip). Reads one small member instead of everything."""
    if arc.suffix.lower() == ".zip":
        try:
            with zipfile.ZipFile(arc) as zf:
                locked = sorted((i for i in zf.infolist() if i.flag_bits & 1 and i.file_size), key=lambda i: i.file_size)
                if not locked:
                    return True
                if not pw:
                    return False
                try:
                    with zf.open(locked[0], pwd=pw.encode("utf-8")) as f:
                        while f.read(1024 * 1024):       # to the end: the checksum tells a chance match apart
                            pass
                    return True
                except NotImplementedError:              # AES: only 7-Zip can read it
                    pass
                except (RuntimeError, zipfile.BadZipFile, zlib.error, EOFError):
                    return False
        except (zipfile.BadZipFile, OSError):
            return None
    if not sz:
        return None
    use = f"-p{pw or 'no-password'}"
    try:
        lp = subprocess.run([sz, "l", "-slt", use, str(arc)], capture_output=True, text=True, timeout=120,
                            errors="replace", creationflags=NO_WINDOW)
        if lp.returncode != 0:
            return False if re.search(r"encrypted|password", (lp.stdout or "") + (lp.stderr or ""), re.I) else None
        body = (lp.stdout or "").split("\n----------", 1)[-1]
        locked_names = []
        for block in re.split(r"\r?\n\r?\n", body):
            name_m = re.search(r"^Path = (.+?)\r?$", block, re.M)
            if name_m and re.search(r"^Encrypted = \+", block, re.M):
                size_m = re.search(r"^Size = (\d+)", block, re.M)
                locked_names.append((int(size_m.group(1)) if size_m else 0, name_m.group(1)))
        if not locked_names:
            return True
        name = min((x for x in locked_names if x[0] > 0), default=locked_names[0])[1]
        if any(c in name for c in "*?@\r\n") or name.startswith("-"):
            name = ""
        tp = subprocess.run([sz, "t", use, str(arc)] + ([name] if name else []), capture_output=True, text=True,
                            timeout=300, errors="replace", creationflags=NO_WINDOW)
        return tp.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return None


def _not_unpacked(job: Job, arc: Path, inp: Path, why: str) -> None:
    """Remembers a container whose content was not looked at, so the result does not read as if it had been."""
    try:
        name = str(arc.relative_to(inp))
    except ValueError:
        name = arc.name
    job.state.setdefault("not_unpacked", []).append({"name": name, "why": why})


_NEEDS_7ZIP = "{0} arşivini açmak için 7-Zip gerekli (https://www.7-zip.org, 25.01+). Kurup tekrar deneyin."


INNER_RUN_MAX_BYTES = 20 * 1024 ** 3


def _open_inner_for_sandbox(job: Job, inp: Path) -> set:
    """Many fake downloads are an archive that holds only another, locked archive and a text file with its password: the
    sandbox would get nothing to run. When the prepared folder has no program, its inner archives are opened inside it
    (it is this tool's own copy). Returns the archives that were opened, so they are not unpacked a second time."""
    opened: set = set()
    tried: set = set()
    sz = sbm.seven_zip_path()
    for _ in range(3):
        files = [p for p in inp.rglob("*") if p.is_file()]
        if any(p.suffix.lower() in SANDBOX_RUNNABLE_EXT | DISC_IMAGE_EXT for p in files):
            break
        arcs = [p for p in sorted(files) if p.suffix.lower() in ARCHIVE_EXT and not is_later_volume(p.name) and p.resolve() not in tried]
        if not arcs:
            break
        for arc in arcs[:3]:
            job.check_cancel()
            tried.add(arc.resolve())
            if arc.stat().st_size > NESTED_MAX_ARCHIVE_BYTES:
                continue
            pw = _inner_password(job, sz, arc, _password_candidates(job, inp))
            if pw is None:                              # reported by the unpacking that follows
                continue
            dest = arc.parent / (re.sub(r"[^\w.-]", "_", arc.name)[:40] + "_content")
            try:
                n = _unpack_small_nested(job, sz, arc, dest, pw, INNER_RUN_MAX_BYTES)
            except PipelineError as e:
                job.log(f"İç arşiv sandbox için açılmadı ({arc.name}): {e}")
                n = 0
            if n > 0:
                opened.add(arc.resolve())
                job.log(f"Pakette çalıştırılacak dosya yoktu; iç arşiv sandbox için açıldı ({arc.name}): {n} dosya.")
            else:
                shutil.rmtree(dest, ignore_errors=True)
    return opened


def _inner_password(job: Job, sz: str, arc: Path, candidates: List[str]) -> Optional[str]:
    """"" when the archive needs none, the password that opens it, or None when none of the known ones does."""
    if _archive_opens(sz, arc, "") is not False:
        return ""
    hit = next((c for c in candidates if _archive_opens(sz, arc, c)), None)
    if hit is not None and hit != (job.password or ""):
        job.log(f"Şifreli iç arşiv, dosyaların yanında verilen ya da alışılmış bir şifreyle açıldı: {arc.name}")
    return hit


def _unpack_nested_archives(job: Job, inp: Path, max_depth: int = 2, skip: Optional[set] = None) -> int:
    """Scans inp and existing unpacked_dir up to max_depth for nested archives and selectively unpacks them
    into job.unpacked_dir (never writing into inp, which may be a read-only user folder)."""
    sz = sbm.seven_zip_path()
    passwords: Optional[List[str]] = None
    seen: set = set(skip or ())
    unpacked_total = 0
    counter = 0

    for depth in range(max_depth + 1):
        roots = [inp, job.unpacked_dir] if depth == 0 else [job.unpacked_dir]
        cands: List[Path] = []
        for root in roots:
            if not root.is_dir():
                continue
            for p in root.rglob("*"):
                if not p.is_file():
                    continue
                if p.suffix.lower() not in ARCHIVE_EXT or is_later_volume(p.name):
                    continue
                try:
                    rp = p.resolve()
                    fsize = p.stat().st_size
                except OSError:
                    continue
                if rp in seen or fsize > NESTED_MAX_ARCHIVE_BYTES:
                    continue
                if depth == 0 and p.suffix.lower() == ".cab" and job.unpacked_dir.is_dir():
                    safe_cab = re.sub(r"[^\w.-]", "_", p.name)[:40]
                    if any(d.is_dir() and d.name.endswith(f"_{safe_cab}") for d in job.unpacked_dir.iterdir()):
                        seen.add(rp)
                        continue
                seen.add(rp)
                cands.append(p)
        if not cands:
            break
        cands.sort(key=lambda p: (0 if NAME_RX.search(p.name) else 1, p.stat().st_size, str(p)))
        for arc in cands:
            job.check_cancel()
            counter += 1
            safe_name = re.sub(r"[^\w.-]", "_", arc.name)[:40]
            dest = job.unpacked_dir / f"nested_{depth}_{counter}_{safe_name}"
            fsize = arc.stat().st_size
            if passwords is None:
                passwords = _password_candidates(job, inp)
            pw = _inner_password(job, sz, arc, passwords)
            if pw is None:
                job.log(f"İç arşiv şifreli, içi incelenemedi: {arc.name}")
                _not_unpacked(job, arc, inp, "locked")
                continue
            try:
                if fsize <= NESTED_SMALL_ARCHIVE_BYTES:
                    n = _unpack_small_nested(job, sz, arc, dest, pw)
                    if n == -1:
                        n = _unpack_large_nested(job, sz, arc, dest, pw, depth, max_depth)
                else:
                    n = _unpack_large_nested(job, sz, arc, dest, pw, depth, max_depth)
            except PipelineError as e:
                job.log(f"İç arşiv atlandı ({arc.name}): {e}")
                _not_unpacked(job, arc, inp, "too_big")
                n = 0
            if n > 0:
                unpacked_total += n
                job.log(f"İç arşiv seçici açıldı ({arc.name}, derinlik {depth}): {n} dosya çıkarıldı.")
            elif dest.exists() and not any(dest.rglob("*")):
                shutil.rmtree(dest, ignore_errors=True)
            if depth >= 1 and fsize > NESTED_INNER_SMALL_ARCHIVE_BYTES and job.unpacked_dir.resolve() in arc.resolve().parents:
                arc.unlink(missing_ok=True)
                job.log(f"Geçici büyük iç arşiv temizlendi: {arc.name}")
    return unpacked_total


def _unpack_mails(job: Job, inp: Path, own_copy: bool) -> int:
    """Saves the files attached to e-mails. Into the input when it is this tool's own copy, so the sandbox can open them
    too; next to the other unpacked files when the input is the user's folder, which is never written to."""
    total = 0
    mails = sorted(p for p in inp.rglob("*") if p.suffix.lower() in mail_inspect.MAIL_EXT and p.is_file())
    for n, p in enumerate(mails[:100], 1):
        job.check_cancel()
        mail = mail_inspect.read(p)
        if mail is None:
            _not_unpacked(job, p, inp, "too_big")
            continue
        safe = re.sub(r"[^\w.-]", "_", p.stem)[:40] or "posta"
        dest = p.parent / f"{safe}_attachments" if own_copy else job.unpacked_dir / f"mail_{n}_{safe}"
        if own_copy and dest.exists():
            dest = p.parent / f"{safe}_{n}_attachments"
        saved = mail_inspect.save_attachments(mail, dest)
        if saved:
            total += saved
            job.log(f"E-posta ekleri çıkarıldı ({p.name}): {saved} dosya.")
    return total


def stage_extract(job: Job) -> None:
    job.stage("extract", "running", "Hazırlanıyor...")
    src = Path(job.state["sample"])
    if src.is_file() and is_later_volume(src.name):
        raise PipelineError(f"'{src.name}' çok parçalı bir arşivin ara parçası. İlk parçayı (.part1.rar / .001 / .rar) seçin; "
                            "diğer parçalar aynı klasörden otomatik okunur.")
    is_archive = src.is_file() and (src.suffix.lower() in ARCHIVE_EXT or re.search(r"\.part0*1\.rar$", src.name, re.I))
    if src.is_dir():
        home = Path.home().resolve()
        broad = {home, home / "Downloads", home / "Desktop", home / "Documents", Path(src.anchor).resolve(), home.parent}
        if src.resolve() in broad:
            raise PipelineError(f"'{src}' çok geniş bir klasör: sandbox içindeki program buradaki tüm dosyalarını okuyabilirdi. "
                                "Sadece kurulumun kendi klasörünü seçin.")
        # The user's folder is mapped read-only into the sandbox as-is: no multi-GB copy on the host.
        job.state["input_path"] = str(src.resolve())
        empty_input = job.case_dir / "input"
        if empty_input.exists() and not any(empty_input.iterdir()):
            empty_input.rmdir()
        job.log(f"Klasör kopyalanmadan kullanılıyor (sandbox'a salt okunur bağlanacak): {src}")
    inp = job.input_dir
    if src.is_dir():
        pass
    elif is_archive:
        sz = sbm.seven_zip_path()
        pw = job.password or ""
        if sz:
            ver = _seven_zip_version(sz)
            if ver is not None and ver < 25.0:
                job.log(f"UYARI: 7-Zip {ver} eski. 25.00 öncesi sürümlerde arşiv yol aşımı açıkları var (CVE-2025-11001/11002); güncelleyin.")
            if not pw and _archive_opens(sz, src, "") is False:
                usual = (*_USUAL_PASSWORDS, *_PASSWORD_NAME_RX.findall(src.stem))
                pw = next((c for c in usual if _archive_opens(sz, src, c)), "")
                if pw:
                    job.password = pw
                    job.log("Şifre girilmedi; arşiv alışılmış ya da dosya adında verilen şifreyle açıldı.")
            job.stage("extract", "running", "Arşiv içeriği listeleniyor...")
            lp = subprocess.run([sz, "l", "-slt", f"-p{pw or 'no-password'}", str(src)], capture_output=True,
                                text=True, timeout=600, errors="replace", creationflags=NO_WINDOW)
            if lp.returncode == 0:   # if listing fails (e.g. encrypted headers, wrong password) extraction reports why
                body = lp.stdout.split("\n----------", 1)[-1]
                _check_unpacked_size(job, sum(int(x) for x in re.findall(r"^Size = (\d+)", body, re.M)), src)
            job.stage("extract", "running", "7-Zip ile açılıyor (hiçbir şey çalıştırılmıyor)...")
            p = subprocess.run([sz, "x", "-y", f"-p{pw or 'no-password'}", f"-o{inp}", str(src)], capture_output=True,
                               text=True, timeout=7200, errors="replace", creationflags=NO_WINDOW)
            out = (p.stdout or "") + (p.stderr or "")
            if p.returncode != 0:
                if "Wrong password" in out or "Cannot open encrypted archive" in out:
                    raise PipelineError("Arşiv şifresi yanlış veya girilmemiş.")
                if "Missing volume" in out or "Unexpected end of archive" in out:
                    raise PipelineError("Çok parçalı arşivin bazı parçaları eksik (hepsi aynı klasörde olmalı).")
                job.log(f"7-Zip çıkış kodu {p.returncode}: bazı dosyalar açılamadı (antivirüs engellemiş olabilir). {out.strip()[-300:]}")
        elif src.suffix.lower() == ".zip":
            job.log("7-Zip bulunamadı, Python zipfile ile açılıyor.")
            root = inp.resolve()
            opens = _archive_opens("", src, pw)
            if opens is False and not pw:
                pw = next((c for c in _USUAL_PASSWORDS if _archive_opens("", src, c)), "")
                opens = bool(pw)
            if opens is False:
                raise PipelineError("Arşiv şifresi yanlış veya girilmemiş.")
            with zipfile.ZipFile(src) as zf:
                for name in zf.namelist():   # zipfile already strips '..'; this is an extra guard against path escapes
                    dest = (root / name).resolve()
                    if dest != root and root not in dest.parents:
                        raise PipelineError(f"Arşivde klasör dışına yazmaya çalışan dosya yolu var: {name}")
                _check_unpacked_size(job, sum(i.file_size for i in zf.infolist()), src)
                try:
                    zf.extractall(inp, pwd=pw.encode() if pw else None)
                except (NotImplementedError, RuntimeError):      # AES encryption or a method zipfile does not know
                    raise PipelineError(_NEEDS_7ZIP.format(src.suffix)) from None
        else:
            raise PipelineError(_NEEDS_7ZIP.format(src.suffix))
    else:
        shutil.copy2(src, inp / src.name)
    count = sum(1 for _ in inp.rglob("*") if _.is_file())
    if count == 0:
        raise PipelineError("Hazırlanan klasörde hiç dosya yok (arşiv boş, şifre yanlış veya antivirüs hepsini silmiş olabilir).")
    job.state["not_unpacked"] = []
    own_copy = not src.is_dir()
    attached = _unpack_mails(job, inp, own_copy)
    opened = _open_inner_for_sandbox(job, inp) if own_copy else set()
    unpacked_count = _unpack_installers(job, inp) + _unpack_nested_archives(job, inp, skip=opened)
    if own_copy:
        count = sum(1 for p in inp.rglob("*") if p.is_file())
    else:
        unpacked_count += attached
    msg = f"{count} dosya hazır" + (f" (+ kurulum içi {unpacked_count} dosya çıkarıldı)." if unpacked_count else ".")
    job.stage("extract", "done", msg)


# ======================================================================== 2. inventory
# Failures must be loud: a check that silently returns nothing makes every program look unsigned.
SIGCHECK_PS1 = r"""param([string]$ListFile, [string]$OutFile)
$ErrorActionPreference = 'Stop'
$fatal = $null
try { Import-Module Microsoft.PowerShell.Security -ErrorAction Stop }
catch { $fatal = "Microsoft.PowerShell.Security yuklenemedi: " + $_.Exception.Message }
$out = New-Object System.Collections.ArrayList
foreach ($p in [IO.File]::ReadAllLines($ListFile)) {
    if (-not $p) { continue }
    $st = 'Error'; $msg = ''; $signer = ''; $issuer = ''
    if ($fatal) { $msg = $fatal }
    else {
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
            $st = [string]$s.Status; $msg = [string]$s.StatusMessage
            if ($s.SignerCertificate) { $signer = $s.SignerCertificate.Subject; $issuer = $s.SignerCertificate.Issuer }
        } catch { $msg = "Get-AuthenticodeSignature: " + $_.Exception.Message }
    }
    [void]$out.Add([pscustomobject]@{ Path = $p; Status = $st; Message = $msg; Signer = $signer; Issuer = $issuer })
}
[IO.File]::WriteAllText($OutFile, (ConvertTo-Json -InputObject @($out) -Depth 3 -Compress), (New-Object System.Text.UTF8Encoding($false)))
"""


def _windows_powershell() -> List[str]:
    """Windows PowerShell 5.1 by full path, so a PowerShell 7 on PATH can't be picked up instead."""
    exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    return [str(exe) if exe.exists() else "powershell"]


def _windows_powershell_env() -> Dict[str, str]:
    """Environment without an inherited PSModulePath. When the panel is started from PowerShell 7 (or on CI runners),
    PSModulePath lists PowerShell 7 module folders, and Windows PowerShell 5.1 may load their incompatible copy of
    Microsoft.PowerShell.Security. Without the variable, 5.1 uses its own default module path."""
    return {k: v for k, v in os.environ.items() if k.lower() != "psmodulepath"}


def check_signatures(case_dir: Path, paths: List[str], progress=None):
    """Authenticode check in batches -> (results by path, number of files whose batch timed out).
    A batch that times out (huge installers, busy disk) leaves its files 'Unknown' instead of failing the analysis."""
    res: Dict[str, Dict[str, str]] = {}
    if not paths:
        return res, 0
    ps1, lst, out = case_dir / "_sigcheck.ps1", case_dir / "_sigcheck_in.txt", case_dir / "_sigcheck_out.json"
    ps1.write_text(SIGCHECK_PS1, encoding="utf-8")
    timed_out = 0
    try:
        for start in range(0, len(paths), SIGCHECK_BATCH):
            batch = paths[start:start + SIGCHECK_BATCH]
            if progress:
                progress(start, len(paths))
            lst.write_text("\n".join(batch), encoding="utf-8-sig")
            out.unlink(missing_ok=True)
            try:
                proc = subprocess.run(_windows_powershell() + ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps1),
                                                                 "-ListFile", str(lst), "-OutFile", str(out)],
                                      capture_output=True, text=True, errors="replace", env=_windows_powershell_env(),
                                      timeout=max(120, len(batch) // 2), creationflags=NO_WINDOW)
            except subprocess.TimeoutExpired:
                timed_out += len(batch)
                continue
            items = _read_json(out)
            if not isinstance(items, list):
                # the script itself did not run (or crashed before writing): keep PowerShell's own error text
                why = ((proc.stderr or "") + (proc.stdout or "")).strip().splitlines()
                detail = " ".join(why[-3:])[:400] or f"çıkış kodu {proc.returncode}"
                for p in batch:
                    res[p] = {"status": "Error", "message": f"PowerShell imza kontrolü çalışmadı: {detail}", "signer": "", "issuer": ""}
                continue
            for item in items:
                res[item["Path"]] = {"status": item.get("Status") or "Unknown", "message": item.get("Message") or "",
                                     "signer": item.get("Signer") or "", "issuer": item.get("Issuer") or ""}
    finally:
        for f in (ps1, lst, out):
            f.unlink(missing_ok=True)
    for p in paths:
        res.setdefault(p, {"status": "Unknown", "message": "imza kontrolü zaman aşımına uğradı" if timed_out else "kontrol edilemedi",
                           "signer": "", "issuer": ""})
    return res, timed_out


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def stage_inventory(job: Job) -> None:
    job.stage("inventory", "running", "Dosyalar hash'leniyor...")
    time.sleep(AV_SETTLE_SEC)  # let real-time antivirus act, so quarantined files show up as missing
    inp = job.input_dir
    file_entries: List[tuple[Path, str, bool]] = [
        (p, str(p.relative_to(inp)), False) for p in inp.rglob("*") if p.is_file()
    ]
    unpacked = job.unpacked_dir
    if unpacked.is_dir():
        for p in unpacked.rglob("*"):
            if p.is_file():
                file_entries.append((p, f"[paket içi] {p.relative_to(unpacked)}", True))
    items: List[Dict[str, Any]] = []
    for i, (p, rel_name, is_unpacked) in enumerate(file_entries, 1):
        if i % 100 == 0:
            job.check_cancel()
            job.stage("inventory", "running", f"Hash: {i} / {len(file_entries)} dosya")
        rec = {"rel": rel_name, "path": str(p), "size": 0, "sha256": None, "is_pe": False,
               "is_script": p.suffix.lower() in SCRIPT_EXT,
               "is_doc": p.suffix.lower() in DOC_EXT,
               "config_flag": bool(p.suffix.lower() in {".pimx", ".iss"} or _CONFIG_FILE_NAME_RX.search(p.name)),
               "spoof_flag": False,
               "name_flag": bool(NAME_RX.search(p.name)) or p.name.lower() in analyzer.SUSPICIOUS_FILENAMES,
               "sig": None, "missing": False, "unpacked": is_unpacked}
        try:
            rec["size"] = p.stat().st_size
            with open(p, "rb") as f:
                head = f.read(64)
            rec["is_pe"] = head[:2] == b"MZ"
            rec["spoof_flag"] = bool(analyzer.detect_spoofing(p, head))
            rec["sha256"] = _sha256(p)
        except Exception:
            rec["missing"] = not p.exists()
            if rec["missing"]:
                job.log(f"Dosya kayboldu (antivirüs karantinası?): {rec['rel']}")
        items.append(rec)

    to_sign = [r["path"] for r in items if (r["is_pe"] or r["is_script"]) and not r["missing"]]
    job.stage("inventory", "running", f"{len(to_sign)} dosyanın dijital imzası kontrol ediliyor...")
    sigs, sig_timeouts = check_signatures(
        job.case_dir, to_sign, lambda done, total: job.stage("inventory", "running", f"Dijital imza: {done} / {total} dosya"))
    if sig_timeouts:
        job.log(f"UYARI: {sig_timeouts} dosyanın imza kontrolü zaman aşımına uğradı; bunlar 'Unknown' (imzasız gibi) sayıldı.")
    sig_errors = [v for v in sigs.values() if v.get("status") == "Error"]
    if sig_errors:
        job.log(f"UYARI: {len(sig_errors)} dosyanın dijital imzası kontrol edilemedi: {sig_errors[0]['message'][:300]}")
    for r in items:
        if r["path"] in sigs:
            r["sig"] = sigs[r["path"]]

    src = Path(job.state["sample"])
    original = None
    if src.is_file():
        original = {"rel": f"[orijinal] {src.name}", "path": str(src), "size": src.stat().st_size, "sha256": _sha256(src),
                    "is_pe": False, "is_script": False, "name_flag": False, "sig": None, "missing": False, "original": True}
    _write_json(job.case_dir / "inventory.json", {"original": original, "files": items})

    pe = [r for r in items if r["is_pe"]]
    unsigned = [r for r in pe if not r["sig"] or r["sig"]["status"] != "Valid"]
    mismatch = [r for r in items if r["sig"] and r["sig"]["status"] == "HashMismatch"]
    missing = [r for r in items if r["missing"]]
    job.state["inventory"] = {
        "files": len(items), "pe": len(pe), "unsigned": len(unsigned), "hash_mismatch": len(mismatch), "missing": len(missing),
        "sig_errors": len(sig_errors), "sig_error_msg": sig_errors[0]["message"][:300] if sig_errors else "",
        "original_sha256": original["sha256"] if original else None,
        "unsigned_list": [{"rel": r["rel"], "status": (r["sig"] or {}).get("status", "Unknown"), "sha256": r["sha256"]} for r in unsigned[:80]],
        "missing_list": [r["rel"] for r in missing[:50]],
    }
    job.stage("inventory", "done", f"{len(items)} dosya, {len(pe)} çalıştırılabilir, {len(unsigned)} imzasız, {len(mismatch)} imzası bozuk.")


def _load_inventory(job: Job) -> Dict[str, Any]:
    return _read_json(job.case_dir / "inventory.json") or {"original": None, "files": []}


# ======================================================================== 3. static
_PAGE_EXT = (".html", ".htm", ".xhtml", ".svg")


def _candidate_score(r: Dict[str, Any]) -> int:
    if r.get("missing") or not r.get("sha256"):
        return 0
    status = (r.get("sig") or {}).get("status")
    score = 0
    if r.get("spoof_flag"):
        score += 120
    if r["name_flag"]:
        if r["is_pe"] or r["is_script"] or r.get("is_doc") or r.get("config_flag"):
            score += 100
        else:
            score += 10
    if status == "HashMismatch":
        score += 80
    if r["is_script"]:
        score += 50
    if r.get("config_flag"):
        score += 45
    if r["is_pe"] and status != "Valid":
        score += 40
    if r.get("is_doc"):
        score += 5 if r["rel"].lower().endswith(_PAGE_EXT) else 30       # programs ship hundreds of help pages
    if r["rel"].lower().endswith(".exe"):
        score += 10
    if _VENDOR_JS_RX.search(r["rel"]) and not r["name_flag"] and not r.get("spoof_flag"):
        score = max(1, score - 45)
    return score


STATIC_MAX_FILES = 200           # most suspicious first ...
STATIC_ALWAYS_FILES = 40         # ... at least this many, then more while the time budget lasts
STATIC_BUDGET_SEC = 180


def stage_static(job: Job) -> None:
    job.stage("static", "running", "Şüpheli dosyalar seçiliyor...")
    inv = _load_inventory(job)
    ranked = sorted((r for r in inv["files"] if _candidate_score(r) > 0), key=lambda r: (-_candidate_score(r), r["size"]))
    picks = ranked[:STATIC_MAX_FILES]
    if not picks:
        picks = sorted((r for r in inv["files"] if r["is_pe"] and r["sha256"]), key=lambda r: -r["size"])[:5]
    results = []
    started = time.time()
    for i, r in enumerate(picks, 1):
        job.check_cancel()
        if i > STATIC_ALWAYS_FILES and time.time() - started > STATIC_BUDGET_SEC:
            picks = picks[:i - 1]
            break
        job.stage("static", "running", f"İnceleniyor ({i}/{len(picks)}): {r['rel']}")
        try:
            res = analyzer.analyze_single_file(r["path"], r["sig"] or {"status": "Unknown", "message": "", "signer": "", "issuer": ""})
            res["rel"] = r["rel"]
            results.append(res)
        except Exception as e:
            job.log(f"Statik analiz hatası {r['rel']}: {e}")
    results.sort(key=lambda x: -x["risk_score"])
    job.state["static"] = results
    left_out = ranked[len(picks):]
    job.state["static_left_out"] = {"files": len(left_out), "programs": sum(1 for r in left_out if r["is_pe"])}
    top = results[0]["risk_score"] if results else 0
    _diff_package_patches(job, inv["files"])
    try:
        stage_families_static(job)
    except Exception as e:  # noqa: BLE001 - optional step; never fail the static stage
        job.log(f"Zararlı ailesi taraması hata verdi: {e}")
    fam = job.state.get("families") or {}
    fam_txt = f", {len(fam.get('static') or [])} dosyada zararlı ailesi imzası" if fam.get("static") else ""
    left_txt = f" En şüpheli dosyalar seçildi; {len(left_out)} aday sınır yüzünden incelenmedi." if left_out else ""
    job.stage("static", "done", f"{len(results)} dosya incelendi, en yüksek statik risk {top}/100{fam_txt}.{left_txt}")


PATCH_DIFF_BUDGET_SEC = 60


def _add_patch_diff(job: Job, original: Dict[str, Any], patched: Dict[str, Any], how: str) -> Dict[str, Any]:
    """Compares two files (rows with rel, path, sha256) and keeps the result in the case. Raises ValueError with a reason."""
    res = patch_diff.compare(Path(original["path"]), Path(patched["path"]))
    row = {"rel": patched["rel"], "original_rel": original["rel"], "sha256": patched.get("sha256") or "", "how": how, **res}
    with job.lock:
        kept = [d for d in job.state.get("patch_diffs") or [] if d.get("rel") != row["rel"]]
        job.state["patch_diffs"] = (kept + [row])[-20:]
    return row


def _diff_package_patches(job: Job, files: List[Dict[str, Any]]) -> None:
    """A crack often keeps the original next to its patched file (name.dll.bak, or the untouched copy in the program's
    own folder): shows what the patch changed without anyone asking."""
    job.state.pop("patch_diffs", None)
    end = time.time() + PATCH_DIFF_BUDGET_SEC
    for original, patched in patch_diff.find_pairs(files):
        job.check_cancel()
        if time.time() > end:
            break
        job.stage("static", "running", f"Yamalı dosya orijinaliyle karşılaştırılıyor: {patched['rel']}")
        try:
            row = _add_patch_diff(job, original, patched, "package")
            job.log(f"Yama karşılaştırması: {patched['rel']} ↔ {original['rel']}: {row['summary']}")
        except (ValueError, OSError) as e:
            job.log(f"Yama karşılaştırması yapılamadı ({patched['rel']}): {e}")


def diff_with_original(job: Job, patched_path: Path, original_path: str) -> Dict[str, Any]:
    """The panel's "compare with the original": the user points at an untouched copy of one of the sample's files."""
    orig = Path(str(original_path or "").strip().strip('"'))
    if not orig.is_file():
        raise PipelineError("Orijinal dosya bulunamadı.")
    st = next((x for x in job.state.get("static") or [] if Path(str(x.get("file_path") or "")) == patched_path), None)
    rec = {"rel": (st or {}).get("rel") or patched_path.name, "path": str(patched_path),
           "sha256": ((st or {}).get("hashes") or {}).get("sha256") or ""}
    try:
        row = _add_patch_diff(job, {"rel": orig.name, "path": str(orig)}, rec, "user")
    except ValueError as e:
        raise PipelineError(str(e))
    if job.state["status"] != "running":
        compute_verdict(job)
        write_report(job)
        job.save()
    return row


# ---------------------------------------------------------------- malware family + config (CAPE parsers)
# Separate Python 3.12+ environment with CAPE-parsers, and CAPE's family YARA rules (GPLv3, kept outside this
# repository): %LOCALAPPDATA%\SafeBox\extractor-venv and ...\cape-rules. Overridable for other setups.
_SAFEBOX_HOME = Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()) / "SafeBox"
EXTRACTOR_PY = Path(os.environ.get("SAFEBOX_EXTRACTOR_PY") or (_SAFEBOX_HOME / "extractor-venv" / "Scripts" / "python.exe"))
CAPE_RULES_DIR = Path(os.environ.get("SAFEBOX_CAPE_RULES") or (_SAFEBOX_HOME / "cape-rules"))
EXTRACTOR_SCRIPT = Path(__file__).resolve().parent / "config_extractor.py"
_FAMILY_MAX_FILES = 40

# mitmproxy (mitmdump.exe, MIT license; downloaded separately, unsigned upstream build) for HTTPS decryption.
# It only ever runs inside the sandbox. Pinned by hash so a swapped file is not mapped into the sandbox.
MITM_DIR = Path(os.environ.get("SAFEBOX_MITM_DIR") or (_SAFEBOX_HOME / "mitmproxy"))
MITM_SHA256 = os.environ.get("SAFEBOX_MITM_SHA256") or "e2f05da6385d8c76c2f5b7b23b5d0f7e2c23483b5ece99fe1f4e3b0c04c5f8b5"
HTTPS_ADDON = Path(__file__).resolve().parent / "sandbox" / "https_logger.py"
_HTTPS_LOG_MAX = 20 * 1024 * 1024


def mitm_available() -> bool:
    exe = MITM_DIR / "mitmdump.exe"
    if not exe.is_file() or not HTTPS_ADDON.is_file():
        return False
    try:
        return _sha256_file(exe) == MITM_SHA256.lower()
    except OSError:
        return False


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def summarize_https_log(out: Path) -> Dict[str, Any]:
    """Reads the addon's JSON lines (untrusted: written inside the sandbox). Keeps plain, capped fields."""
    p = out / "https_log.jsonl"
    res: Dict[str, Any] = {"flows": [], "tls_failed": [], "count": 0}
    raw = read_untrusted_text(p, _HTTPS_LOG_MAX)
    hosts_failed: List[str] = []
    for line in raw.splitlines():
        try:
            r = clean_untrusted(json.loads(line))
        except (ValueError, RecursionError):
            continue
        if not isinstance(r, dict):
            continue
        if r.get("tls_failed"):
            h = str(r.get("host") or "")[:200]
            if h and h not in hosts_failed:
                hosts_failed.append(h)
            continue
        res["count"] += 1
        if len(res["flows"]) < 400:
            res["flows"].append({
                "t": str(r.get("t") or "")[:8], "method": str(r.get("method") or "")[:10],
                "url": str(r.get("url") or "")[:600], "host": str(r.get("host") or "")[:200],
                "status": r.get("status") if isinstance(r.get("status"), int) else None,
                "req_bytes": r.get("req_bytes") if isinstance(r.get("req_bytes"), int) else 0,
                "req_type": str(r.get("req_type") or "")[:100], "req_preview": str(r.get("req_preview") or "")[:1024],
                "resp_bytes": r.get("resp_bytes") if isinstance(r.get("resp_bytes"), int) else 0,
                "ua": str(r.get("ua") or "")[:200], "error": str(r.get("error") or "")[:200]})
    res["tls_failed"] = hosts_failed[:100]
    return res
_FAMILY_MAX_BYTES = 64 * 1024 * 1024


def config_extractor_available() -> bool:
    return EXTRACTOR_PY.is_file() and CAPE_RULES_DIR.is_dir() and EXTRACTOR_SCRIPT.is_file()


def run_config_extractor(files: List[Dict[str, Any]], timeout: int = 300) -> Dict[str, Any]:
    """Runs config_extractor.py in its own environment and process (it reads suspicious files with third-party
    parsers). files: [{"label", "path", "xor_key"?}]. Returns its JSON, or {"ok": False, "error": ...}."""
    if not files:
        return {"ok": True, "results": []}
    if not config_extractor_available():
        return {"ok": False, "error": "aile/ayar ayıklayıcı kurulu değil"}
    req = {"rules_dir": str(CAPE_RULES_DIR), "max_bytes": _FAMILY_MAX_BYTES, "files": files}
    try:
        p = subprocess.run([str(EXTRACTOR_PY), "-I", str(EXTRACTOR_SCRIPT)], input=json.dumps(req).encode("utf-8"),
                           capture_output=True, timeout=timeout, creationflags=NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"[:300]}
    try:
        return json.loads(p.stdout.decode("utf-8", "replace") or "{}") or {"ok": False, "error": "boş çıktı"}
    except ValueError:
        return {"ok": False, "error": (p.stderr.decode("utf-8", "replace") or "geçersiz çıktı")[-300:]}


def _family_candidates(job: Job) -> List[Dict[str, Any]]:
    """Executables from static analysis, riskiest first: unsigned/odd ones are where a stealer hides."""
    out = []
    for st in sorted(job.state.get("static") or [], key=lambda x: -(x.get("risk_score") or 0)):
        path = st.get("file_path")
        pe = (st.get("pe_info") or {}).get("is_pe")
        if not path or not (pe or str(st.get("extension") or "").lower() in (".exe", ".dll", ".scr", ".bin")):
            continue
        try:
            if Path(path).stat().st_size > _FAMILY_MAX_BYTES:
                continue
        except OSError:
            continue
        out.append({"label": st.get("rel") or Path(path).name, "path": path})
        if len(out) >= _FAMILY_MAX_FILES:
            break
    return out


def stage_families_static(job: Job) -> None:
    """Family detection + config extraction on the sample's executables (part of the static stage)."""
    if not config_extractor_available():
        job.state["families"] = {"status": "unavailable"}
        return
    cands = _family_candidates(job)
    if not cands:
        job.state["families"] = {"status": "done", "static": []}
        return
    job.stage("static", "running", f"Zararlı ailesi / ayar taraması ({len(cands)} çalıştırılabilir dosya)...")
    res = run_config_extractor(cands)
    if not res.get("ok"):
        job.log(f"Zararlı ailesi taraması yapılamadı: {res.get('error')}")
        job.state["families"] = {"status": "error", "error": str(res.get("error"))[:300]}
        return
    hits = [r for r in res.get("results") or [] if r.get("families") or r.get("generic")]
    job.state["families"] = {"status": "done", "static": hits, "checked": len(cands)}
    job.log(f"Zararlı ailesi taraması: {len(cands)} dosya, {res.get('parsers')} ayıklayıcı, {res.get('rules')} kural — "
            + (", ".join(f"{','.join(h.get('families') or h.get('generic'))} ({h['label']})" for h in hits[:6]) or "eşleşme yok"))


def _memory_family_scan(job: Job, out: Path) -> List[Dict[str, Any]]:
    """Same, on the memory dumps (packed stealers show their config only in memory). Dumps stay XOR-encoded on
    disk; the extractor decodes them in memory."""
    d = out / MEMDUMP_DIR
    if not d.is_dir() or not config_extractor_available():
        return []
    files = []
    for p in sorted(d.iterdir()):
        m = _MEMDUMP_RX.match(p.name)
        if m and not m.group("base") and p.is_file() and p.stat().st_size <= _MEMDUMP_MAX_FILE:
            when =", erken döküm" if m.group("early") else ""
            files.append({"label": f"{m.group('proc')}.exe (pid {m.group('pid')}{when})", "path": str(p),
                          "xor_key": MEMDUMP_KEY.hex()})
    if not files:
        return []
    res = run_config_extractor(files)
    if not res.get("ok"):
        job.log(f"Bellek dökümünde aile taraması yapılamadı: {res.get('error')}")
        return []
    return [r for r in res.get("results") or [] if r.get("families") or r.get("generic")]


# ======================================================================== 4. VirusTotal
def _uploadable(r: Dict[str, Any], inv: Dict[str, Any]) -> bool:
    """Only programs and scripts ever leave the machine. Uploads become downloadable by paying VT users, so documents,
    photos or an archive of personal files must never be sent - even if their name looks suspicious ('license.pdf').
    The original archive is uploaded only if it actually contains programs/scripts."""
    if r.get("original"):
        src = Path(r["path"])
        if src.suffix.lower() in SCRIPT_EXT:
            return True
        try:
            with open(src, "rb") as f:
                if f.read(2) == b"MZ":
                    return True
        except OSError:
            return False
        return any(x.get("is_pe") or x.get("is_script") for x in inv.get("files", []))
    return bool(r.get("is_pe") or r.get("is_script"))


def _select_vt_picks(job: Job, inv: Dict[str, Any]) -> List[Dict[str, Any]]:
    by_sha: Dict[str, Dict[str, Any]] = {}
    order: List[Dict[str, Any]] = []
    if inv.get("original"):
        order.append(inv["original"])
    static_paths = {s["file_path"]: s["risk_score"] for s in job.state["static"]}
    files_by_path = {r["path"]: r for r in inv["files"]}
    for s in job.state["static"]:
        r = files_by_path.get(s["file_path"])
        if r:
            order.append(r)
    for r in sorted(inv["files"], key=lambda r: (-_candidate_score(r), r["size"])):
        if _candidate_score(r) > 0 and r["path"] not in static_paths:
            order.append(r)
    for r in order:
        if r.get("sha256") and r["sha256"] not in by_sha:
            by_sha[r["sha256"]] = r
    return list(by_sha.values())[: int(job.opt("max_vt")) + (1 if inv.get("original") else 0)]


def _get_intel_config() -> Dict[str, Any]:
    """Reads intel config with vt_client fallback for circl_enabled/tf_enabled across branches."""
    icfg = dict(intel_client.get_intel_config())
    if "circl_enabled" not in icfg or "tf_enabled" not in icfg:
        raw = vt_client.load_config()
        icfg.setdefault("circl_enabled", bool(raw.get("circl_enabled", False)))
        icfg.setdefault("tf_enabled", bool(raw.get("tf_enabled", False)))
    return icfg


def _has_intel_sources() -> bool:
    if intel_client.has_configured_sources():
        return True
    icfg = _get_intel_config()
    return bool(icfg.get("circl_enabled") or icfg.get("tf_enabled"))


def _intel_sources(icfg: Dict[str, Any]) -> Dict[str, bool]:
    """Which extra sources to ask, as arguments of intel_client.query_hash_intel."""
    return {
        "run_mb": bool(icfg.get("mb_enabled") or icfg.get("mb_api_key")),
        "run_ha": bool(icfg.get("ha_api_key")),
        "run_circl": bool(icfg.get("circl_enabled")),
        "run_tf": bool(icfg.get("tf_enabled")),
        "run_triage": bool(icfg.get("triage_api_key")),
    }


def _query_extra_intel_for_entries(job: Job, picks: List[Dict[str, Any]], entries: List[Dict[str, Any]], indices: List[int]) -> int:
    sources = _intel_sources(_get_intel_config())
    if not any(sources.values()) or not indices:
        return 0
    hits = 0
    for idx in indices:
        job.check_cancel()
        r, e = picks[idx], entries[idx]
        job.stage("vt", "running", f"Ek istihbarat (MB/HA/CIRCL/TF/Triage) sorgusu: {r['rel']}")
        res = intel_client.query_hash_intel(r["sha256"], **sources)
        e["intel"] = res
        summary = res.get("summary") or ("CIRCL Hashlookup: bilinen temiz (NSRL)" if res.get("known_good") else "")
        if res.get("any_found"):
            hits += 1
            if "kota" in e["status"].lower():
                e["status"] += f" — {summary}"
            else:
                e["status"] = summary or "Ek istihbaratta kayıtlı"
        elif "kota" in e["status"].lower():
            e["status"] += " (ek istihbarat temiz)"
        elif not e["result"]:
            e["status"] = "VT/ek istihbaratta yok"
        compute_verdict(job)
        job.save()
    return hits


def _vt_check_cancel(job: Job, stop: Optional[threading.Event]) -> None:
    job.check_cancel()
    if stop is not None and stop.is_set():
        raise Cancelled()


def stage_vt(job: Job, stop: Optional[threading.Event] = None) -> None:
    key = vt_client.get_api_key()
    intel_backup = _has_intel_sources()
    if not key and not intel_backup:
        job.stage("vt", "skipped", "API anahtarı yok. Sağ üstten anahtar girerseniz bu adım otomatik çalışır.")
        return
    inv = _load_inventory(job)
    picks = _select_vt_picks(job, inv)
    entries: List[Dict[str, Any]] = [{"rel": r["rel"], "sha256": r["sha256"], "size": r["size"], "status": "Sırada", "result": None,
                                      "gui_url": f"https://www.virustotal.com/gui/file/{r['sha256']}"} for r in picks]
    job.state["vt"] = entries
    if not key:
        hits = _query_extra_intel_for_entries(job, picks, entries, list(range(len(picks))))
        job.stage("vt", "done", f"VT anahtarı yok — ek istihbaratta {len(picks)} dosya hash'i sorgulandı ({hits} eşleşme).")
        return

    # Phase 1: hash lookups for every pick, so already-known malware shows up immediately.
    # Phase 2: upload the unknown ones.  Phase 3: wait for all pending scans together.
    unknown: List[int] = []
    quota = False                       # once the quota is used up, every further call is pointless
    fallback_indices: List[int] = []
    for i, (r, e) in enumerate(zip(picks, entries)):
        _vt_check_cancel(job, stop)
        if quota:
            e["status"] = "Sorgulanmadı (VirusTotal kotası doldu)"
            fallback_indices.append(i)
            continue
        job.stage("vt", "running", f"1/3 Hash sorgusu ({i + 1}/{len(picks)}): {r['rel']} — ücretsiz API dakikada 4 istek kabul eder")
        try:
            e["result"] = vt_client.lookup(r["sha256"], key)
            if e["result"]:
                e["status"] = "VT'de kayıtlı"
            elif not job.opt("vt_upload"):
                e["status"] = "VT'de yok (yükleme kapalı)"
                fallback_indices.append(i)
            elif not _uploadable(r, inv):
                e["status"] = "VT'de yok (program değil; gizlilik için yüklenmedi)"
            elif r["size"] > vt_client.MAX_UPLOAD:
                e["status"] = "VT'de yok (650 MB'tan büyük, yüklenemez)"
                fallback_indices.append(i)
            else:
                e["status"] = "VT'de yok — yüklenecek"
                unknown.append(i)
        except vt_client.VtQuotaError:
            quota = True
            e["status"] = "Sorgulanmadı (VirusTotal kotası doldu)"
            fallback_indices.append(i)
        except Exception as ex:
            e["status"] = f"Hata: {ex}"
            fallback_indices.append(i)
        compute_verdict(job)
        job.save()

    pending: Dict[int, str] = {}
    for n, i in enumerate(unknown, 1):
        _vt_check_cancel(job, stop)
        r, e = picks[i], entries[i]
        if quota:
            e["status"] = "VT'de yok — yüklenmedi (kota doldu)"
            fallback_indices.append(i)
            continue
        job.stage("vt", "running", f"2/3 Yükleniyor ({n}/{len(unknown)}): {r['rel']} ({r['size'] / 1048576:.1f} MB)")
        try:
            pending[i] = vt_client.upload(r["path"], key)
            e["status"] = "Yüklendi — taranıyor"
        except vt_client.VtQuotaError:
            quota = True
            e["status"] = "VT'de yok — yüklenmedi (kota doldu)"
            fallback_indices.append(i)
        except Exception as ex:
            e["status"] = f"Yükleme hatası: {ex}"
            fallback_indices.append(i)
        job.save()

    deadline = time.time() + 10 * 60
    while pending and time.time() < deadline and not quota:
        for i, aid in list(pending.items()):
            _vt_check_cancel(job, stop)
            job.stage("vt", "running", f"3/3 VirusTotal taramaları bekleniyor ({len(pending)} dosya kaldı): {picks[i]['rel']}")
            try:
                if vt_client.analysis_done(aid, key):
                    entries[i]["result"] = vt_client.lookup(picks[i]["sha256"], key)
                    entries[i]["status"] = "Yüklendi ve tarandı"
                    del pending[i]
                    compute_verdict(job)
                    job.save()
            except vt_client.VtQuotaError:
                quota = True
                fallback_indices.append(i)
                break
            except Exception as ex:
                entries[i]["status"] = f"Hata: {ex}"
                del pending[i]
            if time.time() >= deadline:
                break
    for i in pending:
        if i not in fallback_indices:
            entries[i]["status"] = "Yüklendi, tarama sonucu alınamadı (VT linkinden sonra bakın)"
    if intel_backup and fallback_indices:
        _query_extra_intel_for_entries(job, picks, entries, sorted(set(fallback_indices)))
    flagged = sum(1 for e in job.state["vt"] if (e["result"] and e["result"]["stats"]["malicious"] > 0) or (e.get("intel") or {}).get("malicious"))
    if quota:
        job.log(vt_client.QUOTA_MSG)
        job.stage("vt", "done", f"Kota doldu: {sum(1 for e in entries if e['result'])} / {len(picks)} dosya sorgulanabildi, "
                                f"{flagged} tanesi işaretlendi. Kalanlar yarın tekrar denenebilir.")
    else:
        job.stage("vt", "done", f"{len(picks)} dosya sorgulandı, {flagged} tanesi en az bir motor tarafından işaretlendi.")


def _check_dropped_files_vt(job: Job, beh: Dict[str, Any]) -> None:
    """Queries VirusTotal (and MalwareBazaar/Hybrid Analysis/CIRCL/ThreatFox fallback) by SHA-256 for dropped executables.
    Only hash lookup is performed (no uploads, zero data leakage risk)."""
    key = vt_client.get_api_key()
    intel_backup = _has_intel_sources()
    if not key and not intel_backup:
        return
    dropped = (beh.get("Files") or {}).get("DroppedHashes") or []
    if not isinstance(dropped, list) or not dropped:
        return

    seen_shas = {str(e.get("sha256") or "").strip().lower() for e in job.state.get("vt", []) if e.get("sha256")}
    new_drops: List[Dict[str, Any]] = []
    for item in dropped:
        if not isinstance(item, dict):
            continue
        raw_sha = item.get("SHA256")
        if not isinstance(raw_sha, str):
            continue
        sha = raw_sha.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha) or sha in seen_shas:
            continue
        seen_shas.add(sha)
        raw_path = item.get("Path")
        safe_path = raw_path if isinstance(raw_path, str) and raw_path.strip() else "unknown.exe"
        try:
            safe_size = max(0, int(item.get("Size") or 0))
        except (TypeError, ValueError):
            safe_size = 0
        new_drops.append({"Path": safe_path, "SHA256": sha, "Size": safe_size})
        if len(new_drops) >= 10:
            break
    if not new_drops:
        return

    msg = f"Sandbox içinde bırakılan {len(new_drops)} yeni çalıştırılabilir dosyanın hash'i sorgulanıyor..."
    job.log(msg)
    job.stage("sandbox", "running", msg)
    sources = _intel_sources(_get_intel_config() if intel_backup else {})
    quota = False
    for item in new_drops:
        job.check_cancel()
        sha = item["SHA256"]
        p_name = Path(item["Path"]).name or "unknown.exe"
        rel_label = f"[bırakılan] {p_name}"
        entry: Dict[str, Any] = {
            "rel": rel_label,
            "path": item["Path"],
            "sha256": sha,
            "size": item["Size"],
            "status": "Sırada",
            "result": None,
            "gui_url": f"https://www.virustotal.com/gui/file/{sha}",
            "dropped": True,
        }
        need_fallback = False
        if key and not quota:
            try:
                res = vt_client.lookup(sha, key)
                if res:
                    entry["result"] = res
                    entry["status"] = "VT'de kayıtlı (bırakılan dosya)"
                else:
                    entry["status"] = "VT'de yok (bırakılan dosya)"
                    need_fallback = True
            except vt_client.VtQuotaError:
                quota = True
                entry["status"] = "Sorgulanmadı (VirusTotal kotası doldu)"
                need_fallback = True
            except Exception as ex:
                entry["status"] = f"Hata: {ex}"
                need_fallback = True
        else:
            need_fallback = True
            entry["status"] = "Sorgulanmadı (VirusTotal kotası doldu)" if quota else "VT anahtarı yok"

        if need_fallback and any(sources.values()):
            ires = intel_client.query_hash_intel(sha, **sources)
            entry["intel"] = ires
            if ires.get("any_found"):
                summary = ires.get("summary") or ("CIRCL Hashlookup: bilinen temiz (NSRL)" if ires.get("known_good") else "kayıtlı")
                entry["status"] = f"{summary} (bırakılan dosya)"
            elif not key:
                entry["status"] = "Ek istihbaratta yok (bırakılan dosya)"

        job.state["vt"].append(entry)
        compute_verdict(job)
        job.save()

    if quota:
        job.log(vt_client.QUOTA_MSG)


# ======================================================================== 5. sandbox
_WINDOW_SETTLE_SEC = 3.0      # after the sandbox desktop is up, before touching its viewer window
_WINDOW_WATCH_SEC = 10.0      # how often "show the sandbox window" checks that the viewer is still there


# The monitor script inside the sandbox is ASCII-only (Windows PowerShell 5.1 reads a BOM-less script as the ANSI
# code page), so its status lines have no Turkish letters. They are put back here for the panel.
_MONITOR_STATUS_TR = {
    "preparing": "Hazırlanıyor",
    "Ornek sandbox icine kopyalaniyor": "Örnek sandbox içine kopyalanıyor",
    "Disk goruntusu sandbox diskine kopyalaniyor": "Disk görüntüsü sandbox diskine kopyalanıyor",
    "Temiz sistem goruntusu (baseline) aliniyor": "Karşılaştırma için temiz sistem görüntüsü alınıyor",
    "Bellek dokumu aliniyor (ornek islemleri)": "Örneğin işlemlerinin bellek dökümü alınıyor",
    "Temiz Windows Gezgini bellegi aliniyor (karsilastirma icin)": "Karşılaştırma için temiz Windows Gezgini'nin belleği alınıyor",
    "Ag kaydi durduruluyor ve donusturuluyor": "Ağ kaydı durduruluyor ve dönüştürülüyor",
    "Son sistem goruntusu aliniyor ve karsilastiriliyor": "Son sistem görüntüsü alınıyor ve karşılaştırılıyor",
    "done": "İzleme bitti, sonuçlar toplanıyor",
}
_MONITOR_WATCH_RX = re.compile(r"^Izleniyor: (\d+) sn kaldi, (\d+) yeni islem \((\d+) ornekten\), (\d+) baglanti$")


def monitor_status_text(raw: str) -> str:
    """status.txt is written inside the sandbox (untrusted): known lines are translated, anything else is passed on
    capped (the panel escapes it)."""
    s = (raw or "").strip()
    if s in _MONITOR_STATUS_TR:
        return _MONITOR_STATUS_TR[s]
    m = _MONITOR_WATCH_RX.match(s)
    if m:
        left, procs, sample, conns = m.groups()
        return f"İzleniyor: {left} sn kaldı · {procs} yeni işlem ({sample} tanesi örnekten) · {conns} bağlantı"
    return s[:200]


def _arrange_sandbox_window_when_ready(job: Job, front: bool, wait_sec: int = 300) -> None:
    """Shows the sandbox on screen ("show the sandbox window") or keeps it behind the other windows.

    Waits until the sandbox desktop is up (the monitor inside writes status.txt / live.json) instead of grabbing
    the first window that appears: that one is the viewer still connecting. In "show" mode the window is also
    watched during the run: if the viewer is gone while the sandbox keeps running, a new one is opened with
    `wsb connect` (at most 3 times). Never minimized; runs in the background; best effort."""
    out = job.output_dir

    def running() -> bool:
        return job.state.get("status") == "running" and job.state["stages"]["sandbox"]["status"] == "running"

    def worker():
        deadline = time.time() + wait_sec
        while running() and time.time() < deadline:
            if (out / "status.txt").exists() or (out / "live.json").exists():
                break
            time.sleep(min(2.0, _WINDOW_WATCH_SEC))
        if not running():
            return
        time.sleep(_WINDOW_SETTLE_SEC)                 # let the viewer finish resizing to the sandbox desktop
        res = sbm.arrange_sandbox_window(front, reconnect=front)
        job.log("Sandbox penceresi: " + str(res.get("message") or ""))
        if not front:
            return
        reconnects, missing_since = 0, None
        while running() and reconnects < 3:
            time.sleep(_WINDOW_WATCH_SEC)
            if sbm.find_windows_of(sbm._SANDBOX_WINDOW_PROCS) or sbm.sandbox_state() is not True:
                missing_since = None
                continue
            missing_since = missing_since or time.time()
            if time.time() - missing_since < _WINDOW_WATCH_SEC:   # missing on two checks in a row, not a blip
                continue
            reconnects += 1
            res = sbm.arrange_sandbox_window(True)
            job.log(f"Sandbox penceresi kaybolmuştu ({reconnects}/3): " + str(res.get("message") or ""))
            missing_since = None
    if os.name == "nt":
        threading.Thread(target=worker, name=f"wsb-window-{job.id}", daemon=True).start()


RUN_KEY_NAME = "run.key"


def _new_run_key(job: Job) -> None:
    """A one-time key for the monitor to seal its result with (Inside-Sandbox.ps1, "Result seal"). Kept in memory only."""
    job._run_key = secrets.token_hex(32)
    job.state["sandbox"].pop("result_seal", None)
    (job.tools_dir / RUN_KEY_NAME).write_text(job._run_key, encoding="ascii")


def _take_back_run_key(job: Job, out: Path, final: bool = False) -> None:
    """Removes the key from the shared folder once the monitor has it: that happens before the sample starts."""
    if final or (out / "key.read").exists():
        try:
            (job.tools_dir / RUN_KEY_NAME).unlink(missing_ok=True)
        except OSError:
            pass                                # open in the sandbox this moment: tried again at the next look


def _check_result_seal(job: Job, out: Path) -> Optional[str]:
    """Did the monitor write behavior.json? "ok", "bad" (something else wrote or changed it), "unknown" (the monitor could
    not seal it) or None (no result, or a run without a key)."""
    key = getattr(job, "_run_key", None)
    result = out / "behavior.json"
    if not key or not is_own_file(result):
        return None
    if not is_own_file(out / "key.read"):
        return "unknown"
    sig = read_untrusted_text(out / "behavior.sig", 256).strip().lower()
    if sig == "error":
        return "unknown"
    mac = hmac.new(key.encode("ascii"), digestmod=hashlib.sha256)
    with open(result, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            mac.update(block)
    return "ok" if hmac.compare_digest(mac.hexdigest(), sig if sig.isascii() else "") else "bad"


def _observe_sandbox_loop(job: Job, out: Path, duration: int, check_alive_fn) -> None:
    started = time.time()
    deadline = started + duration + 15 * 60
    done_flag = out / "done.flag"
    misses = 0
    # Heartbeat: while observing, the monitor rewrites live.json every ~5 s.
    last_beat, last_beat_t, sample_started_t, max_gap = None, None, None, 0.0
    job.state["sandbox"].pop("monitor_lost", None)
    job.state["sandbox"].pop("monitor_max_gap", None)
    job.state["sandbox"].pop("early_end", None)
    job.state["sandbox"].pop("output_flood", None)
    monitor_seen = False
    while not done_flag.exists():
        time.sleep(4)
        now = time.time()
        _take_back_run_key(job, out)
        monitor_seen = monitor_seen or any((out / n).exists() for n in ("status.txt", "timeline.log", "live.json"))
        if not monitor_seen and now - started > MONITOR_START_SEC:
            # Seen live: the sandbox window opened but its logon command never ran. Nothing will come any more.
            job.state["sandbox"]["early_end"] = "no_monitor"
            job.log(f"Sandbox açıldı ama içindeki izleyici {MONITOR_START_SEC // 60} dakika içinde başlamadı; beklenmiyor.")
            break
        live = sanitize_sandbox_json(read_untrusted_json(out / "live.json", LIVE_JSON_MAX))
        if live:
            job.state["sandbox"]["live"] = live
            beat = (live.get("Updated"), live.get("SecondsLeft"), live.get("Phase"))
            if beat != last_beat:
                if last_beat_t is not None:
                    max_gap = max(max_gap, now - last_beat_t)
                last_beat, last_beat_t = beat, now
        if sample_started_t is None and _timeline_has(out, ("Sample started", "No runnable file")):
            sample_started_t = now
        status = monitor_status_text(read_untrusted_text(out / "status.txt", 4096))
        if status:
            job.state["sandbox"]["status_text"] = status
            job.state["stages"]["sandbox"]["msg"] = status
        observing = (live or {}).get("Phase", "observing") == "observing"
        silent_since = last_beat_t if last_beat_t is not None else sample_started_t
        if observing and silent_since is not None and now - silent_since > MONITOR_DEAD_SEC:
            job.state["sandbox"]["monitor_lost"] = {"after_sec": int(now - (sample_started_t or started)),
                                                    "silent_sec": int(now - silent_since),
                                                    "last_update": (live or {}).get("Updated")}
            job.log(f"İzleyici {int(now - silent_since)} sn'dir yanıt vermiyor — örnek izleme scriptini durdurmuş olabilir. "
                    "O ana kadar toplanan veriler saklandı.")
            job.save()
            break
        job.save()
        flood = output_flood(out)
        if flood:
            job.state["sandbox"]["output_flood"] = flood
            job.state["sandbox"]["early_end"] = "flood"
            job.log(f"Analiz klasörüne beklenenden çok veri yazılıyor ({flood['files']} dosya, {_human_size(flood['bytes'])}); "
                    "diskin dolmaması için izleme durduruluyor." if flood["reason"] == "size" else
                    "Diskte boş yer kalmıyor; izleme durduruluyor.")
            break
        if now > deadline:
            job.state["sandbox"]["early_end"] = "timeout"
            job.log("Sandbox zaman aşımına uğradı.")
            break
        if time.time() - started > 90:
            state = check_alive_fn()          # None = check failed (busy system): not evidence of closing
            misses = misses + 1 if state is False else 0
            if misses >= 3:
                job.state["sandbox"]["early_end"] = "closed"
                job.log("Sandbox penceresi izleme bitmeden kapatıldı.")
                break
    live = sanitize_sandbox_json(read_untrusted_json(out / "live.json", LIVE_JSON_MAX))
    if live:
        job.state["sandbox"]["live"] = live
    if max_gap > 60:
        job.state["sandbox"]["monitor_max_gap"] = int(max_gap)


def _parents_first(procs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """live.json lists the newest first; the process tree needs oldest first, and a parent before a child that started
    in the same second."""
    rest = sorted(procs, key=lambda p: str(p.get("FirstSeen") or ""))
    out: List[Dict[str, Any]] = []
    while rest:
        same = [p for p in rest if p.get("FirstSeen") == rest[0].get("FirstSeen")]
        pids = {str(p.get("Pid")) for p in same}
        i = next((n for n, p in enumerate(same) if str(p.get("Ppid")) not in pids or p.get("Ppid") == p.get("Pid")), 0)
        out.append(same[i])
        rest = [p for p in rest if p is not same[i]]
    return out


def partial_behavior(job: Job, live: Any) -> Optional[Dict[str, Any]]:
    """behavior.json is written only at the very end. When a run stops before that (window closed, monitor stopped, time
    out), the last live.json still holds the processes, connections and quick persistence check: this puts them in the
    same shape, marked "Partial", so they count in the verdict and the report. What only the final pass looks at
    (decoys, new files, drivers, listening ports...) is absent, not "clean"."""
    if not isinstance(live, dict) or not (live.get("Processes") or live.get("Connections") or live.get("Quick")):
        return None
    q = live.get("Quick") if isinstance(live.get("Quick"), dict) else {}
    return {
        "Partial": True,
        "Target": live.get("Target") or "", "TargetNote": live.get("TargetNote") or "",
        "Started": job.state["stages"]["sandbox"].get("started") or "", "Ended": live.get("Updated") or "",
        "CaptureStatus": "yok (izleme yarıda kaldı)", "RunMode": live.get("RunMode") or "",
        "LanBlock": live.get("LanBlock") if isinstance(live.get("LanBlock"), dict) else {},
        "Processes": _parents_first(live.get("Processes") or []),
        "Network": {"Connections": live.get("Connections") or []},
        "Persistence": {k: q.get(k) or [] for k in ("Services", "Tasks", "RunKeys", "Startup")},
        "Defender": {"Added": q.get("Defender") or []}, "Hosts": {"Added": q.get("Hosts") or []}, "Files": {},
    }


def _early_end_text(job: Job, partial: bool) -> str:
    """Stage message of a run that left no behavior.json."""
    sbx = job.state["sandbox"]
    if sbx.get("monitor_lost"):
        return "İzleyici yanıt vermeyi bıraktı (örnek tarafından durdurulmuş olabilir). Son canlı veriler aşağıda."
    end = sbx.get("early_end")
    if end == "no_monitor":
        return (f"Sandbox açıldı ama içindeki izleyici {MONITOR_START_SEC // 60} dakika içinde başlamadı; örnek çalıştırılmadı. "
                "Tekrar çalıştırın; yine olursa bilgisayarı yeniden başlatın.")
    if not partial:
        return "Sandbox davranış raporu (behavior.json) oluşmadı."
    if end == "flood":
        return "Örnek analiz klasörünü dosyayla doldurduğu ya da diskte yer kalmadığı için izleme durduruldu. O ana kadar toplanan veriler sonuca eklendi."
    if end == "closed":
        return "Sandbox izleme bitmeden kapandı. O ana kadar toplanan veriler sonuca eklendi."
    return "Sandbox izlemesi tamamlanmadı. O ana kadar toplanan veriler sonuca eklendi."


SANDBOX_RUNNABLE_EXT = {".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
                        ".scr", ".com", ".lnk", ".pif", ".jar", ".reg", ".dll"}
DISC_IMAGE_EXT = {".iso", ".img"}


def _image_only_input(job: Job) -> Optional[Path]:
    """The largest disc image when the input has no runnable file but has an .iso/.img, else None."""
    inp = job.input_dir
    files = [p for p in inp.rglob("*") if p.is_file()] if inp.is_dir() else []
    if not files or any(p.suffix.lower() in SANDBOX_RUNNABLE_EXT for p in files):
        return None
    images = sorted((p for p in files if p.suffix.lower() in DISC_IMAGE_EXT), key=lambda p: -p.stat().st_size)
    return images[0] if images else None


def _image_root_for(job: Job) -> Optional[Path]:
    """Where that image is (or will be) extracted for the sandbox."""
    img = _image_only_input(job)
    if img is None:
        return None
    return job.case_dir / "image_root" / (re.sub(r"[^\w.-]", "_", img.stem)[:60] or "image")


def _prepare_image_input(job: Job) -> Tuple[Path, str]:
    """What the sandbox gets as its read-only input folder.

    A download folder often holds only "Product.iso" + checksum files. Windows Sandbox cannot mount disc images
    (Mount-DiskImage succeeds there but no volume appears), so in that case the largest image is extracted on the
    host with 7-Zip (nothing is executed) and its contents become the sandbox input. Returns (folder, note)."""
    inp = job.input_dir
    img = _image_only_input(job)
    if img is None:
        return inp, ""
    sz = sbm.seven_zip_path()
    if not sz:
        return inp, f"{img.name} açılamadı: 7-Zip kurulu değil."
    dest = _image_root_for(job)
    if not (dest.exists() and any(dest.rglob("*"))):
        job.stage("sandbox", "running", f"Disk görüntüsü açılıyor (çalıştırılmıyor): {img.name}")
        lp = subprocess.run([sz, "l", "-slt", "-pno-password", str(img)], capture_output=True, text=True,
                            timeout=600, errors="replace", creationflags=NO_WINDOW)
        if lp.returncode == 0:
            body = lp.stdout.split("\n----------", 1)[-1]
            _check_unpacked_size(job, sum(int(x) for x in re.findall(r"^Size = (\d+)", body, re.M)), img)
        dest.mkdir(parents=True, exist_ok=True)
        p = subprocess.run([sz, "x", "-y", "-pno-password", f"-o{dest}", str(img)], capture_output=True, text=True,
                           timeout=7200, errors="replace", creationflags=NO_WINDOW)
        if p.returncode not in (0, 1):
            shutil.rmtree(dest, ignore_errors=True)
            return inp, f"{img.name} açılamadı (7-Zip çıkış kodu {p.returncode})."
    if not any(q.suffix.lower() in SANDBOX_RUNNABLE_EXT for q in dest.rglob("*") if q.is_file()):
        return inp, f"{img.name} açıldı ama içinde çalıştırılabilir dosya yok."
    note = f"Klasörde çalıştırılabilir dosya yoktu; {img.name} ana bilgisayarda açılıp içeriği sandbox'a verildi."
    job.log(note)
    return dest, note


IMAGE_DELETE_TRIES = 6           # Windows Sandbox can hold the mapped folder for a few seconds after it closes
IMAGE_DELETE_WAIT_SEC = 5


def _is_link_or_junction(p: Path) -> bool:
    try:
        return p.is_symlink() or bool(getattr(os.path, "isjunction", lambda _x: False)(p))
    except OSError:
        return True


def _tree_size(root: Path) -> int:
    total = 0
    for dirpath, _dirs, files in os.walk(root):          # os.walk does not follow links
        for f in files:
            try:
                total += os.lstat(os.path.join(dirpath, f)).st_size
            except OSError:
                pass
    return total


def remove_image_root(job: Job) -> bool:
    """Deletes the disc image this job extracted for the sandbox (case_dir/image_root/<name>), after keeping its list of
    runnable files in the analysis record so the re-run picker still shows them. Only that folder is touched: it must
    sit directly under this case's own image_root folder, and neither may be a link or junction. Returns True when the
    folder is gone (or was never there)."""
    dest = _image_root_for(job)
    if dest is None or not dest.exists():
        return True
    base = job.case_dir / "image_root"
    try:
        case_dir = job.case_dir.resolve(strict=True)
        base_r = base.resolve(strict=True)
        dest_r = dest.resolve(strict=True)
    except OSError:
        job.log("Açılan disk görüntüsü silinmedi: klasör yolu doğrulanamadı.")
        return False
    if _is_link_or_junction(base) or _is_link_or_junction(dest) or base_r.parent != case_dir or dest_r.parent != base_r:
        job.log(f"Açılan disk görüntüsü silinmedi: {dest} bu analizin kendi klasöründe değil.")
        return False
    sbx = job.state.setdefault("sandbox", {})
    sbx["image_targets"] = list_runnable_targets(job)
    size = _tree_size(dest_r)
    for attempt in range(IMAGE_DELETE_TRIES):
        shutil.rmtree(dest_r, ignore_errors=True)
        if not dest_r.exists():
            break
        if attempt + 1 < IMAGE_DELETE_TRIES:
            time.sleep(IMAGE_DELETE_WAIT_SEC)
    if dest_r.exists():
        left = _tree_size(dest_r)
        job.log(f"Açılan disk görüntüsü tamamen silinemedi ({_human_size(left)} kaldı, dosyalar hâlâ kullanımda olabilir): {dest_r}")
        return False
    try:
        base_r.rmdir()                                     # only when empty
    except OSError:
        pass
    sbx["image_deleted"] = True
    job.log(f"Açılan disk görüntüsü silindi ({_human_size(size)} boşaldı). Tekrar çalıştırırsanız görüntü yeniden açılır.")
    return True


def _human_size(n: int) -> str:
    return f"{n / 1024 ** 3:.1f} GB" if n >= 1024 ** 3 else f"{n / 1024 ** 2:.1f} MB"


def sandbox_config(job: Job, duration: int, https_ok: bool) -> Dict[str, Any]:
    """config.json the monitor inside the sandbox reads."""
    url_mode = job.state.get("mode") == "url"
    run_download = url_mode and bool(job.opt("run_download"))
    manual = bool(job.opt("manual_install"))
    return {
        "Target": job.opt("target") or "",
        "TargetArgs": job.opt("target_args") or "",
        "DllExport": job.opt("dll_export") or "",
        "RunAsStandardUser": bool(job.opt("run_as_standard_user")),
        "SeedHoneyfiles": True if job.opt("seed_honeyfiles") is None else bool(job.opt("seed_honeyfiles")),
        "DurationSeconds": duration,
        "CopyMaxMB": COPY_INTO_SANDBOX_MAX_MB,
        "BlockLan": bool(job.opt("network")),
        "FakeNet": bool(job.opt("fake_net")),
        # Link mode keeps the auto-clicker off on web pages; with "run the download" the monitor clicks only in the
        # downloaded program's windows. When the user advances the installer themself, nothing is clicked for them.
        "SimulateUser": ((bool(job.opt("simulate_user")) and not url_mode) or run_download) and not manual,
        "ManualInstall": manual,
        "DecryptHttps": https_ok,
        "Url": str(job.opt("url") or "") if url_mode else "",
        "RunDownload": run_download,
    }


def stage_sandbox(job: Job) -> None:
    backend = "vbox" if job.opt("sandbox_backend") == "vbox" else "wsb"
    if backend == "wsb" and not sbm.windows_sandbox_available():
        job.stage("sandbox", "unavailable", "Windows Sandbox kapalı. Üstteki 'Windows Sandbox'ı Etkinleştir' butonunu kullanıp bilgisayarı yeniden başlatın.")
        return
    if backend == "vbox" and not sbm.vbox_manage_path():
        job.stage("sandbox", "unavailable", "VirtualBox (VBoxManage.exe) bulunamadı.")
        return
    # Only one sandbox/VM instance runs at a time: wait in line instead of failing.
    if not SANDBOX_LOCK.acquire(blocking=False):
        job.stage("sandbox", "queued", "Sırada: başka bir analizin sandbox'ı bitince otomatik başlayacak.")
        job.log("Sandbox meşgul, sıraya alındı.")
        while not SANDBOX_LOCK.acquire(timeout=5):
            job.check_cancel()
        job.log("Sıra geldi, sandbox hazırlanıyor.")
    env_started = False      # an environment (sandbox / VM) was launched ...
    env_stopped = False      # ... and has been closed again
    image_extracted = False  # the input was a disc image that was extracted on the host for this run
    quarantine_done = False
    out = job.output_dir
    try:
        if any(out.iterdir()):
            prev = job.case_dir / f"output_prev_{datetime.now().strftime('%H%M%S')}"
            out.rename(prev)
            out.mkdir()
        tools = job.tools_dir
        (tools / "stop.flag").unlink(missing_ok=True)
        # a re-run that ends early must not show the previous run's results as its own (they stay in output_prev_*)
        job.state["behavior"] = job.state["network"] = None
        job.state.setdefault("sandbox", {})["live"] = None
        job.state.setdefault("sandbox", {}).pop("finish_at", None)      # "I finished the install" of an earlier run
        shutil.copy2(MONITOR_SCRIPT, tools / "Inside-Sandbox.ps1")
        want_https = bool(job.opt("decrypt_https")) and bool(job.opt("network")) and backend == "wsb"
        https_ok = want_https and mitm_available()
        if https_ok:
            shutil.copy2(HTTPS_ADDON, tools / "https_logger.py")
            job.log("HTTPS çözme açık: sandbox içinde mitmproxy çalışacak (sertifika sabitleyen programlar bağlanamayabilir).")
        elif want_https:
            job.log("HTTPS çözme istendi ama mitmproxy bulunamadı ya da dosyası doğrulanamadı; bu analizde HTTPS çözülmeyecek.")
        for pm in ("Procmon64.exe", "Procmon.exe"):
            if (BASE_DIR / "sandbox" / pm).exists():
                shutil.copy2(BASE_DIR / "sandbox" / pm, tools / pm)
                job.log("Process Monitor da sandbox içinde çalışacak.")
                break
        duration = int(job.opt("duration_min")) * 60
        sandbox_input, image_note = _prepare_image_input(job)
        image_extracted = sandbox_input != job.input_dir
        job.state["sandbox"]["image_note"] = image_note
        job.state["sandbox"].pop("image_deleted", None)
        _write_json(tools / "config.json", sandbox_config(job, duration, https_ok))
        _new_run_key(job)

        net = "açık (trafik kaydediliyor)" if job.opt("network") else "kapalı"
        wsb_sid: Optional[str] = None
        used_vbox_snap = ""
        vbox_vm = str(job.opt("vbox_vm") or "").strip()

        if backend == "vbox":
            job.stage("sandbox", "running", f"VirtualBox VM ({vbox_vm}) temiz snapshot'tan başlatılıyor (internet {net}, {job.opt('duration_min')} dk)...")
            used_vbox_snap = sbm.vbox_start_analysis(
                vbox_vm,
                str(job.opt("vbox_snapshot") or ""),
                sandbox_input,
                tools,
                out,
                bool(job.opt("network")),
                str(job.opt("vbox_user") or ""),
                job.vbox_password or "",
                log_cb=job.log,
            )
            env_started = True
            job.log(f"VirtualBox VM '{vbox_vm}' başlatıldı (snapshot: {used_vbox_snap}).")
            _observe_sandbox_loop(job, out, duration, lambda: sbm._vm_state(vbox_vm) == "running")
        else:
            if sbm.sandbox_state() is True:
                raise PipelineError("Açık bir Windows Sandbox penceresi var (aynı anda yalnızca bir tane açılabilir). Kapatıp tekrar deneyin.")
            wsb = job.case_dir / "analysis.wsb"
            vgpu = bool(job.opt("enable_vgpu"))
            wsb.write_text(sbm.build_wsb(job.case_dir, bool(job.opt("network")), int(job.opt("memory_mb")), sandbox_input,
                                         vgpu=vgpu, mitm_dir=MITM_DIR if https_ok else None), encoding="utf-8")
            if vgpu:
                job.log("Sandbox'a ekran kartı (vGPU) verildi: GPU isteyen programlar çalışabilir, ama ana bilgisayarın "
                        "ekran kartı sürücüsü sandbox'a açıldığı için yalıtım daha zayıf.")
            job.stage("sandbox", "running", f"Sandbox açılıyor (internet {net}, {job.opt('duration_min')} dk)...")
            job.log("Windows Sandbox başlatıldı. Örnek bir kurulum penceresi açarsa sandbox penceresinin içinden ilerleyebilirsiniz.")
            wsb_sid = sbm.launch_sandbox(wsb)
            env_started = True
            _arrange_sandbox_window_when_ready(job, bool(job.opt("show_sandbox_window")) or bool(job.opt("manual_install")))
            _observe_sandbox_loop(job, out, duration, sbm.sandbox_state)

        if job.state.pop("cancel_requested", None):
            job.log("İptal: izleme erken bitirildi, o ana kadar toplanan sonuçlar raporlanıyor.")
        flooded = bool(job.state["sandbox"].get("output_flood"))
        if flooded and job.opt("keep_sandbox_open"):
            job.log("'Açık bırak' seçili olsa da ortam kapatılıyor: içindeki program diske yazmaya devam ederdi.")
        if flooded or not job.opt("keep_sandbox_open"):
            if backend == "vbox":
                job.log(f"VirtualBox VM kapatılıp temiz snapshot'a ({used_vbox_snap}) geri döndürülüyor.")
                sbm.vbox_stop_and_restore(vbox_vm, used_vbox_snap)
            else:
                job.log("Sandbox kapatılıyor (içindeki her şey silinir).")
                sbm.stop_sandbox(wsb_sid)
            env_stopped = True
        elif job.state["sandbox"].get("monitor_lost"):
            job.log("İzleyici durdu; 'kapatma' seçili olmadığı için ortam açık bırakıldı. İçindekileri ana bilgisayara kopyalamayın.")
        if flooded:
            job.log(f"Örneğin analiz klasörüne yığdığı dosyalar silindi ({_human_size(_clear_flood(out))} boşaldı).")

        mem_yara: List[Dict[str, Any]] = []
        mem_base: List[Dict[str, Any]] = []
        mem_families: List[Dict[str, Any]] = []
        if (out / MEMDUMP_DIR).is_dir():
            job.stage("sandbox", "running", "Bellek dökümleri YARA ile taranıyor...")
            try:
                mem_yara, mem_base = split_baseline_hits(scan_memory_dumps(out, keep=True))
                job.log(f"Bellek dökümü taraması: {len(mem_yara)} YARA eşleşmesi"
                        + (": " + ", ".join(f"{h['rule']} ({h['proc']})" for h in mem_yara[:6]) if mem_yara else "."))
                if mem_base:
                    noise = sum(1 for h in mem_yara if h.get("in_baseline"))
                    job.log(f"Temiz Windows Gezgini'nin belleğinde {len(mem_base)} kural eşleşti ("
                            + ", ".join(h["rule"] for h in mem_base[:8]) + f"); örneğin {noise} eşleşmesi ortam gürültüsü sayıldı.")
                job.stage("sandbox", "running", "Bellek dökümlerinde zararlı ailesi / ayar aranıyor...")
                mem_families = _memory_family_scan(job, out)
                if mem_families:
                    job.log("Bellek dökümünde zararlı ailesi: " + ", ".join(
                        f"{','.join(h.get('families') or h.get('generic'))} ({h['label']})" for h in mem_families[:6]))
            except Exception as e:  # noqa: BLE001 - a failed scan must not lose the sandbox results
                job.log(f"Bellek dökümü taranamadı: {e}")
            finally:
                shutil.rmtree(out / MEMDUMP_DIR, ignore_errors=True)
        downloaded: List[Path] = []
        dropped_out: List[Path] = []
        try:
            downloaded = _collect_downloads(job, out)
            dropped_out = _collect_xdl(job, out, DROPPED_DIR, "dropped")
        except Exception as e:  # noqa: BLE001
            job.log(f"Sandbox'tan dosyalar alınamadı: {e}")
        _take_back_run_key(job, out, final=True)
        seal = job.state["sandbox"]["result_seal"] = _check_result_seal(job, out)
        if seal == "bad":
            job.log("behavior.json izleyicinin yazdığı dosya değil (mührü tutmuyor).")
        quarantined = quarantine_output(out)
        quarantine_done = True
        job.state["sandbox"]["quarantined"] = quarantined
        job.state["sandbox"]["screenshots"] = list_screenshots(job)
        if quarantined:
            job.log(f"output klasöründe beklenmeyen {len(quarantined)} dosya karantinaya alındı (.quarantine): {', '.join(quarantined[:10])}")
        beh = sanitize_sandbox_json(read_untrusted_json(out / "behavior.json"))
        partial = False
        if not beh:
            beh = partial_behavior(job, job.state["sandbox"].get("live"))
            partial = beh is not None
        if beh:
            beh.get("Files", {}).pop("NewFilesSample", None)
            beh["MemoryYara"] = mem_yara
            beh["MemoryYaraBaseline"] = mem_base
            beh["MemoryFamilies"] = mem_families
            if isinstance(beh.get("Https"), dict) or (out / "https_log.jsonl").is_file():
                hs = beh.get("Https") if isinstance(beh.get("Https"), dict) else {}
                beh["Https"] = {"Requested": bool(hs.get("Requested")), "Status": str(hs.get("Status") or "")[:300],
                                "CaTrusted": bool(hs.get("CaTrusted")), "CaEnv": bool(hs.get("CaEnv")),
                                "QuicBlocked": bool(hs.get("QuicBlocked")), **summarize_https_log(out)}
            job.state["behavior"] = beh
            _check_dropped_files_vt(job, beh)
            for label, fn in (("indirilen", lambda: _analyze_downloads(job, downloaded)),
                              ("bırakılan", lambda: _analyze_extracted(job, dropped_out, "bırakılan", "dropped_files", vt_lookup=False)),
                              ("PowerShell", lambda: _analyze_scriptblocks(job, out))):
                try:
                    fn()
                except Exception as e:  # noqa: BLE001 - never lose the sandbox results over these extras
                    job.log(f"{label} dosyalar incelenemedi: {e}")
        if beh and not partial:
            job.stage("sandbox", "done", f"Tamamlandı. Ağ kaydı: {beh.get('CaptureStatus')}")
        else:
            job.stage("sandbox", "error", _early_end_text(job, partial))
    finally:
        # An error (or cancel) after launch must not leave the sandbox running: the next analysis would be refused
        # ("a sandbox is already open") and the sample would keep running unobserved.
        if env_started and not env_stopped and not job.opt("keep_sandbox_open"):
            try:
                job.log("Analiz hatayla bittiği için ortam kapatılıyor (içindeki her şey silinir).")
                if backend == "vbox":
                    sbm.vbox_stop_and_restore(vbox_vm, used_vbox_snap)
                else:
                    sbm.stop_sandbox(wsb_sid)
                env_stopped = True
            except Exception as stop_err:
                job.log(f"Ortam kapatılamadı: {stop_err}")
        _take_back_run_key(job, job.output_dir, final=True)
        if env_started and not quarantine_done:
            quarantine_output(out)            # an error on the way here must not leave the sample's files ready to run
        if image_extracted and job.opt("delete_image_root"):
            if job.opt("keep_sandbox_open") and not env_stopped:
                job.log("Sandbox açık bırakıldığı için açılan disk görüntüsü silinmedi (sandbox hâlâ kullanıyor).")
            elif env_started and not env_stopped:
                job.log("Ortam kapatılamadığı için açılan disk görüntüsü silinmedi.")
            else:
                try:
                    remove_image_root(job)
                except Exception as del_err:  # noqa: BLE001 - cleanup must not turn a finished analysis into an error
                    job.log(f"Açılan disk görüntüsü silinemedi: {del_err}")
        SANDBOX_LOCK.release()


# Files the monitor itself writes into output/. Anything else was put there by something inside the sandbox.
OUTPUT_ALLOWLIST = {"live.json", "behavior.json", "behavior.sig", "key.read", "status.txt", "timeline.log", "capture.pcapng", "procmon.pml",
                    "procmon_summary.json", "done.flag", "https_log.jsonl", "scriptblocks.json"}
_SCREENSHOT_NAME_RX = re.compile(r"^scr_\d{3}\.png$")
LIVE_SCREEN_NAME = "live.png"   # overwritten every ~5 s by the monitor; shown in the panel, not in the gallery
_MAX_SCREENSHOTS = 30
_MAX_SCREENSHOT_BYTES = 10 * 1024 * 1024


def is_valid_screenshot_file(p: Path, screenshots_dir: Path) -> bool:
    """True only for non-symlink scr_NNN.png files inside screenshots/ with valid PNG+IHDR headers."""
    try:
        if p.parent.resolve() != screenshots_dir.resolve() or p.is_symlink() or not p.is_file():
            return False
        if not (_SCREENSHOT_NAME_RX.fullmatch(p.name) or p.name == LIVE_SCREEN_NAME):
            return False
        st = p.stat()
        if st.st_size < 33 or st.st_size > _MAX_SCREENSHOT_BYTES:
            return False
        with open(p, "rb") as f:
            hdr = f.read(24)
        return len(hdr) == 24 and hdr[:8] == b"\x89PNG\r\n\x1a\n" and hdr[12:16] == b"IHDR"
    except OSError:
        return False


def list_screenshots(job: Job) -> List[str]:
    """Returns validated screenshot filenames stored in output/screenshots."""
    scr_dir = job.output_dir / "screenshots"
    if not scr_dir.is_dir() or is_link(scr_dir):
        return []
    names = [p.name for p in sorted(scr_dir.iterdir())
             if p.name != LIVE_SCREEN_NAME and is_valid_screenshot_file(p, scr_dir)]
    return names[:_MAX_SCREENSHOTS]


def live_screen_path(job: Job) -> Optional[Path]:
    """The latest live screenshot, if it is a real PNG (written by the sandbox, so validated like the gallery)."""
    scr_dir = job.output_dir / "screenshots"
    p = scr_dir / LIVE_SCREEN_NAME
    if is_link(scr_dir):
        return None
    return p if is_valid_screenshot_file(p, scr_dir) else None


# ---------------------------------------------------------------- memory dumps (YARA on unpacked code)
MEMDUMP_DIR = "memdumps"
MEMDUMP_KEY = b"SafeBoxMemDump!7"            # same as $MemDumpKey in Inside-Sandbox.ps1
# <proc>_<pid>.xbin (end of run), <proc>_<pid>_early.xbin (while running), explorer_<pid>_base.xbin (clean Windows
# shell before the sample started, the reference for environment noise).
_MEMDUMP_RX = re.compile(r"^(?P<proc>[A-Za-z0-9_][A-Za-z0-9_.-]{0,59})_(?P<pid>\d{1,7})(?:(?P<early>_early)|(?P<base>_base))?\.xbin$")
_MEMDUMP_MAX_FILE = 64 * 1024 * 1024 + 4096
_MEMDUMP_MAX_COUNT = 20          # the monitor writes at most 15 (6 at the end, 8 early, 1 reference)
_MEMDUMP_CHUNK = 16 * 1024 * 1024
_MEMDUMP_OVERLAP = 64 * 1024


def _xor_decode(data: bytes, key: bytes, offset: int = 0) -> bytes:
    """Undo the monitor's XOR. Done with one big-integer XOR (C speed); the key position continues at `offset`."""
    if not data:
        return b""
    k = len(key)
    start = offset % k
    stream = (key[start:] + key * (len(data) // k + 2))[:len(data)]
    return (int.from_bytes(data, "little") ^ int.from_bytes(stream, "little")).to_bytes(len(data), "little")


def scan_memory_dumps(out: Path, keep: bool = False) -> List[Dict[str, Any]]:
    """YARA over the memory dumps the monitor wrote (output/memdumps/*.xbin). Packed or encrypted samples show
    their real code and strings only in memory. The dumps are decoded only in RAM and deleted afterwards (they
    contain the sample's unpacked code and are large). Returns one entry per (process, rule); the clean explorer.exe
    reference dump has "baseline": True. "strings" is the union over all chunks."""
    d = out / MEMDUMP_DIR
    results: List[Dict[str, Any]] = []
    if not d.is_dir() or is_link(d):
        return results
    scanned = 0
    seen: Dict[Tuple[str, int, str, bool], Dict[str, Any]] = {}
    try:
        for p in sorted(d.iterdir()):
            m = _MEMDUMP_RX.match(p.name)
            if not m or not is_own_file(p) or p.stat().st_size > _MEMDUMP_MAX_FILE:
                continue
            scanned += 1
            if scanned > _MEMDUMP_MAX_COUNT:
                break
            proc = m.group("proc") + ".exe"
            pid = int(m.group("pid"))
            base = bool(m.group("base"))
            with open(p, "rb") as fh:
                pos = 0
                prev_tail = b""
                while True:
                    raw = fh.read(_MEMDUMP_CHUNK)
                    if not raw:
                        break
                    data = prev_tail + _xor_decode(raw, MEMDUMP_KEY, pos)
                    pos += len(raw)
                    prev_tail = data[-_MEMDUMP_OVERLAP:]
                    for hit in yara_scanner.scan_bytes(data, proc):
                        key = (proc.lower(), pid, hit["rule"], base)
                        if key in seen:
                            prev = seen[key]["strings"]
                            prev.extend(s for s in hit.get("strings") or [] if s not in prev and len(prev) < 16)
                            continue
                        entry = {"proc": proc, "pid": pid, "rule": hit["rule"],
                                 "severity": str(hit.get("severity") or "medium").lower(),
                                 "description": hit.get("description") or hit["rule"],
                                 "strings": list(hit.get("strings") or [])}
                        if base:
                            entry["baseline"] = True
                        seen[key] = entry
                        results.append(entry)
    finally:
        if not keep:
            shutil.rmtree(d, ignore_errors=True)
    return results


def split_baseline_hits(hits: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Separates the clean-explorer reference hits from the sample's, and marks a sample hit "in_baseline" when the
    same rule matched the reference with (at least) the same strings: then it is the Windows environment talking,
    not the sample. A sample hit with a string the reference lacks stays a finding."""
    base = [h for h in hits if h.get("baseline")]
    sample = [h for h in hits if not h.get("baseline")]
    ref: Dict[str, set] = {}
    for h in base:
        ref.setdefault(str(h.get("rule")), set()).update(h.get("strings") or [])
    for h in sample:
        r = str(h.get("rule"))
        if r in ref and set(h.get("strings") or []) <= ref[r]:
            h["in_baseline"] = True
    return sample, base


def _mark_from_internet(path: Path) -> None:
    """Mark of the Web: Windows warns before the file is opened. Does nothing on a disk without NTFS streams."""
    if os.name != "nt":
        return
    try:
        with open(f"{path}:Zone.Identifier", "w", encoding="ascii") as ads:
            ads.write("[ZoneTransfer]\r\nZoneId=3\r\n")
    except OSError:
        pass


def _output_files(out: Path) -> Tuple[List[Path], List[Path]]:
    """(files, links) anywhere under output/. Links are listed, never entered: a junction the sample left there could
    lead to any folder of the host."""
    files: List[Path] = []
    links: List[Path] = []
    for dirpath, dirs, names in os.walk(out):
        here = Path(dirpath)
        for d in list(dirs):
            if is_link(here / d):
                links.append(here / d)
                dirs.remove(d)
        for n in names:
            (links if is_link(here / n) else files).append(here / n)
    return files, links


def _remove_link(p: Path) -> bool:
    """Removes the link itself, never what it points to."""
    for remove in (os.unlink, os.rmdir):
        try:
            remove(p)
            return True
        except OSError:
            continue
    return False


def quarantine_output(out: Path) -> List[str]:
    """Renames every unexpected file in output/ to *.quarantine and marks it as downloaded from the internet (MOTW),
    so a double-click cannot run something a sample dropped there. Links are removed."""
    moved: List[str] = []
    if not out.exists() or is_link(out):
        return moved
    scr_dir = out / "screenshots"
    keep_shots: set = set()
    if scr_dir.is_dir() and not is_link(scr_dir):
        for sp in sorted(scr_dir.iterdir()):
            if is_valid_screenshot_file(sp, scr_dir):
                keep_shots.add(sp)
                if len(keep_shots) >= _MAX_SCREENSHOTS:
                    break
    files, links = _output_files(out)
    for p in links:
        moved.append(f"{p.relative_to(out)} " + ("(bağlantı, silindi)" if _remove_link(p) else "(bağlantı, silinemedi)"))
    for p in sorted(files, key=lambda x: len(x.parts), reverse=True):
        if p.name.endswith(".quarantine"):
            continue
        if p.parent == out and p.name in OUTPUT_ALLOWLIST:
            continue
        if p in keep_shots:
            continue
        try:
            target = p.with_name(p.name + ".quarantine")
            p.rename(target)
            _mark_from_internet(target)
            moved.append(str(p.relative_to(out)))
        except OSError:
            moved.append(f"{p.relative_to(out)} (yeniden adlandırılamadı)")
    return moved


def output_flood(out: Path) -> Optional[Dict[str, Any]]:
    """What a sample is filling the host disk with, or None. Called while the sandbox runs, so it stops counting early."""
    size = count = 0
    for dirpath, dirs, names in os.walk(out):
        here = Path(dirpath)
        dirs[:] = [d for d in dirs if not is_link(here / d)]
        for n in names:
            count += 1
            if here == out and n in ("capture.pcapng", "procmon.pml"):
                continue
            try:
                size += os.lstat(here / n).st_size
            except OSError:
                pass
        if count > OUTPUT_FLOOD_FILES or size > OUTPUT_FLOOD_BYTES:
            return {"reason": "size", "files": count, "bytes": size}
    try:
        if shutil.disk_usage(out).free < OUTPUT_MIN_FREE_BYTES:
            return {"reason": "disk", "files": count, "bytes": size}
    except OSError:
        pass
    return None


def _clear_flood(out: Path) -> int:
    """Gives the disk space back after the sandbox is closed: only files the monitor did not write are deleted."""
    freed = 0
    for p in _output_files(out)[0]:
        if p.parent == out and p.name in OUTPUT_ALLOWLIST:
            continue
        if p.parent.parent == out and p.parent.name in ("screenshots", MEMDUMP_DIR, DROPPED_DIR, "downloads"):
            continue
        try:
            size = os.lstat(p).st_size
            p.unlink()
            freed += size
        except OSError:
            continue
    return freed


def _timeline_has(out: Path, needles) -> bool:
    text = read_untrusted_text(out / "timeline.log")
    return any(n in text for n in needles)


# ------------------------------------------------------------------ sandbox output is attacker-controlled
_STR_LISTS = [("Persistence", "Services"), ("Persistence", "Drivers"), ("Persistence", "Tasks"), ("Persistence", "RunKeys"),
              ("Persistence", "Startup"), ("Persistence", "WmiSubscriptions"), ("Persistence", "ComHijacks"),
              ("Persistence", "AppInitDlls"), ("Persistence", "BitsJobs"), ("Persistence", "ServicesChanged"), ("Persistence", "PsProfiles"), ("Persistence", "ActiveSetup"),
              ("Persistence", "Hidden"),
              ("Defender", "Added"), ("Defender", "ThreatsDetected"), ("Hosts", "Added"),
              ("Hosts", "Removed"), ("Firewall", "Added"), ("Files", "NewExecutables"), ("Files", "ModifiedExecutables"),
              ("Network", "NewListening"), ("Network", "UdpEndpoints"), ("HoneyfileAlerts",),
              ("LanBlock", "Details"), ("LanBlock", "Exempt"), ("LanBlock", "Ranges"),
              ("Quick", "Services"), ("Quick", "Tasks"), ("Quick", "RunKeys"), ("Quick", "Startup"), ("Quick", "Defender"), ("Quick", "Hosts")]
_OBJ_LISTS = [("Processes",), ("AutostartFiles",), ("Connections",), ("Network", "Connections"), ("Network", "DnsCache"), ("Files", "DroppedHashes")]
_INTS = [("Files", "NewCount"), ("Files", "ModifiedCount"), ("SecondsLeft",), ("ProcessCount",), ("SampleProcessCount",),
         ("SuspiciousCount",), ("ConnectionCount",)]
_BOOLS = [("LanBlock", "Requested"), ("LanBlock", "Applied"), ("LanBlock", "Tampered"), ("StoppedEarly",), ("Admin",)]
_STRS = [("RunMode",), ("Target",), ("TargetNote",), ("Started",), ("Ended",), ("CaptureStatus",), ("LanBlock", "Status"),
         ("Updated",), ("Phase",)]
# Fields of the objects in _OBJ_LISTS; every other plain value becomes text.
_ROW_INTS = {"Pid", "Ppid", "Port", "Size"}
_ROW_BOOLS = {"FromSample", "InTree", "Suspicious", "FromDownload"}
# Added on the host after the sandbox is closed: never taken from the file.
_HOST_ONLY_KEYS = ("Partial", "MemoryYara", "MemoryYaraBaseline", "MemoryFamilies")
LIVE_JSON_MAX = 8 * 1024 * 1024


_CAPPED_STR_LISTS = ("MemoryFindings", "FakeNetRequests", "AutoClicks", "Crashes", "MemoryDumps", "DownloadSkipped")


def _to_int(v: Any) -> int:
    try:
        return int(v)
    except (TypeError, ValueError, OverflowError):
        return 0


def _plain_row(row: Dict[str, Any]) -> Dict[str, Any]:
    """One process / connection / file record with the types the verdict code and the panel count on."""
    out: Dict[str, Any] = {}
    for k, v in row.items():
        if k in _ROW_INTS:
            out[k] = _to_int(v)
        elif k in _ROW_BOOLS:
            out[k] = v is True
        elif k == "Entropy":
            out[k] = round(min(max(float(v), 0.0), 8.0), 3) if isinstance(v, (int, float)) and math.isfinite(v) else 0.0
        elif k == "Flags":
            out[k] = [str(x)[:200] for x in v if isinstance(x, (str, int, float))][:50] if isinstance(v, list) else []
        elif v is None or isinstance(v, str):
            out[k] = v
        elif isinstance(v, (int, float)):
            out[k] = str(v)
    return out


def sanitize_sandbox_json(d: Any) -> Optional[Dict[str, Any]]:
    """Coerces live.json / behavior.json to the expected shape. A sample inside the sandbox can write these files,
    so wrong types must not crash the verdict code or reach the panel as something other than plain values."""
    if not isinstance(d, dict):
        return None
    for key in _HOST_ONLY_KEYS:
        d.pop(key, None)

    def parent(path):
        node = d
        for k in path[:-1]:
            node = node.get(k)
            if not isinstance(node, dict):
                return None
        return node if path[-1] in node else None

    for section in ("Persistence", "Defender", "Hosts", "Firewall", "Files", "Network", "LanBlock", "Quick"):
        if section in d and d[section] is not None and not isinstance(d[section], dict):
            d[section] = {}
    for path in _STR_LISTS:
        p = parent(path)
        if p is not None:
            v = p[path[-1]]
            p[path[-1]] = [str(x) for x in v if isinstance(x, (str, int, float))][:5000] if isinstance(v, list) else []
    for key in _CAPPED_STR_LISTS:
        if key in d:
            v = d[key]
            d[key] = [str(x)[:400] for x in v if isinstance(x, (str, int, float))][:200] if isinstance(v, list) else []
    if "DownloadRun" in d:
        dr = d["DownloadRun"]
        d["DownloadRun"] = ({k: str(dr.get(k) or "")[:400] for k in ("Name", "Started", "Command", "Error")}
                            | {"Pid": dr["Pid"] if isinstance(dr.get("Pid"), int) and not isinstance(dr.get("Pid"), bool) else 0}
                            if isinstance(dr, dict) else None)
    if "PendingWindows" in d:
        v = d["PendingWindows"]
        d["PendingWindows"] = [
            {"Pid": w["Pid"] if isinstance(w.get("Pid"), int) and not isinstance(w.get("Pid"), bool) else 0,
             "Process": str(w.get("Process") or "")[:80], "Title": str(w.get("Title") or "")[:160],
             "Buttons": [str(x)[:60] for x in (w.get("Buttons") if isinstance(w.get("Buttons"), list) else [])
                         if isinstance(x, (str, int, float))][:12]}
            for w in (v if isinstance(v, list) else []) if isinstance(w, dict)][:6]
    if "ManualInstall" in d:
        d["ManualInstall"] = d["ManualInstall"] is True
    for path in _OBJ_LISTS:
        p = parent(path)
        if p is not None:
            v = p[path[-1]]
            p[path[-1]] = [_plain_row(x) for x in v if isinstance(x, dict)][:5000] if isinstance(v, list) else []
    for path in _INTS:
        p = parent(path)
        if p is not None:
            p[path[-1]] = _to_int(p[path[-1]])
    for path in _BOOLS:
        p = parent(path)
        if p is not None:
            p[path[-1]] = p[path[-1]] is True
    for path in _STRS:
        p = parent(path)
        if p is not None:
            v = p[path[-1]]
            p[path[-1]] = str(v)[:500] if isinstance(v, (str, int, float)) else ""
    return d


FINISH_GRACE_SEC = 120      # "I finished the install": keep watching this long (first start, post-install tasks)


def request_stop(job: Job, after_sec: int = 0) -> None:
    """Ends the observation early. after_sec > 0 ("I finished the install"): the sandbox keeps being watched that long
    first, so what the installed program does right after setup is still recorded; never later than the planned end."""
    after_sec = max(0, min(int(after_sec or 0), 1800))
    if not after_sec:
        (job.tools_dir / "stop.flag").write_text(_now(), encoding="utf-8")
        job.log("İzlemeyi erken bitirme isteği gönderildi.")
        return
    if job.state.get("sandbox", {}).get("finish_at"):
        return                                    # already scheduled
    when = time.time() + after_sec
    job.state.setdefault("sandbox", {})["finish_at"] = datetime.fromtimestamp(when).strftime("%Y-%m-%d %H:%M:%S")
    job.save()
    job.log(f"Kurulumun bittiği bildirildi; {after_sec // 60} dakika daha izlenip izleme bitirilecek.")

    def later():
        time.sleep(after_sec)
        if job.state.get("stages", {}).get("sandbox", {}).get("status") == "running":
            (job.tools_dir / "stop.flag").write_text(_now(), encoding="utf-8")
            job.log("Kurulum sonrası izleme süresi doldu; izleme bitiriliyor.")

    threading.Thread(target=later, daemon=True).start()


# ======================================================================== 6. network + report
# Domain and IP classes are in addresses.py, the verdict in verdict.py, report writing and IOC export in
# reporting.py.
def _tshark_fields(tshark: str, pcap: Path, flt: str, fields: List[str]) -> List[List[str]]:
    """Raises subprocess.TimeoutExpired on very large captures; network_summary() turns that into a partial result."""
    args = [tshark, "-r", str(pcap), "-Y", flt, "-T", "fields", "-E", "separator=|"]
    for f in fields:
        args += ["-e", f]
    p = subprocess.run(args, capture_output=True, text=True, timeout=TSHARK_TIMEOUT_SEC, errors="replace", creationflags=NO_WINDOW)
    return [line.split("|") for line in p.stdout.splitlines() if line.strip("|").strip()]


def _count(values: List[str]) -> List[Dict[str, Any]]:
    c: Dict[str, int] = {}
    for v in values:
        if v:
            c[v] = c.get(v, 0) + 1
    return [{"name": k, "count": n, "class": domain_class(k)} for k, n in sorted(c.items(), key=lambda kv: -kv[1])]


def correlate_network_processes(
    net: Optional[Dict[str, Any]],
    behavior: Optional[Dict[str, Any]],
    domain_ips: Optional[Dict[str, set]] = None,
) -> Optional[Dict[str, Any]]:
    """Attaches Sandbox process names (and FromSample flags) to tshark DNS/SNI/HTTP/TCP rows."""
    if not net:
        return net
    conns = ((behavior or {}).get("Network") or {}).get("Connections") or []
    ip_port_map: Dict[tuple, Dict[str, bool]] = {}
    ip_map: Dict[str, Dict[str, bool]] = {}
    for c in conns:
        if not isinstance(c, dict):
            continue
        ip = str(c.get("Remote") or "").strip().lower()
        proc = str(c.get("Process") or "").strip()
        if not ip or not proc:
            continue
        fs = bool(c.get("FromSample"))
        try:
            port = str(int(c.get("Port")))
        except (TypeError, ValueError):
            port = ""
        if port:
            cur_ep = ip_port_map.setdefault((ip, port), {})
            cur_ep[proc] = cur_ep.get(proc, False) or fs
        cur_ip = ip_map.setdefault(ip, {})
        cur_ip[proc] = cur_ip.get(proc, False) or fs

    dom_ips: Dict[str, set] = {k.lower().rstrip("."): set(v) for k, v in (domain_ips or {}).items()}
    for row in ((behavior or {}).get("Network") or {}).get("DnsCache") or []:
        if not isinstance(row, dict):
            continue
        name = str(row.get("Name") or "").strip().lower().rstrip(".")
        if not name:
            continue
        for tok in re.split(r"[,;\s]+", str(row.get("Data") or "")):
            tok = tok.strip().lower()
            if _clean_ip(tok):
                dom_ips.setdefault(name, set()).add(tok)
    # Addresses that were DNS answers: a connection to one of them is a connection to a name already listed.
    net["resolved_ips"] = sorted({ip for v in dom_ips.values() for ip in v})[:5000]

    def _finish_procs(score_map: Dict[str, bool]) -> tuple[List[str], bool]:
        ordered = sorted(score_map.items(), key=lambda kv: (not kv[1], kv[0].lower()))
        return [p for p, _ in ordered[:6]], any(fs for _, fs in ordered)

    def _procs_for_endpoints(endpoints: List[tuple], fallback_domain: str = "") -> tuple[List[str], bool]:
        merged: Dict[str, bool] = {}
        for ip, port in endpoints:
            ip_l = str(ip or "").strip().lower()
            if not ip_l:
                continue
            src = ip_port_map.get((ip_l, str(port or ""))) or ip_map.get(ip_l) or {}
            for p, fs in src.items():
                merged[p] = merged.get(p, False) or fs
        if not merged and fallback_domain:
            for ip_l in dom_ips.get(fallback_domain.lower().rstrip("."), ()):
                for p, fs in (ip_map.get(ip_l) or {}).items():
                    merged[p] = merged.get(p, False) or fs
        return _finish_procs(merged)

    for d in net.get("dns") or []:
        dom = str(d.get("name") or "").lower().rstrip(".")
        procs, fs = _procs_for_endpoints([], dom)
        if procs:
            d["processes"] = procs
            d["from_sample"] = fs
        else:
            d.setdefault("processes", [])
            d.setdefault("from_sample", False)

    for row in net.get("sni") or []:
        dom = str(row.get("name") or "").lower().rstrip(".")
        eps = [tuple(x) for x in (row.pop("_endpoints", None) or ())]
        procs, fs = _procs_for_endpoints(eps, dom)
        if procs or not row.get("processes"):
            row["processes"] = procs
            row["from_sample"] = fs

    for h in net.get("http") or []:
        host = str(h.get("host") or "").split(":", 1)[0].lower().rstrip(".")
        eps = [tuple(x) for x in (h.pop("_endpoints", None) or ())]
        procs, fs = _procs_for_endpoints(eps, host)
        if procs or not h.get("processes"):
            h["processes"] = procs
            h["from_sample"] = fs

    for c in net.get("tls_clients") or []:
        procs, fs = _procs_for_endpoints([tuple(x) for x in (c.pop("_endpoints", None) or ())])
        if procs or not c.get("processes"):
            c["processes"] = procs
            c["from_sample"] = fs

    for t in net.get("tcp_targets") or []:
        raw_t = str(t.get("target") or "")
        ip_part, _, port_part = raw_t.rpartition(":")
        procs, fs = _procs_for_endpoints([(ip_part or raw_t, port_part if ip_part else "")])
        if procs or not t.get("processes"):
            t["processes"] = procs
            t["from_sample"] = fs

    for u in net.get("udp_targets") or []:
        raw_t = str(u.get("target") or "")
        ip_part, _, port_part = raw_t.rpartition(":")
        procs, fs = _procs_for_endpoints([(ip_part or raw_t, port_part if ip_part else "")])
        if procs or not u.get("processes"):
            u["processes"] = procs
            u["from_sample"] = fs

    return net


DOH_DOMAINS = (
    "dns.google", "cloudflare-dns.com", "mozilla.cloudflare-dns.com",
    "dns.quad9.net", "doh.opendns.com", "dns.adguard.com", "dns.nextdns.io",
)


# Known TLS client fingerprints, one per line: "fingerprint,label" or abuse.ch SSLBL's own CSV (ja3_md5,Firstseen,Lastseen,
# Listingreason). Not part of the repository: the user downloads a list if they want one.
KNOWN_TLS_FILE = BASE_DIR / "rules" / "tls_fingerprints.csv"
_JA_RX = re.compile(r"^(?:[0-9a-f]{32}|[tqd][0-9a-z]{9}_[0-9a-f]{12}_[0-9a-f]{12})$")


def known_tls_fingerprints() -> Dict[str, str]:
    out: Dict[str, str] = {}
    try:
        text = KNOWN_TLS_FILE.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    for row in csv.reader(io.StringIO(text)):
        key = row[0].strip().lower() if row else ""
        if _JA_RX.match(key):
            out[key] = (row[-1].strip() if len(row) > 1 else "")[:80] or "?"
    return out


def tls_client_rows(rows: List[List[str]]) -> List[Dict[str, Any]]:
    """One row per TLS client (JA4 + JA3) from tshark's ja4, ja3, server name, address and port columns."""
    known = known_tls_fingerprints()
    found: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for row in rows:
        ja4, ja3, name, ip4, ip6, port = [x.strip() for x in (row + [""] * 6)[:6]]
        ja4, ja3 = ja4.lower(), ja3.lower()
        if not _JA_RX.match(ja4) and not _JA_RX.match(ja3):
            continue
        r = found.setdefault((ja4, ja3), {"ja4": ja4, "ja3": ja3, "count": 0, "servers": [], "_endpoints": set(),
                                          "known": known.get(ja4) or known.get(ja3) or ""})
        r["count"] += 1
        where = name or ip4 or ip6
        if where and where not in r["servers"] and len(r["servers"]) < 20:
            r["servers"].append(where)
        if ip4 or ip6:
            r["_endpoints"].add(((ip4 or ip6).lower(), port))
    out = sorted(found.values(), key=lambda r: (not r["known"], -r["count"]))[:60]
    for r in out:
        r["_endpoints"] = list(r["_endpoints"])
    return out


def network_summary(pcap: Path, behavior: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    tshark = sbm.tshark_path()
    if not tshark or not pcap.exists():
        return None
    failed: List[str] = []

    def q(label, flt, fields):
        try:
            return _tshark_fields(tshark, pcap, flt, fields)
        except (subprocess.TimeoutExpired, OSError):
            failed.append(label)
            return []

    dns = [n for row in q("DNS", "dns.flags.response == 0", ["dns.qry.name"]) for n in row[0].split(",")]
    domain_ips: Dict[str, set] = {}
    for row in q("DNS yanıtı", "dns.flags.response == 1", ["dns.qry.name", "dns.a", "dns.aaaa"]):
        row += [""] * (3 - len(row))
        qnames = [x.strip().lower().rstrip(".") for x in row[0].split(",") if x.strip()]
        ips = [x.strip().lower() for field in (row[1], row[2]) for x in field.split(",") if _clean_ip(x)]
        for qn in qnames:
            for ip in ips:
                domain_ips.setdefault(qn, set()).add(ip)

    sni_names: List[str] = []
    sni_eps: Dict[str, set] = {}
    for row in q("TLS SNI", "tls.handshake.type == 1", ["tls.handshake.extensions_server_name", "ip.dst", "ipv6.dst", "tcp.dstport"]):
        row += [""] * (4 - len(row))
        sname = row[0].strip()
        if not sname:
            continue
        sni_names.append(sname)
        ep_ip = (row[1] or row[2]).strip().lower()
        if ep_ip:
            sni_eps.setdefault(sname, set()).add((ep_ip, row[3].strip()))

    for row in q("QUIC SNI", "quic && tls.handshake.extensions_server_name", ["tls.handshake.extensions_server_name", "ip.dst", "ipv6.dst", "udp.dstport"]):
        row += [""] * (4 - len(row))
        sname = row[0].strip()
        if not sname:
            continue
        sni_names.append(sname)
        ep_ip = (row[1] or row[2]).strip().lower()
        if ep_ip:
            sni_eps.setdefault(sname, set()).add((ep_ip, row[3].strip()))

    http = q("HTTP", "http.request", ["http.host", "http.request.method", "http.request.uri", "ip.dst", "ipv6.dst", "tcp.dstport"])
    syn = q("TCP", "tcp.flags.syn == 1 && tcp.flags.ack == 0", ["ip.dst", "ipv6.dst", "tcp.dstport"])
    targets: Dict[str, int] = {}
    for row in syn:
        row += [""] * (3 - len(row))
        t = f"{row[0] or row[1]}:{row[2]}"
        targets[t] = targets.get(t, 0) + 1

    udp_raw = q("UDP", "udp && !(dns || mdns || nbns || ssdp || dhcp || dhcpv6)", ["ip.dst", "ipv6.dst", "udp.dstport"])
    udp_targets: Dict[str, int] = {}
    for row in udp_raw:
        row += [""] * (3 - len(row))
        dst_ip = (row[0] or row[1]).strip()
        ip_obj = _clean_ip(dst_ip)
        if not ip_obj or ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_loopback:
            continue
        t = f"{dst_ip}:{row[2]}"
        udp_targets[t] = udp_targets.get(t, 0) + 1

    seen: set = set()
    http_rows: List[Dict[str, Any]] = []
    http_eps: Dict[tuple, set] = {}
    for row in http:
        row += [""] * (6 - len(row))
        if row[1].strip().upper() in ("M-SEARCH", "NOTIFY") and not row[5].strip():
            continue
        k = tuple(row[:3])
        ep_ip = (row[3] or row[4]).strip().lower()
        if ep_ip:
            http_eps.setdefault(k, set()).add((ep_ip, row[5].strip()))
        if k not in seen:
            seen.add(k)
            http_rows.append({"host": row[0], "method": row[1], "uri": row[2][:200], "class": domain_class(row[0]), "_k": k})

    sni_rows = _count(sni_names)
    for r in sni_rows:
        if r["name"] in sni_eps:
            r["_endpoints"] = list(sni_eps[r["name"]])
    for h in http_rows:
        hk = h.pop("_k", None)
        if hk and hk in http_eps:
            h["_endpoints"] = list(http_eps[hk])

    dns_rows = _count(dns)
    doh_domains = sorted({
        d["name"] for d in (dns_rows + sni_rows)
        if d.get("name") and _match(d["name"].lower().rstrip("."), DOH_DOMAINS)
    })

    # With HTTPS decryption on, the handshakes on the wire are mitmproxy's own, not the programs'.
    clients: List[Dict[str, Any]] = []
    if not ((behavior or {}).get("Https") or {}).get("Requested"):
        where = ["tls.handshake.extensions_server_name", "ip.dst", "ipv6.dst", "tcp.dstport"]
        clients = tls_client_rows(q("TLS JA4", "tls.handshake.type == 1", ["tls.handshake.ja4", "tls.handshake.ja3"] + where))
        if not clients:                          # Wireshark before 4.2 has no ja4 field and prints nothing at all
            clients = tls_client_rows([[""] + r for r in q("TLS JA3", "tls.handshake.type == 1", ["tls.handshake.ja3"] + where)])

    summary = {
        "tls_clients": clients,
        "dns": dns_rows,
        "sni": sni_rows,
        "http": http_rows[:200],
        "tcp_targets": [{"target": k, "count": v} for k, v in sorted(targets.items(), key=lambda kv: -kv[1])[:100]],
        "udp_targets": [{"target": k, "count": v} for k, v in sorted(udp_targets.items(), key=lambda kv: -kv[1])[:100]],
        "doh_domains": doh_domains,
        "partial": failed,
    }
    return correlate_network_processes(summary, behavior, domain_ips)


def stage_report(job: Job) -> None:
    job.stage("report", "running", "Rapor hazırlanıyor...")
    pcap = job.output_dir / "capture.pcapng"
    if pcap.exists():
        if sbm.tshark_path():
            job.stage("report", "running", "Ağ kaydı tshark ile özetleniyor...")
            job.state["network"] = network_summary(pcap, job.state.get("behavior"))
        else:
            job.log("capture.pcapng hazır; otomatik özet için Wireshark kurun (tshark ile gelir).")
    if job.state.get("network") and job.state.get("behavior"):
        correlate_network_processes(job.state["network"], job.state.get("behavior"))
    compute_verdict(job)
    write_report(job)
    job.stage("report", "done", "report.md yazıldı.")


# ======================================================================== downloads watcher
def _file_in_use(path: Path) -> bool:
    """True if another process still has the file open (e.g. a downloader writing to it).
    Opening with share mode 0 fails with ERROR_SHARING_VIOLATION while any other handle is open."""
    if os.name != "nt":
        return False
    import ctypes
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    GENERIC_READ, OPEN_EXISTING, INVALID = 0x80000000, 3, wintypes.HANDLE(-1).value
    h = k32.CreateFileW(str(path), GENERIC_READ, 0, None, OPEN_EXISTING, 0, None)
    if h == INVALID:
        return ctypes.get_last_error() in (32, 33)   # sharing / lock violation
    k32.CloseHandle(h)
    return False


def is_later_volume(name: str) -> bool:
    """True for the 2nd+ volume of a multi-part archive (analysing those alone is pointless; part 1 pulls them in).
    name.part1.rar / .part01.rar / .part001.rar and name.001 are the first volume; .r00, .r01 ... follow a name.rar."""
    n = name.lower()
    m = re.search(r"\.part(\d+)\.rar$", n)
    if m:
        return int(m.group(1)) > 1
    if re.search(r"\.r\d{2}$", n):
        return True
    m = re.search(r"\.(\d{3})$", n)          # 7-Zip / HJSplit style: .001, .002 ...
    if m:
        return int(m.group(1)) > 1
    return False


class DownloadWatcher:
    IGNORE = (".crdownload", ".part", ".partial", ".tmp", ".download", ".opdownload", ".!ut")
    STABLE_POLLS = 3   # 3 polls x 5 s with an unchanged size
    SETTINGS = BASE_DIR / "watch.json"

    def __init__(self):
        cfg = _read_json(self.SETTINGS) or {}
        self.folder = cfg.get("folder") or str(Path.home() / "Downloads")
        self.enabled = bool(cfg.get("enabled", False))
        self.auto_start = bool(cfg.get("auto_start", False))
        self.found: List[Dict[str, Any]] = []
        self._seen: Dict[str, Any] = {}
        self._baseline: Dict[str, Any] = {}
        self._lock = threading.Lock()
        if self.enabled:
            self._take_baseline()
        threading.Thread(target=self._loop, daemon=True, name="download-watcher").start()

    def _take_baseline(self) -> None:
        """Files already in the folder when watching starts are not 'new'. Anything that appears later - downloaded,
        moved or copied in, whatever its modification date - is. A baseline file that changes (size/mtime) counts as new."""
        self._baseline = {}
        try:
            for p in Path(self.folder).iterdir():
                if p.is_file():
                    st = p.stat()
                    self._baseline[str(p)] = (st.st_size, st.st_mtime_ns)
        except OSError:
            pass
        self._seen.clear()

    def configure(self, folder: Optional[str], enabled: bool, auto_start: bool) -> Dict[str, Any]:
        with self._lock:
            changed_folder = bool(folder and Path(folder).is_dir() and folder != self.folder)
            if folder and Path(folder).is_dir():
                self.folder = folder
            if (enabled and not self.enabled) or (enabled and changed_folder):
                self._take_baseline()
            self.enabled, self.auto_start = enabled, auto_start
            _write_json(self.SETTINGS, {"folder": self.folder, "enabled": self.enabled, "auto_start": self.auto_start})
        return self.status()

    def status(self) -> Dict[str, Any]:
        return {"folder": self.folder, "enabled": self.enabled, "auto_start": self.auto_start, "found": self.found[-30:]}

    def _loop(self) -> None:
        while True:
            time.sleep(5)
            if not self.enabled:
                continue
            try:
                self.poll_once()
            except Exception:
                traceback.print_exc()

    def poll_once(self) -> None:
        """One scan of the folder (the background loop calls this every 5 s)."""
        with self._lock:
            for p in Path(self.folder).iterdir():
                if not p.is_file() or p.name.lower().endswith(self.IGNORE):
                    continue
                st = p.stat()
                key = str(p)
                if self._baseline.get(key) == (st.st_size, st.st_mtime_ns):
                    continue
                if any(f["path"] == key for f in self.found):
                    continue
                prev_size, stable = self._seen.get(key, (None, 0))
                stable = stable + 1 if prev_size == st.st_size and st.st_size > 0 else 0
                self._seen[key] = (st.st_size, stable)
                # finished = same size for STABLE_POLLS polls in a row AND no other process holds the file open
                if stable >= self.STABLE_POLLS and not _file_in_use(p):
                    later_part = is_later_volume(p.name)
                    item = {"path": key, "name": p.name, "size": st.st_size, "time": _now(), "job": None, "later_part": later_part}
                    self.found.append(item)
                    if self.auto_start and not later_part:
                        # automatic runs never upload anything: hash lookups only (the user did not pick this file)
                        job = create_job(key, {"run_sandbox": False, "vt_upload": False})
                        item["job"] = job.id
