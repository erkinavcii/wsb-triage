"""Patched file against its original (patch_diff.py). The files are tiny PE images built here; nothing is run."""
import struct
from pathlib import Path

import pytest

import patch_diff as pd
import pipeline
from conftest import bare_job

FA = 0x200


def _pe(text: bytes, funcs=(), data=b"", imports=(("KERNEL32.dll", ("ExitProcess",)),), extra=(), entry=0x1000, tail=b"", stamp=1, x64=True):
    """A PE32+ image with .text, .rdata (imports), .pdata, .data and optional extra (name, bytes, executable) sections."""
    idata, names = b"", b""
    n = len(imports)
    base = 0x3000
    thunk_at = base + 20 * (n + 1)
    thunks = b""
    str_at = thunk_at + sum(16 * (len(f) + 1) for _, f in imports)
    for dll, fns in imports:
        ilt = b""
        for f in fns:
            ilt += struct.pack("<Q", str_at + len(names))
            names += b"\0\0" + f.encode() + b"\0"
        ilt += b"\0" * 8
        dll_rva = str_at + len(names)
        names += dll.encode() + b"\0"
        at = thunk_at + len(thunks)
        thunks += ilt + ilt
        idata += struct.pack("<IIIII", at, 0, 0, dll_rva, at + len(ilt))
    rdata = idata + b"\0" * 20 + thunks + names
    pdata = b"".join(struct.pack("<III", a, b, 0) for a, b in funcs)
    secs = [(b".text", 0x1000, text, 0x60000020), (b".rdata", base, rdata, 0x40000040), (b".pdata", 0x4000, pdata, 0x40000040),
            (b".data", 0x5000, data or b"\0" * 16, 0xC0000040)]
    secs += [(name.encode(), 0x6000 + 0x1000 * i, body, 0x60000020 if ex else 0xC0000040) for i, (name, body, ex) in enumerate(extra)]
    raw_at, table, body = 0x400, b"", b""
    for name, va, blob, flags in secs:
        size = -(-len(blob) // FA) * FA
        table += name.ljust(8, b"\0") + struct.pack("<IIIIIIHHI", len(blob), va, size, raw_at if size else 0, 0, 0, 0, 0, flags)
        body += blob.ljust(size, b"\0")
        raw_at += size
    dirs = [(0, 0)] * 16
    dirs[1] = (base, 20 * (n + 1))
    dirs[3] = (0x4000, len(pdata))
    opt = struct.pack("<HBBIIIII", 0x20B, 14, 0, len(text), 0, 0, entry, 0x1000)
    opt += struct.pack("<QIIHHHHHHIIIIHHQQQQII", 0x140000000, 0x1000, FA, 6, 0, 0, 0, 6, 0, 0, 0x6000 + 0x1000 * len(extra), 0x400, 0, 2, 0,
                       1 << 20, 4096, 1 << 20, 4096, 0, 16)
    opt += b"".join(struct.pack("<II", *d) for d in dirs)
    head = b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40) + b"PE\0\0"
    head += struct.pack("<HHIIIHH", 0x8664, len(secs), stamp, 0, 0, len(opt), 0x22) + opt + table
    return head.ljust(0x400, b"\0") + body + tail


# three functions: a check (cmp; jne; call; ret), a longer one, and free space behind them
CHECK = bytes.fromhex("4883ec28 85c9 7405 e8f1000000 b801000000 4883c428 c3".replace(" ", ""))
OTHER = bytes.fromhex("4883ec28 33d2 0f8410000000 488d0d00000000 ff1500000000 4883c428 c3".replace(" ", ""))
TEXT = CHECK.ljust(0x40, b"\xcc") + OTHER.ljust(0x40, b"\xcc") + bytes(range(1, 200)) * 3 + b"\0" * 0x100
FUNCS = [(0x1000, 0x1000 + len(CHECK)), (0x1040, 0x1040 + len(OTHER))]


def _put(blob, at, new):
    return blob[:at] + new + blob[at + len(new):]


def _diff(tmp_path, old, new):
    a, b = tmp_path / "a.dll", tmp_path / "b.dll"
    a.write_bytes(old)
    b.write_bytes(new)
    return pd.compare(a, b)


@pytest.mark.parametrize("at,new,kind,func", [
    (0, "b801000000c3", "return", "0x1000"),          # mov eax,1; ret at the start of a function
    (0, "33c0c3", "return", "0x1000"),
    (6, "eb05", "jump", "0x1000"),                    # je -> jmp
    (6, "7505", "jump", "0x1000"),                    # je -> jne
    (6, "9090", "nop", "0x1000"),
    (8, "9090909090", "nop", "0x1000"),               # the call removed
    (0x40 + 6, "90e9", "jump", "0x1040"),             # near je -> jmp
])
def test_small_licence_patches(tmp_path, at, new, kind, func):
    text = _put(TEXT, at, bytes.fromhex(new))
    r = _diff(tmp_path, _pe(TEXT, FUNCS), _pe(text, FUNCS))
    assert r["level"] == pd.LEVEL_PATCH and r["functions"] == 1 and r["signs"] == [], r
    assert [(x["kind"], x["func"]) for x in r["ranges"]] == [(kind, func)], r["ranges"]


def test_patch_that_adds_code(tmp_path):
    cave = 0x80 + 199 * 3 + 0x20
    text = _put(TEXT, cave, bytes.fromhex("4831c9 48c7c200100000 ffd0 e900000000 9090 415741564155".replace(" ", "")))
    text = _put(text, 0, b"\xe9" + struct.pack("<i", cave - 5))
    r = _diff(tmp_path, _pe(TEXT, FUNCS), _pe(text, FUNCS))
    assert r["level"] == pd.LEVEL_ADDED and r["added_code"] > 8
    assert {x["kind"] for x in r["ranges"]} == {"added", "hook"} and any("boş alana" in x for x in r["signs"]) and not r["structural"]


def test_patch_that_adds_a_section_an_import_and_a_new_start(tmp_path):
    old = _pe(TEXT, FUNCS)
    new = _pe(TEXT, FUNCS, imports=(("KERNEL32.dll", ("ExitProcess", "WinExec")), ("evil.dll", ("Run",))),
              extra=((".crk", b"\x90" * 64, True),), entry=0x6000, tail=b"Z" * 5000)
    r = _diff(tmp_path, old, new)
    assert r["level"] == pd.LEVEL_ADDED
    for part in (".crk", "başlangıç noktası", "evil.dll", "kernel32.dll!WinExec", "sonuna 5000 bayt"):
        assert any(part in x for x in r["signs"]), part
    assert r["structural"]


def test_changed_text_and_key(tmp_path):
    import random
    rnd = random.Random(1)
    key1, key2 = (bytes(rnd.randrange(256) for _ in range(128)) for _ in range(2))
    data = b"\0" * 32 + b"https://licence.vendor.example/check\0".ljust(64, b"\0") + b"\0" * 32 + key1 + b"\0" * 32
    new = data.replace(b"https://licence.vendor.example/check", b"https://127.0.0.1/aaaaaaaaaaaaaaaaaa").replace(key1, key2)
    r = _diff(tmp_path, _pe(TEXT, FUNCS, data), _pe(TEXT, FUNCS, new))
    assert r["level"] == pd.LEVEL_PATCH
    kinds = {x["kind"]: x["text"] for x in r["ranges"]}
    assert set(kinds) == {"text", "key"} and "licence.vendor.example" in kinds["text"] and "127.0.0.1" in kinds["text"]


def test_same_file_other_build_and_not_a_program(tmp_path):
    assert _diff(tmp_path, _pe(TEXT, FUNCS), _pe(TEXT, FUNCS))["level"] == pd.LEVEL_SAME
    # another version: same layout, all code different
    assert _diff(tmp_path, _pe(TEXT, FUNCS), _pe(bytes((x * 7 + 3) & 255 for x in TEXT), FUNCS))["level"] == pd.LEVEL_OTHER
    assert _diff(tmp_path, _pe(TEXT, FUNCS), _pe(TEXT * 20, FUNCS))["level"] == pd.LEVEL_OTHER
    for bad in (b"not a program", b"MZ" + b"\0" * 100, _pe(TEXT, FUNCS)[:0x120]):
        with pytest.raises(ValueError):
            _diff(tmp_path, _pe(TEXT, FUNCS), bad)


def test_original_is_found_inside_the_package():
    def row(rel, sha, status="Valid", pe=True):
        return {"rel": rel, "path": rel, "sha256": sha, "is_pe": pe, "sig": {"status": status}}
    rows = [row("app/amtlib.dll.bak", "a"), row("app/amtlib.dll", "b", "HashMismatch"),
            row("app/x.exe", "c"), row("Crack/X.exe", "d", "HashMismatch"),
            row("plugins/vc.dll", "e"), row("x86/vc.dll", "f"),                      # both intact: two editions, not a patch
            row("lonely.dll", "g", "HashMismatch"), row("a/same.dll", "h"), row("b/same.dll", "h", "NotSigned")]
    assert [(o["rel"], p["rel"]) for o, p in pd.find_pairs(rows)] == [("app/amtlib.dll.bak", "app/amtlib.dll"), ("app/x.exe", "Crack/X.exe")]


def _case(tmp_path, name, files):
    """A finished case whose inventory lists the given {rel: (bytes, signature status)}."""
    job = bare_job(tmp_path, name)
    rows = []
    for rel, (blob, status) in files.items():
        p = job.input_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(blob)
        rows.append({"rel": rel, "path": str(p), "size": len(blob), "sha256": pipeline._sha256(p), "is_pe": True, "sig": {"status": status}})
    pipeline._write_json(job.case_dir / "inventory.json", {"original": None, "files": rows})
    job.state["status"] = "done"
    job.save()
    return job, rows


PATCHED = _put(TEXT, 0, bytes.fromhex("b801000000c3"))


def test_package_with_its_original_is_compared_by_itself(tmp_path):
    job, rows = _case(tmp_path, "pkg", {"amtlib.dll.bak": (_pe(TEXT, FUNCS), "Valid"), "amtlib.dll": (_pe(PATCHED, FUNCS), "HashMismatch")})
    pipeline._diff_package_patches(job, rows)
    d, = job.state["patch_diffs"]
    assert d["level"] == "patch" and d["original_rel"] == "amtlib.dll.bak"
    pipeline.compute_verdict(job)
    v = job.state["verdict"]
    assert any("Küçük yama" in x for x in v["crack"]) and not any("Yamalı" in x for x in v["red"])
    pipeline.write_report(job)
    assert "sabit değer döndürüyor (1)" in (job.case_dir / "report.md").read_text(encoding="utf-8")
    # the same crack with something of its own in it
    rows[1]["path"] = str(job.input_dir / "loaded.dll")
    Path(rows[1]["path"]).write_bytes(_pe(PATCHED, FUNCS, imports=(("KERNEL32.dll", ("ExitProcess",)), ("evil.dll", ("Run",)))))
    pipeline._diff_package_patches(job, rows)
    pipeline.compute_verdict(job)
    assert any("evil.dll" in x for x in job.state["verdict"]["red"])


def test_two_analyses_are_matched_by_file_name(tmp_path):
    base, _ = _case(tmp_path, "official", {"Program/amtlib.dll": (_pe(TEXT, FUNCS), "Valid"), "Program/app.exe": (_pe(TEXT, FUNCS, stamp=2), "Valid")})
    crack, _ = _case(tmp_path, "crack", {"Crack/amtlib.dll": (_pe(PATCHED, FUNCS), "HashMismatch"), "Crack/tool.exe": (_pe(TEXT, FUNCS, stamp=3), "NotSigned")})
    r = pipeline.compare_jobs(base, crack)
    assert [(d["rel"], d["original_rel"], d["level"]) for d in r["patch_diffs"]] == [("Crack/amtlib.dll", "Program/amtlib.dll", "patch")]
    assert any("Küçük yama" in h for h in r["highlights"])


def test_panel_compares_with_a_file_the_user_picks(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    import app as app_module
    client = TestClient(app_module.app, base_url=f"http://127.0.0.1:{app_module.PORT}")
    client.headers.update({"X-SafeBox-Token": app_module.API_TOKEN, "Origin": f"http://127.0.0.1:{app_module.PORT}"})
    job, rows = _case(tmp_path, "one", {"amtlib.dll": (_pe(PATCHED, FUNCS), "HashMismatch")})
    monkeypatch.setattr(pipeline, "get_job", lambda cid: job if cid == job.id else None)
    orig = tmp_path / "orijinal.dll"
    orig.write_bytes(_pe(TEXT, FUNCS))
    url = f"/api/jobs/{job.id}/patch-diff"
    r = client.post(url, json={"file_path": rows[0]["path"], "original": f'"{orig}"'})
    assert r.status_code == 200 and r.json()["level"] == "patch" and job.state["patch_diffs"][0]["how"] == "user"
    assert client.post(url, json={"file_path": str(orig), "original": str(orig)}).status_code == 400       # not of this case
    assert client.post(url, json={"file_path": rows[0]["path"], "original": str(tmp_path / "yok.dll")}).status_code == 400
    text = tmp_path / "a.txt"
    text.write_text("x", encoding="utf-8")
    r = client.post(url, json={"file_path": rows[0]["path"], "original": str(text)})
    assert r.status_code == 400 and "program dosyası" in r.json()["detail"]
