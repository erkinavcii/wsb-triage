"""output/ is written inside the sandbox, where the sample may be administrator. Whatever it leaves there must not crash
the analysis, fill the memory or make the host read or change another file."""
import json
import os
import time

import pytest

import jsonfiles
import pipeline
from conftest import bare_job


def _put(job, name, text):
    (job.output_dir / name).write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))


HOSTILE = r"""{"Target": "\ud800x", "Files": {"NewCount": 1e999, "DroppedHashes": [
  {"Path": "a.exe", "SigStatus": "NotSigned", "Entropy": "seven"}, {"Path": ["x"], "SigStatus": "NotSigned", "Entropy": NaN},
  {"Path": "b.exe", "SigStatus": "NotSigned", "Entropy": 7.9, "Flags": "x"}]},
 "Processes": [{"Name": 5, "Pid": "12", "InTree": "yes", "CommandLine": {"a": 1}}, {"Name": "x.exe", "Pid": Infinity}],
 "Extra": -Infinity, "Partial": true, "MemoryYara": [{"rule": "x"}]}"""


def test_hostile_behavior_json_ends_in_a_verdict_that_can_be_saved(tmp_path):
    job = bare_job(tmp_path)
    _put(job, "behavior.json", HOSTILE)
    beh = pipeline.sanitize_sandbox_json(pipeline.read_untrusted_json(job.output_dir / "behavior.json"))
    assert beh["Files"]["NewCount"] == 0 and beh["Extra"] is None
    assert "Partial" not in beh and "MemoryYara" not in beh          # only the host sets these
    assert beh["Processes"][0] == {"Name": "5", "Pid": 12, "InTree": False}
    job.state["behavior"] = beh
    pipeline.compute_verdict(job)
    job.save()
    saved = json.loads((job.case_dir / "state.json").read_text(encoding="utf-8"))
    json.dumps(saved, allow_nan=False).encode("utf-8")                # what the panel's API does with it
    assert any("b.exe" in n for n in saved["verdict"]["notes"])


def test_too_big_or_too_deep_json_is_ignored(tmp_path):
    p = tmp_path / "live.json"
    p.write_text('{"a": "' + "x" * 5000 + '"}')
    assert pipeline.read_untrusted_json(p, 1000) is None
    assert pipeline.read_untrusted_json(p, 10000)["a"]
    p.write_text("[" * 100000 + "]" * 100000)
    assert pipeline.read_untrusted_json(p) is None
    p.write_text('{"a": ' * 50 + "1" + "}" * 50)
    json.dumps(pipeline.read_untrusted_json(p))                       # cut at a fixed depth


def test_clean_untrusted_limits(monkeypatch):
    monkeypatch.setattr(jsonfiles, "_MAX_NODES", 100)
    assert len(pipeline.clean_untrusted(list(range(1000)))) < 101
    out = pipeline.clean_untrusted({"k" * 999: "v" * 99999, "n": 10 ** 40, "b": True})
    assert max(len(k) for k in out) == 200 and max(len(str(v)) for v in out.values()) == 32768
    assert out["n"] is None and out["b"] is True


def test_long_text_files_are_read_up_to_a_limit(tmp_path):
    p = tmp_path / "status.txt"
    p.write_text("y" * 100000)
    assert len(pipeline.read_untrusted_text(p, 4096)) == 4096


@pytest.mark.skipif(os.name == "nt", reason="making links needs extra rights on Windows")
def test_a_link_in_the_output_folder_is_not_followed(tmp_path):
    secret = tmp_path / "secret.json"
    secret.write_text('{"Target": "host file"}')
    job = bare_job(tmp_path)
    (job.output_dir / "behavior.json").symlink_to(secret)
    assert pipeline.is_link(job.output_dir / "behavior.json")
    assert pipeline.read_untrusted_json(job.output_dir / "behavior.json") is None
    assert pipeline.read_untrusted_text(job.output_dir / "behavior.json") == ""


def test_an_error_in_the_verdict_does_not_leave_the_analysis_running(tmp_path, monkeypatch, run_job):
    sample = tmp_path / "note.txt"
    sample.write_text("plain text")

    def broken(job):
        raise ValueError("boom")
    monkeypatch.setattr(pipeline, "compute_verdict", broken)
    job = run_job(sample)
    for _ in range(50):                      # the last save comes right after the status changes
        saved = json.loads((job.case_dir / "state.json").read_text(encoding="utf-8"))
        if saved["status"] != "running" and any("boom" in line["msg"] for line in saved["log"]):
            break
        time.sleep(0.1)
    assert saved["status"] == "error"
    assert any("boom" in line["msg"] for line in saved["log"])


# ---------------------------------------------------------------- the shared folder itself
@pytest.mark.skipif(os.name == "nt", reason="making links needs extra rights on Windows")
def test_quarantine_never_reaches_outside_through_a_link(tmp_path):
    outside = tmp_path / "Documents"
    outside.mkdir()
    (outside / "thesis.docx").write_text("mine")
    job = bare_job(tmp_path)
    (job.output_dir / "jump").symlink_to(outside, target_is_directory=True)
    (job.output_dir / "one.txt").symlink_to(outside / "thesis.docx")
    (job.output_dir / "screenshots").symlink_to(outside, target_is_directory=True)
    (job.output_dir / pipeline.DROPPED_DIR).symlink_to(outside, target_is_directory=True)
    (outside / "00_a.exe.xdl").write_bytes(b"x")
    assert pipeline._collect_xdl(job, job.output_dir, pipeline.DROPPED_DIR, "dropped") == []
    assert pipeline.list_screenshots(job) == []
    moved = pipeline.quarantine_output(job.output_dir)
    assert sorted(p.name for p in outside.iterdir()) == ["00_a.exe.xdl", "thesis.docx"]
    assert (outside / "thesis.docx").read_text() == "mine"
    assert len(moved) == 4 and all("bağlantı, silindi" in m for m in moved)
    assert not list(job.output_dir.iterdir())


@pytest.mark.skipif(os.name != "nt", reason="junctions exist only on Windows")
def test_quarantine_does_not_enter_a_junction(tmp_path):
    import subprocess
    outside = tmp_path / "Documents"
    outside.mkdir()
    (outside / "thesis.docx").write_text("mine")
    job = bare_job(tmp_path)
    jump = job.output_dir / "jump"
    subprocess.run(["cmd", "/c", "mklink", "/J", str(jump), str(outside)], check=True, capture_output=True)
    assert pipeline.is_link(jump)
    pipeline.quarantine_output(job.output_dir)
    assert (outside / "thesis.docx").read_text() == "mine"
    assert not jump.exists()


def test_flood_is_noticed_and_the_captures_do_not_count(tmp_path, monkeypatch):
    job = bare_job(tmp_path)
    out = job.output_dir
    monkeypatch.setattr(pipeline, "OUTPUT_FLOOD_BYTES", 1000)
    monkeypatch.setattr(pipeline, "OUTPUT_MIN_FREE_BYTES", 0)
    _put(job, "capture.pcapng", b"x" * 5000)
    assert pipeline.output_flood(out) is None
    (out / "deep").mkdir()
    (out / "deep" / "junk.bin").write_bytes(b"x" * 5000)
    assert pipeline.output_flood(out)["reason"] == "size"
    assert pipeline._clear_flood(out) == 5000
    assert (out / "capture.pcapng").exists() and not (out / "deep" / "junk.bin").exists()
    monkeypatch.setattr(pipeline, "OUTPUT_FLOOD_FILES", 3)
    for i in range(5):
        _put(job, f"n{i}", b"")
    assert pipeline.output_flood(out)["reason"] == "size"
    for i in range(5):
        (out / f"n{i}").unlink()
    monkeypatch.setattr(pipeline, "OUTPUT_MIN_FREE_BYTES", 10 ** 18)
    assert pipeline.output_flood(out)["reason"] == "disk"


def _sandbox(monkeypatch, observe, stopped):
    import sandbox_manager as sbm
    monkeypatch.setattr(sbm, "windows_sandbox_available", lambda: True)
    monkeypatch.setattr(sbm, "sandbox_state", lambda: False)
    monkeypatch.setattr(sbm, "launch_sandbox", lambda wsb: "sid-1")
    monkeypatch.setattr(sbm, "stop_sandbox", lambda sid=None: stopped.append(sid))
    monkeypatch.setattr(pipeline, "_arrange_sandbox_window_when_ready", lambda *a, **k: None)
    if observe:
        monkeypatch.setattr(pipeline, "_observe_sandbox_loop", observe)


def test_flood_closes_the_sandbox_even_when_it_should_stay_open(tmp_path, monkeypatch):
    from test_sandbox_files import _Clock, _live
    job = bare_job(tmp_path)
    (job.case_dir / "input" / "setup.exe").write_bytes(b"MZ")
    job.state["options"]["keep_sandbox_open"] = True
    monkeypatch.setattr(pipeline, "OUTPUT_FLOOD_FILES", 10)
    monkeypatch.setattr(pipeline, "OUTPUT_MIN_FREE_BYTES", 0)

    def fill(elapsed):
        _put(job, "live.json", json.dumps(_live(Updated=str(elapsed))))
        for i in range(20):
            _put(job, f"junk{i}.bin", b"x" * 100)
    clock = _Clock(fill)
    monkeypatch.setattr(pipeline, "time", clock)
    stopped = []
    _sandbox(monkeypatch, None, stopped)
    pipeline.stage_sandbox(job)
    assert stopped == ["sid-1"]
    assert not list(job.output_dir.glob("junk*"))
    assert "doldur" in job.state["stages"]["sandbox"]["msg"]
    job.state["status"] = "done"
    pipeline.compute_verdict(job)
    assert any("analiz klasörünü doldurmaya" in r for r in job.state["verdict"]["red"])
    assert job.state["behavior"]["Partial"] is True


def test_files_are_quarantined_even_when_the_run_ends_in_an_error(tmp_path, monkeypatch):
    job = bare_job(tmp_path)
    (job.case_dir / "input" / "setup.exe").write_bytes(b"MZ")

    def boom(job, out, duration, alive):
        (out / "run_me.exe").write_bytes(b"MZ")
        raise OSError("disk error")
    _sandbox(monkeypatch, boom, [])
    with pytest.raises(OSError):
        pipeline.stage_sandbox(job)
    assert [p.name for p in job.output_dir.iterdir()] == ["run_me.exe.quarantine"]


@pytest.mark.skipif(os.name != "nt", reason="NTFS streams")
def test_files_brought_out_of_the_sandbox_carry_the_internet_mark(tmp_path):
    job = bare_job(tmp_path)
    d = job.output_dir / pipeline.DROPPED_DIR
    d.mkdir()
    (d / "00_a.txt.xdl").write_bytes(pipeline._xor_decode(b"hello", pipeline.MEMDUMP_KEY))
    got = pipeline._collect_xdl(job, job.output_dir, pipeline.DROPPED_DIR, "dropped")
    assert got[0].read_bytes() == b"hello"
    with open(f"{got[0]}:Zone.Identifier") as f:
        assert "ZoneId=3" in f.read()
