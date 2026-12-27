"""output/ is written inside the sandbox, where the sample may be administrator. Whatever it leaves there must not crash
the analysis, fill the memory or make the host read or change another file."""
import json
import os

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
    saved = json.loads((job.case_dir / "state.json").read_text(encoding="utf-8"))
    assert saved["status"] == "error"
    assert any("boom" in line["msg"] for line in saved["log"])
