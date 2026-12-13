"""tools/benchmark.py: manifest checks and the summary maths (no SafeBox, no samples)."""
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("benchmark_tool", ROOT / "tools" / "benchmark.py")
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


def _state(level, score, families=(), status="done", incomplete=False):
    return {"id": "case1", "status": status,
            "verdict": {"level": level, "score": score, "incomplete": incomplete, "red": ["x"] if level == "red" else [],
                        "families": [{"family": f} for f in families],
                        "attack": [{"id": "T1059"}]}}


def test_manifest_validation(tmp_path):
    m = tmp_path / "m.csv"
    m.write_text("path,expected,family\nC:/a.exe,malicious,AgentTesla\nC:/b.exe,,\n", encoding="utf-8")
    rows = bench.read_manifest(m)
    assert [r["expected"] for r in rows] == ["malicious", ""]
    m.write_text("path,expected\nC:/a.exe,evil\n", encoding="utf-8")
    with pytest.raises(ValueError):
        bench.read_manifest(m)
    m.write_text("path,expected\n,benign\n", encoding="utf-8")
    with pytest.raises(ValueError):
        bench.read_manifest(m)


def test_result_row_family_match():
    e = {"expected": "malicious", "family": "Agent Tesla", "triage_score": "10", "triage_family": "agenttesla"}
    r = bench.result_row(e, "a" * 64, _state("red", 9, ["AgentTesla"]), 61.2)
    assert r["family_match"] is True and r["attack"] == "T1059" and r["seconds"] == 61
    r = bench.result_row({"expected": "benign"}, "b" * 64, _state("green", 1), 5)
    assert r["family_match"] == ""


def test_summary_counts():
    rows = [
        bench.result_row({"expected": "malicious", "triage_score": "10"}, "a" * 64, _state("red", 9), 1),
        bench.result_row({"expected": "malicious", "triage_score": "8"}, "b" * 64, _state("yellow", 4), 1),
        bench.result_row({"expected": "benign", "triage_score": "1"}, "c" * 64, _state("green", 1), 1),
        bench.result_row({"expected": "benign"}, "d" * 64, _state("red", 8), 1),
        bench.result_row({"expected": "malicious"}, "e" * 64, _state("yellow", 5, status="error"), 1),
    ]
    md = bench.summarize(rows)
    assert "finished with a complete result: 4" in md
    assert "| 1/2 (50%) |" in md           # detection: only the first malicious one
    assert "false positives) | 1/2 (50%)" in md
    assert "reference sandbox | 2/3 (67%)" in md
    assert "1.7 points" in md              # (|9-10| + |4-8| + |1-1|) / 3 = 5/3
