"""Deleting the disc image extracted on the host (image_root) after the sandbox closes (option delete_image_root)."""
from pathlib import Path

import pytest

import pipeline
from conftest import bare_job


def _log(job):
    return [e["msg"] for e in job.state["log"]]


def _iso_job(tmp_path, **opts):
    """A job whose input folder holds only an .iso, with that image already extracted under image_root."""
    src = tmp_path / "Photoshop.2026"
    src.mkdir()
    (src / "Adobe.Test.iso").write_bytes(b"iso")
    (src / "Adobe.Test.md5").write_bytes(b"")
    job = bare_job(tmp_path)
    job.state["input_path"] = str(src)
    job.state["options"].update(opts)
    root = pipeline._image_root_for(job)
    (root / "Adobe 2026").mkdir(parents=True)
    (root / "autoplay.exe").write_bytes(b"MZ menu")
    (root / "Adobe 2026" / "Set-up.exe").write_bytes(b"MZ" + b"\0" * 4096)
    return job, src, root


def test_remove_image_root_deletes_it_and_keeps_the_target_list(tmp_path):
    job, src, root = _iso_job(tmp_path)
    before = pipeline.list_runnable_targets(job)
    assert before[:2] == [str(Path("Adobe 2026") / "Set-up.exe"), "autoplay.exe"]

    assert pipeline.remove_image_root(job) is True
    assert not root.exists()
    assert not (job.case_dir / "image_root").exists()           # the empty parent goes too
    assert (src / "Adobe.Test.iso").exists()                     # the user's own folder is never touched
    assert job.state["sandbox"]["image_deleted"] is True
    assert job.state["sandbox"]["image_targets"] == before
    # the re-run picker still lists the files that were inside the image
    assert pipeline.list_runnable_targets(job) == before
    assert any("disk görüntüsü silindi" in line for line in _log(job))


def test_remove_image_root_with_nothing_extracted_is_a_no_op(tmp_path):
    src = tmp_path / "pkg"
    src.mkdir()
    (src / "setup.exe").write_bytes(b"MZ")
    job = bare_job(tmp_path)
    job.state["input_path"] = str(src)
    assert pipeline.remove_image_root(job) is True
    assert (src / "setup.exe").exists()
    assert "image_deleted" not in job.state.get("sandbox", {})


def _can_symlink(tmp_path):
    try:
        (tmp_path / "_l").symlink_to(tmp_path, target_is_directory=True)
        (tmp_path / "_l").unlink()
        return True
    except (OSError, NotImplementedError):
        return False


def test_remove_image_root_refuses_a_linked_folder(tmp_path):
    """If image_root (or the image folder) points somewhere else, nothing is deleted there."""
    if not _can_symlink(tmp_path):
        pytest.skip("creating symlinks is not allowed here")
    job, _src, root = _iso_job(tmp_path)
    outside = tmp_path / "precious"
    outside.mkdir()
    (outside / "keep.txt").write_text("x", encoding="utf-8")
    base = job.case_dir / "image_root"
    moved = tmp_path / "moved_image_root"
    base.rename(moved)
    base.symlink_to(outside, target_is_directory=True)           # image_root -> a folder outside the case
    (outside / root.name).mkdir()
    (outside / root.name / "a.exe").write_bytes(b"MZ")

    assert pipeline.remove_image_root(job) is False
    assert (outside / root.name / "a.exe").exists() and (outside / "keep.txt").exists()
    assert "image_deleted" not in job.state.get("sandbox", {})
    assert any("silinmedi" in line for line in _log(job))


def test_remove_image_root_retries_while_the_folder_is_in_use(tmp_path, monkeypatch):
    job, _src, root = _iso_job(tmp_path)
    monkeypatch.setattr(pipeline, "IMAGE_DELETE_WAIT_SEC", 0)
    real_rmtree = pipeline.shutil.rmtree
    calls = []

    def busy_then_free(path, ignore_errors=False):
        calls.append(path)
        if len(calls) >= 3:
            real_rmtree(path, ignore_errors=ignore_errors)
    monkeypatch.setattr(pipeline.shutil, "rmtree", busy_then_free)
    assert pipeline.remove_image_root(job) is True
    assert len(calls) == 3 and not root.exists()


def test_remove_image_root_reports_what_could_not_be_deleted(tmp_path, monkeypatch):
    job, _src, root = _iso_job(tmp_path)
    monkeypatch.setattr(pipeline, "IMAGE_DELETE_WAIT_SEC", 0)
    monkeypatch.setattr(pipeline.shutil, "rmtree", lambda path, ignore_errors=False: None)   # always "in use"
    assert pipeline.remove_image_root(job) is False
    assert root.exists()
    assert "image_deleted" not in job.state["sandbox"]
    assert any("tamamen silinemedi" in line for line in _log(job))


# ------------------------------------------------------------------ when stage_sandbox deletes it
@pytest.fixture
def fake_wsb(monkeypatch):
    """stage_sandbox with Windows Sandbox mocked out: it 'runs' and closes at once, writing no behavior.json."""
    calls = {"stop": 0}
    monkeypatch.setattr(pipeline.sbm, "windows_sandbox_available", lambda: True)
    monkeypatch.setattr(pipeline.sbm, "sandbox_state", lambda: False)
    monkeypatch.setattr(pipeline.sbm, "build_wsb", lambda *a, **k: "<Configuration/>")
    monkeypatch.setattr(pipeline.sbm, "launch_sandbox", lambda wsb: "sid")
    monkeypatch.setattr(pipeline.sbm, "stop_sandbox", lambda sid=None: calls.__setitem__("stop", calls["stop"] + 1))
    monkeypatch.setattr(pipeline, "_arrange_sandbox_window_when_ready", lambda job, front: None)
    monkeypatch.setattr(pipeline, "_observe_sandbox_loop", lambda job, out, duration, alive: None)
    monkeypatch.setattr(pipeline, "_prepare_image_input",
                        lambda job: (pipeline._image_root_for(job), "image extracted"))
    monkeypatch.setattr(pipeline, "IMAGE_DELETE_WAIT_SEC", 0)
    return calls


@pytest.mark.parametrize("opts, deleted", [
    ({"delete_image_root": True}, True),
    ({"delete_image_root": True, "keep_sandbox_open": True}, False),   # the open sandbox still uses the folder
    ({"delete_image_root": False}, False),
    ({}, False),                                                         # off by default
])
def test_stage_sandbox_deletes_the_image_only_when_asked_and_closed(tmp_path, fake_wsb, opts, deleted):
    job, _src, root = _iso_job(tmp_path, **opts)
    pipeline.stage_sandbox(job)
    assert root.exists() is not deleted
    assert fake_wsb["stop"] == (0 if opts.get("keep_sandbox_open") else 1)
    if opts.get("keep_sandbox_open"):
        assert any("açık bırakıldığı için açılan disk görüntüsü silinmedi" in line for line in _log(job))
    if deleted:
        assert pipeline.list_runnable_targets(job)[0] == str(Path("Adobe 2026") / "Set-up.exe")


def test_stage_sandbox_deletes_the_image_after_an_error_closed_the_sandbox(tmp_path, fake_wsb, monkeypatch):
    job, _src, root = _iso_job(tmp_path, delete_image_root=True)

    def broken(job, out, duration, alive):
        raise pipeline.PipelineError("izleme hatası")
    monkeypatch.setattr(pipeline, "_observe_sandbox_loop", broken)
    with pytest.raises(pipeline.PipelineError):
        pipeline.stage_sandbox(job)
    assert fake_wsb["stop"] == 1 and not root.exists()


def test_stage_sandbox_keeps_the_image_when_the_sandbox_could_not_be_closed(tmp_path, fake_wsb, monkeypatch):
    job, _src, root = _iso_job(tmp_path, delete_image_root=True)

    def broken(job, out, duration, alive):
        raise pipeline.PipelineError("izleme hatası")

    def stop_fails(sid=None):
        raise RuntimeError("kapatılamadı")
    monkeypatch.setattr(pipeline, "_observe_sandbox_loop", broken)
    monkeypatch.setattr(pipeline.sbm, "stop_sandbox", stop_fails)
    with pytest.raises(pipeline.PipelineError):
        pipeline.stage_sandbox(job)
    assert root.exists()
    assert any("kapatılamadığı için açılan disk görüntüsü silinmedi" in line for line in _log(job))


def test_option_reaches_the_job_and_the_rerun_overrides():
    assert pipeline.DEFAULT_OPTIONS["delete_image_root"] is False
    assert "delete_image_root" in pipeline._SANDBOX_OVERRIDE_KEYS
    src = Path(pipeline.__file__).parent / "app.py"
    assert src.read_text(encoding="utf-8").count("delete_image_root: Optional[bool]") == 2
    js = (Path(pipeline.__file__).parent / "static" / "app.js").read_text(encoding="utf-8")
    assert "delete_image_root: $('optDeleteImage').checked" in js and "delete_image_root: $('sbModalDeleteImage').checked" in js
