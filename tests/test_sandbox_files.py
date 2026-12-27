"""The in-sandbox monitor runs under Windows PowerShell 5.1, which reads BOM-less files as the ANSI code page:
any non-ASCII byte can silently corrupt a string or break parsing. Keep it pure ASCII and syntactically valid."""
import json
import subprocess
from pathlib import Path

import pytest

from conftest import ROOT, windows_only

SCRIPTS = [ROOT / "sandbox" / "Inside-Sandbox.ps1"]


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_script_is_ascii(script):
    data = script.read_bytes()
    bad = [i for i, b in enumerate(data) if b > 127]
    assert not bad, f"non-ASCII bytes at offsets {bad[:10]}"


@windows_only
@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_script_parses(script):
    ps = ("$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
          f"'{script}', [ref]$null, [ref]$e); "
          "ConvertTo-Json -Compress @($e | ForEach-Object { \"$($_.Extent.StartLineNumber): $($_.Message)\" })")
    p = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr
    errors = json.loads(p.stdout or "[]") or []
    assert errors == [], errors


def test_wsb_config_is_hardened(tmp_path):
    import sandbox_manager as sbm
    xml = sbm.build_wsb(tmp_path / "case & <x>", network=True, memory_mb=8192, input_dir=tmp_path / "in")
    assert "<MemoryInMB>8192</MemoryInMB>" in xml
    assert "case &amp; &lt;x&gt;" in xml                     # paths are XML-escaped
    for off in ("VGpu", "ClipboardRedirection", "PrinterRedirection", "AudioInput", "VideoInput"):
        assert f"<{off}>Disable</{off}>" in xml
    # sample + tools read-only, only output writable
    assert xml.count("<ReadOnly>true</ReadOnly>") == 2 and xml.count("<ReadOnly>false</ReadOnly>") == 1
    assert "<Networking>Disable</Networking>" in sbm.build_wsb(tmp_path, network=False)
    assert "<MemoryInMB>1024</MemoryInMB>" in sbm.build_wsb(tmp_path, network=True, memory_mb=256)
    assert "<MemoryInMB>65536</MemoryInMB>" in sbm.build_wsb(tmp_path, network=True, memory_mb=999999)


def test_script_has_pkt_size_and_dropped_hashes():
    ps = (ROOT / "sandbox" / "Inside-Sandbox.ps1").read_text(encoding="utf-8")
    assert "--pkt-size 4096" in ps   # must keep full TLS ClientHello (SNI)
    assert "DroppedHashes" in ps
    assert "Capture-Screen" in ps
    assert "Invoke-FakeUser" in ps


def test_script_hardening_honeyfiles_audit_and_extended_types():
    ps = (ROOT / "sandbox" / "Inside-Sandbox.ps1").read_text(encoding="utf-8")
    # E10: extended file types & Standard User & DLL exports & CLI args
    for ext in (".dll", ".reg", ".jar", ".vbe", ".jse", ".wsf", ".pif"):
        assert ext in ps
    assert "rundll32.exe" in ps
    assert "RunAsStandardUser" in ps and "0x20000" in ps
    assert "TargetArgs" in ps and "DllExport" in ps

    # E11: gateway is NOT exempted on all ports; DNS restricted to port 53; IPv6 link-local blocked
    assert "SafeBox-BlockDNS-TCP" in ps
    assert "SafeBox-BlockDNS-UDP" in ps
    assert "'1-52'" in ps and "'54-65535'" in ps
    assert "fe80::/10" in ps
    assert "$exempt += $gw" not in ps

    # E12: honeyfiles, 4688 audit, disguised title, WMI/COM/BITS/PSProfile persistence
    assert "Windows Update Service" in ps
    assert "Initialize-Honeyfiles" in ps and "Check-Honeyfiles" in ps
    assert "Import-AuditProcesses" in ps and "4688" in ps
    assert "WmiSubscriptions" in ps and "BitsJobs" in ps and "PsProfiles" in ps
    assert "procmon_summary.json" in ps


def test_e7_wsb_cli_mock(tmp_path, monkeypatch):
    import time
    import sandbox_manager as sbm
    calls = []
    wsb_file = tmp_path / "run.wsb"
    wsb_file.write_text("<Configuration/>", encoding="utf-8")
    gid_1 = "11111111-2222-3333-4444-555555555555"
    gid_2 = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

    def fake_run(args, timeout=30):
        calls.append(args)
        if args[1:3] == ["list", "--raw"]:
            return subprocess.CompletedProcess(
                args, 0, stdout=json.dumps({"WindowsSandboxEnvironments": [{"Id": gid_1}]}), stderr=""
            )
        if args[1:3] == ["start", "--config"]:
            return subprocess.CompletedProcess(args, 0, stdout=json.dumps({"Id": gid_2}), stderr="")
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    started_wsb = []
    monkeypatch.setattr(sbm, "wsb_cli_path", lambda: "wsb.exe")
    monkeypatch.setattr(sbm, "_run", fake_run)
    monkeypatch.setattr(sbm.os, "startfile", lambda p: started_wsb.append(str(p)))
    monkeypatch.setattr(time, "sleep", lambda _s: None)

    assert sbm.wsb_list_ids() == [gid_1]
    assert sbm.launch_sandbox(wsb_file) is None
    assert started_wsb == [str(wsb_file)]

    # Fallback to wsb start --config if os.startfile fails
    monkeypatch.setattr(sbm.os, "startfile", lambda _p: (_ for _ in ()).throw(OSError("no assoc")))
    monkeypatch.setattr(sbm.subprocess, "Popen", lambda *a, **kw: None)
    assert sbm.launch_sandbox(wsb_file) == gid_2
    assert any(c[1:3] == ["start", "--config"] for c in calls)
    sbm.stop_sandbox(gid_2)
    assert any(c == ["wsb.exe", "stop", "--id", gid_2] for c in calls)


def test_f5_sandbox_features_present():
    ps = (ROOT / "sandbox" / "Inside-Sandbox.ps1").read_text(encoding="utf-8")
    # F5: Smarter UIA clicker, Live Process Memory Scan, FakeNet Sinkhole
    for token in (
        "SafeBoxMem",
        "Scan-ProcessMemory",
        "MemoryFindings",
        "Start-FakeNet",
        "Stop-FakeNet",
        "FakeNetRequests",
        "AutoClicks",
        "RadioButton",
        "TogglePattern",
        "LegacyIAccessiblePattern",
        "mouse_event",
    ):
        assert token in ps, f"Missing F5 token in Inside-Sandbox.ps1: {token}"


def test_e8_virtualbox_backend_mock_and_password_never_persisted(tmp_path, monkeypatch):
    import time
    import sandbox_manager as sbm
    import pipeline

    calls, given = [], []

    def fake_run(args, timeout=30):
        calls.append(args)
        if "--passwordfile" in args:
            given.append(Path(args[args.index("--passwordfile") + 1]))
            assert given[-1].read_text(encoding="utf-8") == "super-secret-vm-pw"
        sub = args[1] if len(args) > 1 else ""
        if sub == "snapshot" and len(args) > 3 and args[3] == "list":
            return subprocess.CompletedProcess(args, 0, stdout='SnapshotName="SafeBox_Temiz_2026"\n', stderr="")
        if sub == "showvminfo":
            return subprocess.CompletedProcess(args, 0, stdout='VMState="poweroff"\n', stderr="")
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    monkeypatch.setattr(sbm, "vbox_manage_path", lambda: r"C:\VirtualBox\VBoxManage.exe")
    monkeypatch.setattr(sbm, "_run", fake_run)
    monkeypatch.setattr(time, "sleep", lambda _s: None)

    in_d, tools_d, out_d = tmp_path / "in", tmp_path / "tools", tmp_path / "out"
    for d in (in_d, tools_d, out_d):
        d.mkdir()

    snap = sbm.vbox_start_analysis(
        vm_name="Win10Test", snapshot_name="", input_dir=in_d, tools_dir=tools_d, output_dir=out_d,
        network=False, guest_user="analyst", guest_pass="super-secret-vm-pw",
    )
    assert snap == "SafeBox_Temiz_2026"
    assert any(c[1:4] == ["snapshot", "Win10Test", "restore"] for c in calls)
    assert any(c[1:3] == ["startvm", "Win10Test"] for c in calls)
    assert any("sb_input" in c and "--readonly" in c for c in calls)
    assert any("sb_output" in c and "--readonly" not in c for c in calls)
    assert any("guestcontrol" in c and "Inside-Sandbox.ps1" in " ".join(c) for c in calls)
    # every program on the PC can read a command line: the password goes through a file that is gone afterwards
    assert not any("super-secret-vm-pw" in " ".join(c) for c in calls)
    assert len(given) == 2 and not any(p.exists() for p in given)

    calls.clear()
    sbm.vbox_stop_and_restore("Win10Test", snap)
    assert any(c[1:4] == ["controlvm", "Win10Test", "poweroff"] for c in calls)
    assert any(c[1:4] == ["snapshot", "Win10Test", "restore"] for c in calls)

    # Snapshot missing must raise
    monkeypatch.setattr(sbm, "list_vbox_snapshots", lambda _vm: [])
    with pytest.raises(RuntimeError, match="temiz snapshot"):
        sbm.vbox_start_analysis("Win10Test", "", in_d, tools_d, out_d, False, "analyst", "pw")

    # VBox password is kept only in Job memory, NEVER persisted in state.json or snapshot()
    sample = tmp_path / "sample.bat"
    sample.write_text("echo ok\n", encoding="utf-8")
    monkeypatch.setattr(pipeline.threading, "Thread", lambda *a, **kw: type("T", (), {"start": lambda self: None})())
    job = pipeline.create_job(str(sample), {"vbox_user": "analyst", "vbox_password": "secret-vbox-pw-999", "run_sandbox": False})
    assert job.vbox_password == "secret-vbox-pw-999"
    state_disk = (job.case_dir / "state.json").read_text(encoding="utf-8")
    assert "secret-vbox-pw-999" not in state_disk
    assert "vbox_password" not in job.snapshot().get("options", {})


def test_f8_honeyfile_uses_4663_sacl_without_lastaccess_false_positives():
    ps = (ROOT / "sandbox" / "Inside-Sandbox.ps1").read_text(encoding="utf-8")
    assert "disablelastaccess" not in ps
    assert "LastAccessTimeUtc" not in ps
    assert "Set-Acl" not in ps
    assert "SafeBoxPriv" in ps
    assert "SeSecurityPrivilege" in ps
    assert "SetAccessControl" in ps
    assert "0CCE921D-69AE-11D9-BED3-505054503030" in ps
    assert "S-1-1-0" in ps
    assert "FileSystemAuditRule" in ps
    assert "4663" in ps
    assert "Update-HoneyReads" in ps
    assert "ReadFile|CreateFileMapping" in ps
    assert "HoneyBenignReaders" in ps
    assert "HoneyShellDocReaders" in ps

    # Verify Vault vs Desktop/Documents read/copy attribution logic in real Windows PowerShell 5.1
    start = ps.index("$script:Honeyfiles = @()")
    end = ps.index("function Initialize-Honeyfiles")
    snippet = ps[start:end]
    ps_test = (
        "$TreePids = @{ 4242 = 1 }; function Log($m) {}\n"
        + snippet
        + "\n"
        + "$vaultPath = 'C:\\Users\\WDAGUtilityAccount\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data'\n"
        + "$docPath = 'C:\\Users\\WDAGUtilityAccount\\Desktop\\wallet_keys.txt'\n"
        + "$script:HoneyMap[$vaultPath.ToLower()] = [pscustomobject]@{ Path = $vaultPath; Vault = $true }\n"
        + "$script:HoneyMap[$docPath.ToLower()] = [pscustomobject]@{ Path = $docPath; Vault = $false }\n"
        + "# 1. Defender scanning vault & explorer thumbnailing Desktop doc -> ignored\n"
        + "Record-HoneyRead $vaultPath 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe' 1100\n"
        + "Record-HoneyRead $docPath 'C:\\Windows\\explorer.exe' 2200\n"
        + "if ($script:HoneyReadAlerts.Count -ne 0) { throw ('unexpected alert: ' + ($script:HoneyReadAlerts -join ';')) }\n"
        + "# 2. Hollowed explorer.exe reading Chrome Login Data (read-only copy, 0 modification) -> CAUGHT!\n"
        + "Record-HoneyRead $vaultPath 'C:\\Windows\\explorer.exe' 2200\n"
        + "# 3. Sample child process copying Desktop wallet_keys.txt (read-only copy, 0 modification) -> CAUGHT!\n"
        + "Record-HoneyRead $docPath 'C:\\Windows\\System32\\xcopy.exe' 4242\n"
        + "Write-Output ('COUNT=' + $script:HoneyReadAlerts.Count)\n"
        + "$script:HoneyReadAlerts | ForEach-Object { Write-Output $_ }\n"
    )
    powershell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    cp = subprocess.run([powershell, "-NoProfile", "-Command", ps_test], capture_output=True, text=True, timeout=20)
    assert cp.returncode == 0, cp.stderr
    assert "COUNT=2" in cp.stdout
    assert "ACCESSED (infostealer read by explorer.exe pid=2200):" in cp.stdout
    assert "ACCESSED (infostealer read by xcopy.exe pid=4242):" in cp.stdout


def test_win11_idle_sandbox_server_daemon_does_not_block_new_sandbox(monkeypatch):
    import sandbox_manager as sbm

    monkeypatch.setattr(
        sbm,
        "_run",
        lambda args, timeout=30: subprocess.CompletedProcess(
            args,
            0,
            stdout='"WindowsSandboxServer.exe","18712","Console","1","12,000 K"\n"explorer.exe","1234","Console","1","50,000 K"\n',
            stderr="",
        ),
    )
    monkeypatch.setattr(sbm, "wsb_list_ids", lambda: [])
    assert sbm._sandbox_processes() == []
    assert sbm.sandbox_state() is False
    assert sbm.sandbox_running() is False

    # Active client session must still be detected as running
    monkeypatch.setattr(
        sbm,
        "_run",
        lambda args, timeout=30: subprocess.CompletedProcess(
            args,
            0,
            stdout='"WindowsSandboxServer.exe","18712","Console","1","12,000 K"\n"WindowsSandboxClient.exe","9999","Console","1","80,000 K"\n"vmmemWindowsSandbox","4242","Services","0","2,000,000 K"\n',
            stderr="",
        ),
    )
    assert sbm._sandbox_processes() == ["WindowsSandboxClient.exe", "vmmemWindowsSandbox"]
    assert sbm.sandbox_running() is True

    # A viewer left over after its sandbox ended (seen live: windowless WindowsSandboxRemoteSession.exe, empty
    # `wsb list`, no VM process) must not block the next analysis
    monkeypatch.setattr(
        sbm,
        "_run",
        lambda args, timeout=30: subprocess.CompletedProcess(
            args, 0, stdout='"WindowsSandboxRemoteSession.exe","26964","Console","1","30,000 K"\n', stderr=""),
    )
    assert sbm.sandbox_state() is False
    monkeypatch.setattr(sbm, "wsb_list_ids", lambda: None)            # no wsb CLI: keep the old, cautious answer
    assert sbm.sandbox_state() is True






def test_monitor_mounts_disc_images_when_nothing_is_runnable():
    ps = (Path(__file__).parent.parent / "sandbox" / "Inside-Sandbox.ps1").read_text(encoding="utf-8")
    assert "Mount-DiskImage" in ps and "-Access ReadOnly" in ps
    assert "'.iso', '.img'" in ps
    assert ps.count("TargetNote") >= 3            # live.json, behavior.json and the fallback message


def test_monitor_separates_new_and_changed_services_and_assigns_iso_letters():
    ps = (Path(__file__).parent.parent / "sandbox" / "Inside-Sandbox.ps1").read_text(encoding="utf-8")
    assert "function Split-ServiceDiff" in ps and "ServicesChanged" in ps
    assert "mountvol.exe" in ps          # Windows Sandbox does not auto-assign letters to mounted images


def test_status_file_locked_by_the_sandbox_does_not_abort(tmp_path, monkeypatch):
    import pipeline
    f = tmp_path / "status.txt"
    f.write_text("observing")
    assert pipeline.read_untrusted_text(f) == "observing"
    def locked(*a, **k):
        raise PermissionError(13, "Permission denied", str(f))
    monkeypatch.setattr("builtins.open", locked)
    assert pipeline.read_untrusted_text(f) == ""


def test_sandbox_is_closed_when_observation_fails(tmp_path, monkeypatch):
    """An exception after launch must still close the sandbox, or every later analysis is refused."""
    import pipeline
    import sandbox_manager as sbm
    from conftest import bare_job
    job = bare_job(tmp_path)
    (job.case_dir / "input" / "setup.exe").write_bytes(b"MZ")
    stopped = []
    monkeypatch.setattr(sbm, "windows_sandbox_available", lambda: True)
    monkeypatch.setattr(sbm, "sandbox_state", lambda: False)
    monkeypatch.setattr(sbm, "launch_sandbox", lambda wsb: "sid-1")
    monkeypatch.setattr(sbm, "stop_sandbox", lambda sid=None: stopped.append(sid))
    def boom(*a, **k):
        raise PermissionError(13, "Permission denied", "status.txt")
    monkeypatch.setattr(pipeline, "_observe_sandbox_loop", boom)
    with pytest.raises(PermissionError):
        pipeline.stage_sandbox(job)
    assert stopped == ["sid-1"]


def test_vgpu_is_off_unless_asked_and_crashes_are_collected(tmp_path):
    import pipeline
    import sandbox_manager as sbm
    assert "<VGpu>Disable</VGpu>" in sbm.build_wsb(tmp_path, network=True)
    assert "<VGpu>Enable</VGpu>" in sbm.build_wsb(tmp_path, network=True, vgpu=True)
    assert pipeline.DEFAULT_OPTIONS["enable_vgpu"] is False and "enable_vgpu" in pipeline._SANDBOX_OVERRIDE_KEYS
    ps = (Path(pipeline.__file__).parent / "sandbox" / "Inside-Sandbox.ps1").read_text(encoding="utf-8")
    assert "function Get-CrashEvents" in ps and "Crashes         = @($crashes)" in ps
    assert "ProviderName = 'Application Error'" in ps          # not the localized message text


def test_memory_dump_code_and_key_match_the_host():
    import pipeline
    ps = (Path(pipeline.__file__).parent / "sandbox" / "Inside-Sandbox.ps1").read_text(encoding="utf-8")
    assert "public static long DumpProcess(" in ps and "function Dump-ProcessMemory" in ps
    assert "$MemDumpKey = [Text.Encoding]::ASCII.GetBytes('" + pipeline.MEMDUMP_KEY.decode() + "')" in ps
    assert "MemoryDumps     = @($memDumps)" in ps


# ---------------------------------------------------------------- runs that end early
class _Clock:
    """Stands in for the time module: sleep() moves the clock, and an optional hook acts like the sandbox."""
    def __init__(self, hook=None):
        self.now, self.hook = 1000.0, hook

    def time(self):
        return self.now

    def sleep(self, s):
        self.now += s
        if self.hook:
            self.hook(self.now - 1000.0)


def _live(**extra):
    return {"Updated": "10:05:00", "Phase": "observing", "SecondsLeft": 10, "Target": "setup.exe", "RunMode": "copied",
            "LanBlock": {"Requested": True, "Applied": True},
            "Processes": [{"FirstSeen": "10:00:01", "Pid": 5, "Ppid": 1, "ParentName": "powershell", "Name": "setup.exe",
                           "Path": "C:\\x\\setup.exe", "CommandLine": "setup.exe", "InTree": True, "Suspicious": False}],
            "Connections": [{"FirstSeen": "10:00:02", "Process": "setup.exe", "Pid": 5, "Remote": "203.0.113.5", "Port": 443, "FromSample": True}],
            "Quick": {"Services": ["EvilSvc | Auto | C:\\x\\evil.exe"], "Tasks": [], "RunKeys": [], "Startup": [], "Defender": [], "Hosts": []},
            **extra}


def test_monitor_that_never_starts_is_noticed_early(tmp_path, monkeypatch):
    """Seen live: the sandbox window opened, its logon command never ran, and SafeBox waited 20 minutes in silence."""
    import pipeline
    from conftest import bare_job
    job = bare_job(tmp_path)
    clock = _Clock()
    monkeypatch.setattr(pipeline, "time", clock)
    pipeline._observe_sandbox_loop(job, job.output_dir, 600, lambda: True)
    assert job.state["sandbox"]["early_end"] == "no_monitor"
    assert clock.now - 1000 <= pipeline.MONITOR_START_SEC + 10
    assert "başlamadı" in pipeline._early_end_text(job, False)


def test_slow_monitor_start_is_waited_for(tmp_path, monkeypatch):
    import pipeline
    from conftest import bare_job
    job = bare_job(tmp_path)
    out = job.output_dir

    def sandbox(t):
        if t > pipeline.MONITOR_START_SEC - 20:
            (out / "timeline.log").write_text("[10:00:00] Monitor started.", encoding="utf-8")
        if t > pipeline.MONITOR_START_SEC + 300:
            (out / "done.flag").write_text("x", encoding="utf-8")
    monkeypatch.setattr(pipeline, "time", _Clock(sandbox))
    pipeline._observe_sandbox_loop(job, out, 600, lambda: True)
    assert "early_end" not in job.state["sandbox"]


def _run_stage(tmp_path, monkeypatch, observe, **behavior_before):
    import pipeline
    import sandbox_manager as sbm
    from conftest import bare_job
    job = bare_job(tmp_path)
    (job.case_dir / "input" / "setup.exe").write_bytes(b"MZ")
    job.state.update(behavior_before)
    monkeypatch.setattr(sbm, "windows_sandbox_available", lambda: True)
    monkeypatch.setattr(sbm, "sandbox_state", lambda: False)
    monkeypatch.setattr(sbm, "launch_sandbox", lambda wsb: "sid")
    monkeypatch.setattr(sbm, "stop_sandbox", lambda sid=None: None)
    monkeypatch.setattr(pipeline, "_arrange_sandbox_window_when_ready", lambda job, front: None)
    monkeypatch.setattr(pipeline, "_observe_sandbox_loop", observe)
    pipeline.stage_sandbox(job)
    job.state["status"] = "done"
    pipeline.compute_verdict(job)
    return job


def test_closed_window_keeps_what_was_recorded(tmp_path, monkeypatch):
    import pipeline
    import reporting

    def closed(job, out, duration, alive):
        job.state["sandbox"]["live"] = pipeline.sanitize_sandbox_json(_live())
        job.state["sandbox"]["early_end"] = "closed"
    job = _run_stage(tmp_path, monkeypatch, closed)
    b, v = job.state["behavior"], job.state["verdict"]
    assert b["Partial"] is True and b["Processes"][0]["Name"] == "setup.exe"
    assert b["Network"]["Connections"][0]["Remote"] == "203.0.113.5"
    assert job.state["stages"]["sandbox"]["status"] == "error"          # never counted as a finished run
    assert "Sandbox" in v["not_run"] and v["incomplete"]
    assert any("yeni servis" in r for r in v["red"])                    # what was recorded counts
    assert any("yarıda kaldı" in n for n in v["notes"]) and not any("adımı çalışmadı" in n for n in v["notes"])
    reporting.write_report(job)
    rep = (job.case_dir / "report.md").read_text(encoding="utf-8")
    assert "Eksik izleme" in rep and "EvilSvc" in rep and "Yeni sürücüler" not in rep


def test_live_process_list_is_put_parents_first():
    import pipeline
    p = lambda t, pid, ppid: {"FirstSeen": t, "Pid": pid, "Ppid": ppid}  # noqa: E731
    live = [p("10:00:09", 9, 3), p("10:00:05", 3, 2), p("10:00:05", 4, 3), p("10:00:05", 2, 1), p("10:00:01", 7, 7)]
    assert [x["Pid"] for x in pipeline._parents_first(live)] == [7, 2, 3, 4, 9]
    assert pipeline._parents_first([p("10:00:05", 2, 3), p("10:00:05", 3, 2)])     # a loop must not hang


def test_failed_rerun_does_not_show_the_previous_run(tmp_path, monkeypatch):
    def nothing(job, out, duration, alive):
        job.state["sandbox"]["early_end"] = "no_monitor"
    job = _run_stage(tmp_path, monkeypatch, nothing, behavior={"Target": "old.exe", "Persistence": {"Services": ["Old | x"]}},
                     network={"dns": []})
    assert job.state["behavior"] is None and job.state["network"] is None
    assert any("izleyici başlamadı" in n for n in job.state["verdict"]["notes"])
    assert not job.state["verdict"]["red"]


# ---------------------------------------------------------------- result seal
def _sealed_run(tmp_path, monkeypatch, tamper):
    """The host side with a stand-in monitor that seals its result the way Write-SealedJson does."""
    import hashlib
    import hmac
    import pipeline

    def monitor(job, out, duration, alive):
        key_file = job.tools_dir / "run.key"
        key = key_file.read_text(encoding="ascii")
        (out / "key.read").write_text("ok", encoding="ascii")
        pipeline._take_back_run_key(job, out)
        assert not key_file.exists()                                   # gone before the sample starts
        data = json.dumps({"Target": "setup.exe", "Processes": []}).encode()
        (out / "behavior.json").write_bytes(data)
        (out / "behavior.sig").write_text(hmac.new(key.encode(), data, hashlib.sha256).hexdigest(), encoding="ascii")
        tamper(out)
    job = _run_stage(tmp_path, monkeypatch, monitor)
    assert "run.key" not in {p.name for p in job.tools_dir.iterdir()}
    state = (job.case_dir / "state.json")
    assert not state.exists() or job._run_key not in state.read_text(encoding="utf-8")
    return job.state["sandbox"]["result_seal"], "\n".join(job.state["verdict"]["red"]), job.state["sandbox"]["quarantined"]


def test_result_written_by_the_sample_is_noticed(tmp_path, monkeypatch):
    def forge(out):
        (out / "behavior.json").write_text(json.dumps({"Target": "setup.exe", "Processes": [], "x": 1}), encoding="utf-8")

    def drop_seal(out):
        (out / "behavior.sig").unlink()

    for name, tamper, want in (("ok", lambda out: None, "ok"), ("forged", forge, "bad"), ("no-seal", drop_seal, "bad"),
                               ("odd", lambda out: (out / "behavior.sig").write_text("şş", encoding="utf-8"), "bad"),
                               ("failed", lambda out: (out / "behavior.sig").write_text("error", encoding="utf-8"), "unknown"),
                               ("key-not-read", lambda out: (out / "key.read").unlink(), "unknown")):
        seal, red, quarantined = _sealed_run(tmp_path / name, monkeypatch, tamper)
        assert seal == want, name
        assert ("izleyici yazmamış" in red) == (want == "bad"), name
        assert not quarantined, name


def _seal_with_powershell(shell, tmp_path):
    """Runs the monitor's own Write-SealedJson and returns (json bytes, seal)."""
    ps = (ROOT / "sandbox" / "Inside-Sandbox.ps1").read_text(encoding="utf-8")
    fn = ps[ps.index("function Write-SealedJson"):ps.index("function Wait-KeyGone")]
    script = tmp_path / "seal.ps1"
    script.write_text(f"$OutputDir = '{tmp_path}'\n$SealKey = [Text.Encoding]::ASCII.GetBytes('{'ab' * 32}')\nfunction Log($m) {{ $m }}\n{fn}\n"
                      "Write-SealedJson 'behavior.json' ([ordered]@{ Target = [string][char]0x15F; List = @(1, 2) }) 6\n", encoding="utf-8")
    subprocess.run([shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)], check=True, capture_output=True, timeout=120)
    return (tmp_path / "behavior.json").read_bytes(), (tmp_path / "behavior.sig").read_text(encoding="utf-8")


@windows_only
def test_monitor_and_host_compute_the_same_seal(tmp_path):
    import hashlib
    import hmac
    data, sig = _seal_with_powershell("powershell", tmp_path)
    assert json.loads(data)["Target"] == "ş" and sig == hmac.new(b"ab" * 32, data, hashlib.sha256).hexdigest()


def test_monitor_waits_until_the_key_is_gone_before_the_sample_starts():
    ps = (ROOT / "sandbox" / "Inside-Sandbox.ps1").read_text(encoding="utf-8")
    assert ps.index("$SealKey = $null") < ps.index("\nWait-KeyGone\n") < ps.index("$startedAt = Get-Date\nif ($targetFile")


# ---------------------------------------------------------------- FakeNet web answers
def _fakenet_talk(shell, tmp_path, rsa="(New-Object System.Security.Cryptography.RSACng 2048)"):
    """Starts the monitor's own SafeBoxNet on free ports, talks to it like a program would, returns its log."""
    import socket
    import ssl
    ps = (ROOT / "sandbox" / "Inside-Sandbox.ps1").read_text(encoding="utf-8")
    src = ps[ps.index("$FakeNetSource = @\""):ps.index("$script:FakeNetCa = ''")]
    script = tmp_path / "net.ps1"
    script.write_text(src + f"""
$refs = if ($PSVersionTable.PSVersion.Major -le 5) {{ @{{ ReferencedAssemblies = @('System', 'System.Core') }} }} else {{ @{{}} }}
Add-Type -TypeDefinition $FakeNetSource -ErrorAction Stop @refs
$log = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
$ca = [SafeBoxNet]::MakeCa({rsa})
$http = [SafeBoxNet]::Listen($log, 0, $null)
$https = [SafeBoxNet]::Listen($log, 0, {rsa})
[Console]::Out.WriteLine("$http $https " + [Convert]::ToBase64String($ca.RawData)); [Console]::Out.Flush()
[void][Console]::In.ReadLine()
Start-Sleep -Milliseconds 300
[SafeBoxNet]::Stop()
ConvertTo-Json -Compress @($log | ForEach-Object {{ [string]$_ }})
""", encoding="utf-8")
    p = subprocess.Popen([shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8")
    try:
        first = p.stdout.readline().split()
        assert len(first) == 3, p.communicate(timeout=60)
        http, https = int(first[0]), int(first[1])
        ctx = ssl.create_default_context(cadata="-----BEGIN CERTIFICATE-----\n" + first[2] + "\n-----END CERTIFICATE-----\n")
        ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)     # Python 3.13+ asks for more than Windows does

        def ask(sock, *parts):
            for x in parts:
                sock.sendall(x)
            got = b""
            while chunk := sock.recv(4096):
                got += chunk
            return got
        with socket.create_connection(("127.0.0.1", http), timeout=20) as s:
            assert ask(s, b"GET /a.txt HTTP/1.1\r\nHost: plain.example\r\nUser-Agent: Mozilla/5.0\r\n\r\n").endswith(b"ok")
        for name in ("c2.example", "other.example"):               # one certificate per name, checked by the client
            with socket.create_connection(("127.0.0.1", https), timeout=20) as raw, ctx.wrap_socket(raw, server_hostname=name) as s:
                assert ask(s, b"POST /gate.php HTTP/1.1\r\nHost: " + name.encode() + b"\r\nContent-Length: 9\r\n\r\n", b"id=pc.one").endswith(b"ok")
        with socket.create_connection(("127.0.0.1", https), timeout=20) as raw, pytest.raises(ssl.SSLError):
            ssl.create_default_context().wrap_socket(raw, server_hostname="pinned.example")
        with socket.create_connection(("127.0.0.1", https), timeout=20) as s:
            try:
                ask(s, b"not tls at all")
            except ConnectionError:
                pass                                       # Windows resets such a connection instead of closing it
        out, err = p.communicate("\n", timeout=60)
        return json.loads(out)
    finally:
        p.kill()


def _check_fakenet_log(log):
    import verdict
    assert any(x.startswith("HTTP GET /a.txt HTTP/1.1 | Host=plain.example | UA=Mozilla/5.0") for x in log), log
    assert any(x.startswith("HTTPS POST /gate.php HTTP/1.1 | Host=c2.example") and "Body(9)=id=pc.one" in x for x in log), log
    assert any(x.startswith("TLS pinned.example (") for x in log), log
    domains, urls = verdict._extract_fakenet_targets(log)
    assert set(domains) == {"plain.example", "c2.example", "other.example", "pinned.example"}
    assert set(urls) == {"http://plain.example/a.txt", "https://c2.example/gate.php", "https://other.example/gate.php"}


@windows_only
def test_fakenet_answers_https_with_a_certificate_per_name(tmp_path):
    _check_fakenet_log(_fakenet_talk("powershell", tmp_path))


def test_fakenet_targets_leave_out_versions_and_what_was_sent():
    import verdict
    lines = ["HTTP GET /x?a=b.c HTTP/1.1 | Host=evil.example:8080 | UA=Mozilla/5.0 (Windows NT 10.0) Chrome/120.0.0.0",
             "DNS dns.example -> 127.0.0.1 (qtype=1)", "TLS sni.example (no request sent)", "HTTP GET / HTTP/1.1 | Host= | UA=x.y"]
    assert verdict._extract_fakenet_targets(lines) == (["evil.example", "dns.example", "sni.example"], ["http://evil.example:8080/x?a=b.c"])


# ---------------------------------------------------------------- buttons read from the picture (OCR)
def _ocr_functions():
    ps = (ROOT / "sandbox" / "Inside-Sandbox.ps1").read_text(encoding="utf-8")
    test_rx = ps[ps.index("function Test-Rx("):ps.index("function Add-ClickedAction(")]
    return "function Log($m) { [Console]::Error.WriteLine($m) }\n" + test_rx + ps[ps.index("$OcrBtnRx = "):ps.index("function Invoke-OcrClick(")]


def _run_ps(shell, tmp_path, body):
    script = tmp_path / "ocr.ps1"
    script.write_text(_ocr_functions() + body, encoding="utf-8")
    p = subprocess.run([shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=180)
    return p.stdout, p.stderr


OCR_PICK = """
function W($t, $x, $w) { [pscustomobject]@{ Text = $t; X = $x; Y = 400; W = $w; H = 14 } }
$lines = @(
  , @((W 'Click' 10 30), (W 'Next' 45 28), (W 'to' 78 12), (W 'continue.' 95 60))
  , @((W '<' 300 8), (W 'Back' 312 30), (W 'Next' 400 28), (W '>' 432 8), (W 'Cancel' 520 40))
  , @((W 'I' 10 4), (W 'Agree' 18 36))
  , @((W 'lnstall' 200 50))
  , @((W 'Installation' 10 80))
  , @((W 'I' 10 4), (W 'Agree' 18 36), (W 'to' 58 12), (W 'the' 74 18), (W 'terms' 96 30))
)
(@(Select-OcrButtons $lines) | ForEach-Object { "$($_.Text)@$([int]$_.X)" } | Sort-Object) -join ','
"""


@windows_only
def test_ocr_picks_buttons_and_not_sentences(tmp_path):
    out, err = _run_ps("powershell", tmp_path, OCR_PICK)
    assert out.strip() == "I Agree@32,lnstall@225,Next@414", (out, err)


@windows_only
def test_ocr_finds_a_drawn_button(tmp_path):
    """A window picture with a drawn button, read by Windows' own OCR (skipped where Windows has no OCR language)."""
    out, err = _run_ps("powershell", tmp_path, """
Add-Type -AssemblyName System.Drawing
$bmp = New-Object System.Drawing.Bitmap(640, 420)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.Clear([System.Drawing.Color]::White)
$font = New-Object System.Drawing.Font('Segoe UI', 11)
$g.DrawString('Welcome. Click Install to continue with the setup.', $font, [System.Drawing.Brushes]::Black, 40, 60)
$g.FillRectangle([System.Drawing.Brushes]::RoyalBlue, 440, 340, 140, 40)
$g.DrawString('Install', $font, [System.Drawing.Brushes]::White, 484, 349)
$g.DrawString('Cancel', $font, [System.Drawing.Brushes]::Black, 320, 349)
$g.Dispose()
if (-not (Get-OcrState).Engine) { 'no-ocr' } else { @(Find-ButtonsByOcr $bmp) | ForEach-Object { "$($_.Text) $([int]$_.X) $([int]$_.Y)" } }
""")
    if "no-ocr" in out:
        pytest.skip("Windows has no OCR language here")
    rows = [x.split() for x in out.splitlines() if x.strip()]
    assert len(rows) == 1, (out, err)
    assert 440 <= int(rows[0][1]) <= 580 and 340 <= int(rows[0][2]) <= 380, (out, err)
