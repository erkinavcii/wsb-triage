"""The whole sandbox stage with the real monitor, on GitHub's throw-away Windows machine instead of a Windows Sandbox.

It changes the machine it runs on (a test service, user, certificate, registry values, decoy files, DNS during the run),
so it never runs anywhere else: only in the CI job made for it. The "sample" is a harmless batch file."""
import os
import subprocess
from pathlib import Path

import pytest

import pipeline
import sandbox_manager as sbm
from conftest import bare_job

pytestmark = pytest.mark.skipif(
    os.name != "nt" or os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("SAFEBOX_LIVE_MONITOR") != "1",
    reason="changes the machine: only in the CI job made for it, on GitHub's throw-away Windows machine")

SAMPLE = r"""@echo off
mkdir C:\sbx_new_dir
copy /y %WINDIR%\System32\where.exe C:\sbx_new_dir\tool.exe
>"%USERPROFILE%\Downloads\dropped_script.bat" echo rem harmless
reg add "HKCU\Software\Microsoft\Command Processor" /v AutoRun /d "rem sbx" /f
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyServer /d 203.0.113.9:8080 /f
sc create SbxTestSvc binPath= "C:\sbx_new_dir\tool.exe" start= demand
net user sbxtest Sbx_Tst_123! /add
certutil -addstore -f Root "%~dp0root.cer"
powershell -NoProfile -Command "$p = New-Object Net.WebClient; $p.Proxy = $null; $p.DownloadString('https://fake.example.test/a?b=1'); $p.DownloadString('http://plain.example.test/c')"
ping -n 3 127.0.0.1 >nul
"""
CLEANUP = r"""sc delete SbxTestSvc & net user sbxtest /delete & rmdir /s /q C:\sbx_new_dir & del "%USERPROFILE%\Downloads\dropped_script.bat"
& reg delete "HKCU\Software\Microsoft\Command Processor" /v AutoRun /f
& reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyServer /f & certutil -delstore Root "SafeBox Test Root" """


def _env(**more):
    """GitHub starts steps from PowerShell 7, whose module folder keeps Windows PowerShell from loading its own modules."""
    return {**{k: v for k, v in os.environ.items() if k.lower() != "psmodulepath"}, **more}


def _powershell(command):
    p = subprocess.run(["powershell", "-NoProfile", "-Command", command], capture_output=True, text=True, timeout=120, env=_env())
    assert p.returncode == 0, p.stderr


def test_real_monitor_from_start_to_verdict(tmp_path, monkeypatch):
    job = bare_job(tmp_path, "live")
    sample = job.input_dir / "sample.bat"
    sample.parent.mkdir(parents=True, exist_ok=True)
    sample.write_text(SAMPLE.replace("\n", "\r\n"), encoding="ascii")
    _powershell("$c = New-SelfSignedCertificate -Subject 'CN=SafeBox Test Root' -CertStoreLocation Cert:\\CurrentUser\\My; "
                f"Export-Certificate -Cert $c -FilePath '{job.input_dir / 'root.cer'}'")
    # GitHub's machine has a web server on port 80, a sandbox does not
    _powershell("netstat -ano | Select-String ':80 '; Stop-Service W3SVC, WAS -Force -ErrorAction SilentlyContinue; 'web server stopped'")
    # The sandbox takes the language of the PC it runs on; on a Turkish one "I".ToLower() is not "i"
    _powershell("Set-Culture tr-TR")
    empty = tmp_path / "pf"
    empty.mkdir()
    job.state["options"].update({"network": False, "fake_net": True, "simulate_user": False, "sandbox_backend": "wsb"})
    monkeypatch.setitem(job.state["options"], "duration_min", 1)

    real_config = pipeline.sandbox_config
    roots = [p.name for p in Path("C:/").iterdir() if p.is_dir()]
    monkeypatch.setattr(pipeline, "sandbox_config", lambda *a: {**real_config(*a), "SkipRootDirs": roots})
    run = {}

    def launch(wsb):
        env = {k: v for k, v in _env().items() if k.lower() not in ("programfiles", "programfiles(x86)")}
        env["ProgramFiles"] = str(empty)
        env["ProgramFiles(x86)"] = str(empty)
        run["p"] = subprocess.Popen(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(job.tools_dir / "Inside-Sandbox.ps1"),
             "-InputDir", str(job.input_dir), "-ToolsDir", str(job.tools_dir), "-OutputDir", str(job.output_dir),
             "-WorkPath", str(tmp_path / "work")], env=env, stdout=open(tmp_path / "out.txt", "wb"), stderr=subprocess.STDOUT)
        return "sid"

    def stop(sid=None):
        if run.get("p"):
            run["p"].kill()
    monkeypatch.setattr(sbm, "windows_sandbox_available", lambda: True)
    monkeypatch.setattr(sbm, "launch_sandbox", launch)
    monkeypatch.setattr(sbm, "stop_sandbox", stop)
    monkeypatch.setattr(sbm, "sandbox_state", lambda: bool(run.get("p")) and run["p"].poll() is None)
    try:
        pipeline.stage_sandbox(job)
    finally:
        stop()
        _powershell("Set-Culture en-US")
        subprocess.run(CLEANUP.replace("\n", " "), shell=True, capture_output=True, timeout=120)
    log = (job.output_dir / "timeline.log").read_text(encoding="utf-8", errors="replace")
    print(log)
    out = (tmp_path / "out.txt").read_text(encoding="utf-8", errors="replace")
    print("\n".join(x for x in out.splitlines() if x not in log)[-6000:])
    print("\n".join(x["msg"] for x in job.state["log"]))
    assert "FullyQualifiedErrorId" not in out                   # an error the monitor did not handle
    b = job.state["behavior"]
    assert b and not b.get("Partial")
    assert job.state["sandbox"]["result_seal"] == "ok"
    hidden = "\n".join(b["Persistence"]["Hidden"])
    print(hidden)
    for part in ("AUTORUN | HKCU\\SOFTWARE\\Microsoft\\Command Processor :: AutoRun = rem sbx", "ProxyServer = 203.0.113.9:8080",
                 "USER | sbxtest (disabled=False)", "CN=SafeBox Test Root"):
        assert part in hidden, part
    assert "SafeBox FakeNet" not in hidden                      # its own certificate is not the sample's doing
    print(b["AutostartFiles"], b["Files"]["NewExecutables"], b["FakeNetRequests"], job.state.get("dropped_files"), sep="\n")
    ran = {p["Name"].lower(): p.get("CommandLine") or "" for p in b["Processes"] if p.get("InTree")}
    assert "SbxTestSvc" in ran["sc.exe"] and "csc.exe" not in ran                                     # short-lived ones get their command from the audit log
    assert any(x["Name"] == "SbxTestSvc" and x["Path"].lower().endswith("tool.exe") for x in b["AutostartFiles"])
    new = [x.lower() for x in b["Files"]["NewExecutables"]]
    assert "c:\\sbx_new_dir\\tool.exe" in new and any(x.endswith("\\downloads\\dropped_script.bat") for x in new)
    assert any(x.startswith("HTTPS GET /a?b=1") and "fake.example.test" in x for x in b["FakeNetRequests"])
    assert "FakeNet web answers: http=True https=True" in log
    assert any(x.startswith("HTTP GET /c") and "plain.example.test" in x for x in b["FakeNetRequests"])
    assert "dropped_script.bat" in str(job.state.get("dropped_files"))                                # the signed tool.exe is not copied out
    pipeline.compute_verdict(job)
    red = "\n".join(job.state["verdict"]["red"])
    print(red, "\n".join(job.state["verdict"]["notes"]), sep="\n--\n")
    for part in ("1 yeni servis kuruldu", "kullanıcı hesabı", "kök sertifika", "az bilinen bir başlatma noktası", "vekil sunucuya"):
        assert part in red, part
    for part in ("izleyici yazmamış", "uzaktan erişim programı"):
        assert part not in red, part
