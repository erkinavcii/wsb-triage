"""Link analysis: a URL is opened in Edge inside the sandbox; downloads are analyzed statically, never run."""
import pytest

import pipeline
from conftest import bare_job, wait_job


@pytest.mark.parametrize("text,ok", [
    ("https://example.com/a?b=1", True), ("HTTP://Example.com", True), (r"C:\x\y.exe", None),
    ("ftp://x.com", False), ("javascript://x.com", False), ("https://user:pw@x.com/", False),
    ('https://x.com/"a', False), ("https://x.com/a b", False), ("https://x.com/a\b", False), ("https://", False),
])
def test_parse_url_sample(text, ok):
    if ok is False:
        with pytest.raises(pipeline.PipelineError):
            pipeline.parse_url_sample(text)
    elif ok is None:
        assert pipeline.parse_url_sample(text) is None
    else:
        assert pipeline.parse_url_sample(text) == text


def test_vt_url_id_matches_virustotal_docs():
    import vt_client
    assert vt_client.url_id("http://example.com/") == "aHR0cDovL2V4YW1wbGUuY29tLw"


def test_url_job_skips_file_stages_and_forces_safe_options(tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setattr(pipeline, "stage_sandbox", lambda j: seen.setdefault("opts", dict(j.state["options"])) and j.stage("sandbox", "done", "ok"))
    job = pipeline.create_job("https://example.com/landing", {"network": False, "simulate_user": True, "notify": False})
    wait_job(job, 30)
    st = job.state
    assert st["mode"] == "url" and st["sample"] == "https://example.com/landing" and st["status"] == "done"
    assert all(st["stages"][k]["status"] == "skipped" for k in ("extract", "inventory", "static"))
    o = seen["opts"]
    assert o["url"] == "https://example.com/landing" and o["network"] is True and o["decrypt_https"] is True
    assert o["simulate_user"] is False
    assert job.id.split("_", 1)[1] == "example.com"


def test_downloads_are_decoded_analyzed_and_not_left_in_output(tmp_path, monkeypatch):
    job = bare_job(tmp_path)
    out = job.output_dir
    d = out / pipeline.DOWNLOADS_DIR
    d.mkdir(parents=True)
    key = pipeline.MEMDUMP_KEY
    data = b"@echo off\r\npowershell -w hidden -enc SQBFAFgA\r\n"
    (d / "00_invoice.bat.xdl").write_bytes(bytes(b ^ key[i % len(key)] for i, b in enumerate(data)))
    (d / "..bad.xdl").write_bytes(b"x")
    monkeypatch.setattr(pipeline, "check_signatures", lambda case_dir, paths: ({}, 0))
    got = pipeline._collect_downloads(job, out)
    assert [p.name for p in got] == ["00_invoice.bat"] and got[0].read_bytes() == data
    assert not d.exists()
    pipeline._analyze_downloads(job, got)
    assert job.state["downloads"][0]["name"] == "invoice.bat" and len(job.state["downloads"][0]["sha256"]) == 64
    assert any(s["rel"] == "[indirilen] invoice.bat" for s in job.state["static"])


def _url_job(tmp_path, beh, **state):
    job = bare_job(tmp_path)
    job.state["mode"] = "url"
    job.state["sample"] = "https://start.example/x"
    job.state.update(state)
    job.state["behavior"] = pipeline.sanitize_sandbox_json(beh)
    return job


def test_url_verdict_ignores_edge_footprint_and_flags_what_edge_should_not_do(tmp_path):
    edge = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
    beh = {"Target": "https://start.example/x", "Url": "https://start.example/x",
           "Processes": [{"Name": "msedge.exe", "Pid": 1, "InTree": True, "Path": edge},
                         {"Name": "identity_helper.exe", "Pid": 2, "InTree": True, "Path": ""},
                         {"Name": "powershell.exe", "Pid": 3, "InTree": True, "Path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                          "CommandLine": "powershell -enc AAAA"}],
           "Persistence": {"RunKeys": [r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Run :: MicrosoftEdgeAutoLaunch_1 = msedge.exe"],
                           "Tasks": [r"\MicrosoftEdgeUpdateTaskMachineCore | C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe"]},
           "Files": {"NewExecutables": [r"C:\SandboxWork\edge-profile\Default\Extensions\x.js",
                                        r"C:\Users\WDAGUtilityAccount\AppData\Local\Temp\dropper.exe"]}}
    job = _url_job(tmp_path, beh, url_vt={"malicious": 7, "suspicious": 1, "flagged": [{"engine": "E", "result": "phishing"}]},
                   downloads=[{"name": "invoice.zip", "size": 10, "sha256": "a" * 64}, {"name": "x.exe", "size": 5, "missing": True}])
    job.state["behavior"]["Https"] = {"Requested": True, "Status": "done", "flows": [
        {"host": "start.example", "status": 302}, {"host": "hop.example", "status": 301}, {"host": "final.example", "status": 200}],
        "tls_failed": []}
    pipeline.compute_verdict(job)
    v = job.state["verdict"]
    red, notes = " ".join(v["red"]), " ".join(v["notes"])
    assert "7 motor tarafından zararlı/oltalama" in red and "phishing" in red
    assert "beklenmeyen bir program başlattı" in red and "powershell.exe" in red and "identity_helper" not in red
    assert "kayboldu" in red and "x.exe" in red
    assert "start.example → hop.example" in notes and "invoice.zip" in notes
    assert "otomatik başlatma" not in notes and "zamanlanmış görev" not in notes
    assert "1 yeni çalıştırılabilir dosya" in notes                   # dropper.exe yes, Edge profile file no
    assert "çalıştırılacak dosya bulunamadı" not in notes and "Kurulum başlamamış" not in notes


def test_run_download_option_reaches_the_monitor_only_in_link_mode(tmp_path):
    job = bare_job(tmp_path)
    cfg = pipeline.sandbox_config(job, 600, False)
    assert cfg["RunDownload"] is False and cfg["SimulateUser"] is True and cfg["Url"] == ""
    job.state["options"]["run_download"] = True                    # ignored for a file sample
    assert pipeline.sandbox_config(job, 600, False)["RunDownload"] is False
    job.state["mode"] = "url"
    job.state["options"].update({"url": "https://x.example/a.exe", "simulate_user": False, "run_download": False})
    cfg = pipeline.sandbox_config(job, 600, True)
    assert cfg["RunDownload"] is False and cfg["SimulateUser"] is False         # no clicking on web pages
    job.state["options"]["run_download"] = True
    cfg = pipeline.sandbox_config(job, 600, True)
    assert cfg["RunDownload"] is True and cfg["SimulateUser"] is True and cfg["Url"] == "https://x.example/a.exe"
    assert "run_download" in pipeline._SANDBOX_OVERRIDE_KEYS


def test_downloaded_program_run_on_request_is_judged_as_the_sample(tmp_path):
    """The file SafeBox ran (FromDownload) is not "the browser started a program"; what it does is scored normally."""
    edge = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
    beh = {"Target": "", "Url": "https://dl.example/setup.exe",
           "Processes": [{"Name": "msedge.exe", "Pid": 1, "InTree": True, "Path": edge},
                         {"Name": "setup.exe", "Pid": 5, "Ppid": 900, "InTree": True, "FromDownload": True,
                          "Path": r"C:\Users\WDAGUtilityAccount\Downloads\setup.exe"},
                         {"Name": "cmd.exe", "Pid": 6, "Ppid": 5, "InTree": True, "FromDownload": True,
                          "CommandLine": "cmd /c schtasks /create /tn upd /tr x.exe"}],
           "Persistence": {"Services": ["UpdSvc | C:\\ProgramData\\upd\\svc.exe"]},
           "DownloadRun": {"Name": "setup.exe", "Pid": 5, "Started": "10:01:02", "Command": '"C:\\...\\setup.exe"'}}
    job = _url_job(tmp_path, beh, options={**pipeline.DEFAULT_OPTIONS, "run_download": True},
                   downloads=[{"name": "setup.exe", "size": 10, "sha256": "a" * 64}])
    pipeline.compute_verdict(job)
    v = job.state["verdict"]
    red, notes = " ".join(v["red"]), " ".join(v["notes"])
    assert "beklenmeyen bir program başlattı" not in red
    assert "1 yeni servis kuruldu" in red                           # the download's own behaviour counts
    assert "İndirilen dosya sandbox'ta çalıştırıldı: 'setup.exe'" in notes and "2 işlem başlattı" in notes
    assert "'setup.exe' sandbox'ta çalıştırıldı, hepsi ana bilgisayarda" in notes
    tree = pipeline._proc_tree_lines([p for p in job.state["behavior"]["Processes"] if p.get("InTree")])
    assert any(line.startswith("  - cmd.exe") for line in tree)


def test_run_download_requested_but_nothing_runnable(tmp_path):
    beh = {"Target": "", "Url": "https://dl.example/docs.zip", "Processes": [], "DownloadSkipped": ["docs.zip"]}
    job = _url_job(tmp_path, beh, options={**pipeline.DEFAULT_OPTIONS, "run_download": True})
    pipeline.compute_verdict(job)
    assert any("çalıştırılamayan türde indirildi: docs.zip" in n for n in job.state["verdict"]["notes"])
    beh["DownloadRun"] = {"Name": "x.exe", "Pid": 0, "Error": "Access denied"}
    job = _url_job(tmp_path, beh, options={**pipeline.DEFAULT_OPTIONS, "run_download": True})
    pipeline.compute_verdict(job)
    assert any("İndirilen dosya çalıştırılamadı: 'x.exe' (Access denied)" in n for n in job.state["verdict"]["notes"])


def test_download_run_record_from_the_sandbox_is_sanitized():
    clean = pipeline.sanitize_sandbox_json({"DownloadRun": {"Name": ["<x>"], "Pid": "7", "Command": "a" * 900}, "DownloadSkipped": "x"})
    assert clean["DownloadRun"] == {"Name": "['<x>']", "Started": "", "Command": "a" * 400, "Error": "", "Pid": 0}
    assert clean["DownloadSkipped"] == []
    assert pipeline.sanitize_sandbox_json({"DownloadRun": "oops"})["DownloadRun"] is None


def test_monitor_runs_the_download_only_on_request():
    from pathlib import Path
    ps = (Path(pipeline.__file__).parent / "sandbox" / "Inside-Sandbox.ps1").read_text(encoding="ascii")
    assert "function Start-Download" in ps and "if (-not $RunDownload -or $script:DlRun -or $TestMode) { return }" in ps
    assert "Unblock-File" in ps and "FromDownload = [bool]$fromDl" in ps
    assert "$clickScope = if ($cfg.PSObject.Properties['Url'] -and $cfg.Url) { $DownloadPids } else { $TreePids }" in ps
    loop = ps[ps.index("while ((Get-Date) -lt $end)"):]
    assert loop.index("Update-Watch $watchStart") < loop.index("Start-Download")


@pytest.mark.skipif(not __import__("conftest").WINDOWS, reason="needs Windows PowerShell")
def test_monitor_matching_ignores_the_system_language(tmp_path):
    """On Turkish Windows "I" lower-cases to a dotless i: 'Install' -match '(?i)install' is False. The monitor's own
    matcher must click "Install" and flag Invoke-Expression / IEX / Invoke-WebRequest whatever the language."""
    import subprocess
    from pathlib import Path
    mon = Path(pipeline.__file__).parent / "sandbox" / "Inside-Sandbox.ps1"
    script = r"""
$ast = [System.Management.Automation.Language.Parser]::ParseFile('%s', [ref]$null, [ref]$null)
$fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-Rx' }, $true)
. ([ScriptBlock]::Create($fn.Extent.Text))
foreach ($v in 'AutoClickBtnRx', 'AutoSkipBtnRx', 'SuspiciousCmdRx') {
    $a = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq ('$' + $v) }, $true)
    Set-Variable -Name $v -Value ([string]$a.Right.Extent.Text.Trim("'"))
}
[Threading.Thread]::CurrentThread.CurrentCulture = 'tr-TR'
$naive = 'Install' -match $AutoClickBtnRx
'naive=' + $naive
'install=' + (Test-Rx 'Install' $AutoClickBtnRx) + ' iagree=' + (Test-Rx 'I Agree' $AutoClickBtnRx) + ' ileri=' + (Test-Rx 'Ileri >' $AutoClickBtnRx)
'cancel=' + (Test-Rx 'Cancel' $AutoSkipBtnRx) + ' install_not_skip=' + (Test-Rx 'Install' $AutoSkipBtnRx)
$i1 = 'run ' + 'I' + 'EX' + ' $x'
$i2 = 'I' + 'nvoke-' + 'WebRequest' + ' a'
'iex=' + (Test-Rx $i1 $SuspiciousCmdRx) + ' iwr=' + (Test-Rx $i2 $SuspiciousCmdRx) + ' plain=' + (Test-Rx 'notepad.exe C:\Info.txt' $SuspiciousCmdRx)
""" % str(mon).replace("'", "''")
    # A script file, not -Command: a long command line with ScriptBlock::Create was intermittently refused to start
    # ("access denied") by the host's antivirus.
    ps1 = tmp_path / "match_test.ps1"
    ps1.write_text(script, encoding="ascii")
    out = subprocess.run(pipeline._windows_powershell() + ["-ExecutionPolicy", "Bypass", "-File", str(ps1)],
                         env=pipeline._windows_powershell_env(), capture_output=True, text=True, timeout=120).stdout
    got = dict(kv.split("=") for line in out.split() for kv in [line] if "=" in kv)
    assert got["install"] == "True" and got["iagree"] == "True" and got["ileri"] == "True", out
    assert got["cancel"] == "True" and got["install_not_skip"] == "False", out
    assert got["iex"] == "True" and got["iwr"] == "True" and got["plain"] == "False", out


@pytest.mark.skipif(not __import__("conftest").WINDOWS, reason="needs Windows PowerShell")
def test_monitor_runs_with_invariant_culture(tmp_path):
    """The rest of the monitor (-like, -replace, .ToLower(): 'PING.EXE'.ToLower() is 'p<dotless i>ng.exe' on Turkish
    Windows) is fixed by one culture line at the top, before any function, and again in the FakeNet threads."""
    import subprocess
    from pathlib import Path
    mon = Path(pipeline.__file__).parent / "sandbox" / "Inside-Sandbox.ps1"
    text = mon.read_text(encoding="ascii")
    line = "[System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::InvariantCulture"
    assert text.index(line) < text.index("\nfunction ") and text.count(line) == 3
    for worker in ("$dnsScript = {", "$httpScript = {"):
        body = text[text.index(worker):]
        assert body.index(line) < body.index("try {"), worker
    script = r"""
[Threading.Thread]::CurrentThread.CurrentCulture = 'tr-TR'
'before=' + ('PING.EXE'.ToLower() -eq 'ping.exe')
%s
'lower=' + ('PING.EXE'.ToLower() -eq 'ping.exe') + ' msi=' + ('.MSI'.ToLower() -eq '.msi')
'like=' + ('C:\WINDOWS\System32\x.dll' -like '*\windows\*') + ' replace=' + (('INSTALL' -replace 'install', 'x') -eq 'x')
""" % line
    ps1 = tmp_path / "culture_test.ps1"
    ps1.write_text(script, encoding="ascii")
    out = subprocess.run(pipeline._windows_powershell() + ["-ExecutionPolicy", "Bypass", "-File", str(ps1)],
                         env=pipeline._windows_powershell_env(), capture_output=True, text=True, timeout=120).stdout
    got = dict(kv.split("=") for kv in out.split() if "=" in kv)
    assert got["before"] == "False", out                       # the bug is real under tr-TR
    assert got["lower"] == got["msi"] == got["like"] == got["replace"] == "True", out


def test_monitor_opens_links_in_edge_and_saves_downloads():
    from pathlib import Path
    ps = (Path(pipeline.__file__).parent / "sandbox" / "Inside-Sandbox.ps1").read_text(encoding="utf-8")
    assert "function Save-Downloads" in ps and "--user-data-dir=" in ps and "HideFirstRunExperience" in ps
    assert "Downloads       = @($downloads)" in ps and "Url             = [string]$cfg.Url" in ps


def test_link_run_false_positives_seen_live_are_notes_or_gone(tmp_path):
    """Official 7-Zip installer opened as a link: was red/10 before these fixes."""
    beh = {"Target": "https://www.7-zip.org/a/7z2409-x64.exe", "Url": "https://www.7-zip.org/a/7z2409-x64.exe",
           "Processes": [{"Name": "msedge.exe", "Pid": 1, "InTree": True}],
           "HoneyfileAlerts": [r"ACCESSED (infostealer read by msedge.exe pid=8368): C:\Users\x\AppData\Local\Google\Chrome\User Data\Local State"],
           "MemoryFindings": ["[msedge.exe:8536] NtUnmapViewOfSection", "[msedge.exe:8536] https://perfetto.dev/docs/x"]}
    job = _url_job(tmp_path, beh, url_vt={"malicious": 1, "suspicious": 0}, status="done")
    job.state["vt"] = [{"rel": "[indirilen] 7z.exe", "sha256": "a" * 64, "status": "VT'de kayıtlı",
                        "result": {"stats": {"malicious": 1}, "suggested_threat_label": "trojan", "flagged_engines": []}}]
    job.state["behavior"]["MemoryYara"] = [
        {"proc": "msedge.exe", "pid": i, "rule": "SafeBox_Office_Macro_Dropper", "severity": "high", "description": "x"} for i in (1, 2, 3)]
    job.state["behavior"]["Https"] = {"Requested": True, "Status": "done", "tls_failed": ["www.7-zip.org", "arc.msn.com"], "flows": [
        {"host": "www.7-zip.org", "status": 302, "method": "GET"},
        {"host": "www.googleapis.com", "status": 200, "method": "POST", "req_bytes": 119, "url": "https://www.googleapis.com/chromewebstore/v1.1/items/verify"}]}
    pipeline.compute_verdict(job)
    v = job.state["verdict"]
    notes = " ".join(v["notes"])
    assert v["red"] == [] and v["level"] == "yellow" and v["score"] <= 4
    assert "1 motor tarafından işaretlendi (düşük" in notes and "Tarayıcının kendisi yem dosya okudu" in notes
    assert "Office_Macro" not in notes and "perfetto" not in notes and "chromewebstore" not in notes
    assert "arc.msn.com" in notes and "www.7-zip.org" not in notes.split("çözülemedi")[1].split(".")[0]


def _page_job(tmp_path, beh, **state):
    job = bare_job(tmp_path)
    job.state.update(state)
    job.state["behavior"] = pipeline.sanitize_sandbox_json(beh)
    pipeline.compute_verdict(job)
    v = job.state["verdict"]
    return " ".join(v["red"]), " ".join(v["notes"])


def test_page_file_opened_in_edge(tmp_path):
    """An .html/.svg/.pdf sample is opened in Edge: Edge's own traces are not findings, a file it saves is one."""
    edge = {"Name": "msedge.exe", "Pid": 1, "InTree": True, "Path": r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"}
    quiet = {"Target": "fatura.html", "Processes": [edge],
             "Persistence": {"Tasks": [r"\MicrosoftEdgeUpdateTaskMachineCore | C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe"]},
             "HoneyfileAlerts": [r"ACCESSED (infostealer read by msedge.exe pid=1): C:\Users\x\AppData\Local\Google\Chrome\User Data\Local State"]}
    red, notes = _page_job(tmp_path / "a", quiet)
    assert red == "" and "zamanlanmış görev" not in notes and "Tarayıcının kendisi yem dosya okudu" in notes
    red, _ = _page_job(tmp_path / "b", quiet, downloads=[{"name": "fatura.zip", "size": 9, "sha256": "a" * 64}])
    assert "bilgisayara dosya indirdi" in red and "fatura.zip" in red
    red, _ = _page_job(tmp_path / "c", {**quiet, "Processes": [edge, {"Name": "cmd.exe", "Pid": 2, "InTree": True, "Path": r"C:\Windows\System32\cmd.exe"}]})
    assert "beklenmeyen bir program başlattı" in red
    # the same traces from a program are findings
    red, _ = _page_job(tmp_path / "d", {**quiet, "Target": "fatura.exe"})
    assert "Yem dosyalara" in red


def test_pages_and_shortcuts_are_offered_after_programs(tmp_path):
    from pathlib import Path
    import re
    job = bare_job(tmp_path)
    job.input_dir.mkdir(parents=True, exist_ok=True)
    for name in ("oku.html", "x.dll", "belge.pdf", "panel.cpl", "setup.exe"):
        (job.input_dir / name).write_bytes(b"x")
    got = pipeline.list_runnable_targets(job)
    assert got[:2] == ["setup.exe", "x.dll"] and set(got[2:]) == {"oku.html", "belge.pdf", "panel.cpl"}
    # both sides know the same types, and the ones Edge opens are the ones the verdict treats as opened in Edge
    import verdict
    ps = (Path(pipeline.__file__).parent / "sandbox" / "Inside-Sandbox.ps1").read_text(encoding="utf-8")
    exts = {n: set(re.findall(r"'(\.\w+)'", re.search(rf"\${n} = @\((.*?)\)", ps).group(1))) for n in ("EdgeExts", "HelperExts", "RunnableExts")}
    assert exts["EdgeExts"] | exts["HelperExts"] == pipeline.OPENABLE_EXT
    assert exts["RunnableExts"] == pipeline.SANDBOX_RUNNABLE_EXT
    assert all(verdict._EDGE_TARGET_RX.search("a" + e) for e in exts["EdgeExts"])
    assert not any(verdict._EDGE_TARGET_RX.search("a" + e) for e in exts["HelperExts"] | exts["RunnableExts"])


def test_disc_image_is_still_opened_when_only_a_readme_is_next_to_it(tmp_path):
    job = bare_job(tmp_path)
    job.input_dir.mkdir(parents=True, exist_ok=True)
    (job.input_dir / "Urun.iso").write_bytes(b"x" * 100)
    (job.input_dir / "Beni oku.html").write_bytes(b"x")
    root = pipeline._image_root_for(job)
    root.mkdir(parents=True)
    (root / "setup.exe").write_bytes(b"MZ")
    assert pipeline.list_runnable_targets(job) == ["setup.exe"]
