"""What new services, listeners, autostart places, certificates, users and remote-access tools mean (behavior_checks.py)."""
from pathlib import Path

import behavior_checks as bc
import pipeline
from conftest import bare_job

ROOT = Path(__file__).resolve().parents[1]
MS = 'CN="Acme, Inc.", O=Acme, C=US'


def _svc(path, status="Valid", name="AcmeSvc", kind="service"):
    return {"Kind": kind, "Name": name, "Path": path, "SigStatus": status, "Signer": MS}


def _verdict(tmp_path, beh, sample="setup.exe"):
    job = bare_job(tmp_path / "j")
    job.state["sample"] = sample
    job.state["behavior"] = pipeline.sanitize_sandbox_json({"Target": sample, **beh})
    pipeline.compute_verdict(job)
    v = job.state["verdict"]
    return v, "\n".join(v["red"]), "\n".join(v["notes"])


def test_signed_program_with_its_own_service_is_a_note(tmp_path):
    svc = "AcmeSvc | Auto | \"C:\\Program Files\\Acme\\svc.exe\""
    v, red, notes = _verdict(tmp_path, {"Persistence": {"Services": [svc]},
                                        "AutostartFiles": [_svc(r"C:\Program Files\Acme\svc.exe")]})
    assert "servis" not in red and "AcmeSvc (Acme, Inc.)" in notes and v["level"] != "red"


def test_services_that_stay_red(tmp_path):
    svc = r"AcmeSvc | Auto | x"
    for i, (files, hidden) in enumerate([
        ([_svc(r"C:\Program Files\Acme\svc.exe", "NotSigned")], []),
        ([_svc(r"C:\ProgramData\Acme\svc.exe")], []),                         # not installed under Program Files
        ([_svc(r"C:\Program Files\Py\pythonw.exe")], []),                     # signed, but runs anything
        ([_svc(r"C:\Program Files\..\Users\Public\svc.exe")], []),
        ([_svc(r"C:\Program Files\Acme\svc.exe")], ["ROOTCERT | AABB = CN=Fake"]),   # its signature proves nothing
        ([], []),                                                             # an older record without signatures
    ]):
        _, red, _ = _verdict(tmp_path / str(i), {"Persistence": {"Services": [svc], "Hidden": hidden}, "AutostartFiles": files})
        assert "1 yeni servis kuruldu." in red, i


def test_startup_shortcut_of_a_signed_program():
    b = {"AutostartFiles": [_svc(r"C:\Program Files\Acme\a.exe", name="Acme.lnk", kind="startup")]}
    red, notes = bc.startup_findings(b, [r"C:\Users\u\Start\Acme.lnk", r"C:\Users\u\Start\evil.vbs"])
    assert red == ["Başlangıç klasörüne 1 dosya eklendi."] and "Acme.lnk" in notes[0]


def test_listener_only_for_the_machine_itself_is_a_note():
    red, notes = bc.listener_findings(["127.0.0.1:9000 | acme", "::1:9000 | acme", "0.0.0.0:4444 | x", ":::4444 | x"])
    assert "0.0.0.0:4444" in red[0] and ":::4444" in red[0] and "9000" not in red[0]
    assert notes and "127.0.0.1:9000" in notes[0] and "::1:9000" in notes[0]
    assert bc.listener_findings([]) == ([], [])


def test_remote_access_tool_inside_another_file(tmp_path):
    beh = {"Processes": [{"Pid": 5, "Name": "ScreenConnect.ClientService.exe", "InTree": True,
                          "Path": r"C:\Program Files (x86)\ScreenConnect Client\ScreenConnect.ClientService.exe"}]}
    _, red, _ = _verdict(tmp_path / "a", beh, "fatura.exe")
    assert "ScreenConnect" in red
    v, red, notes = _verdict(tmp_path / "b", beh, "ScreenConnect.ClientSetup.exe")
    assert "ScreenConnect" not in red and "uzaktan erişim programı (ScreenConnect" in notes
    # not started by the sample: not its doing
    beh["Processes"][0]["InTree"] = False
    assert "ScreenConnect" not in _verdict(tmp_path / "c", beh, "fatura.exe")[1]


def test_remote_tool_names_do_not_match_ordinary_programs():
    ordinary = ["C:\\Program Files\\Git\\bin\\git.exe", "C:\\Program Files\\Level Editor\\level.exe", "client.exe", "server.exe",
                "C:\\Program Files\\Adobe\\Adobe Sync\\CoreSync.exe", "superadmin.exe",
                "C:\\Users\\runneradmin\\Downloads\\x.exe", "C:\\Users\\AnyDesk\\x.exe"]
    assert bc.remote_tools({"Files": {"NewExecutables": ordinary}}, ["setup.exe"]) == ([], [])
    for real in ("C:\\Program Files (x86)\\Radmin Viewer 3\\Radmin.exe", "C:\\Users\\x\\AppData\\Local\\AnyDesk\\AnyDesk.exe"):
        assert len(bc.remote_tools({"Files": {"NewExecutables": [real]}}, ["setup.exe"])[0]) == 1


def test_hidden_places_red_and_note(tmp_path):
    hidden = [
        r"AUTORUN | HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows :: Load = C:\Users\Public\a.exe",
        r"HIJACK | HKCU\SOFTWARE\Classes\ms-settings\shell\open\command :: (default) = cmd.exe",
        r"SECURITY | HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System :: EnableLUA = 0",
        r"REMOTE | HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server :: fDenyTSConnections = 0",
        "USER | support (disabled=False)",
        "ROOTCERT | AABB = CN=Fake Root",
        r"EXTENSION | HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist :: 1 = abc;https://x/y",
        r"PROXY | HKCU\...\Internet Settings :: ProxyServer = 203.0.113.9:8080",
    ]
    v, red, notes = _verdict(tmp_path, {"Persistence": {"Hidden": hidden}})
    for text in ("az bilinen bir başlatma noktası", "(UAC) atlatmakta", "korumaları gevşetildi", "(RDP)", "kullanıcı hesabı",
                 "kök sertifika", "kaldırılamayan uzantı", "vekil sunucuya"):
        assert text in red, text
    ids = {a["id"] for a in v["attack"]}
    assert {"T1547", "T1548.002", "T1021.001", "T1136.001", "T1553.004", "T1176"} <= ids
    report = pipeline.sanitize_sandbox_json({"Persistence": {"Hidden": "x"}})
    assert report["Persistence"]["Hidden"] == []


def test_hidden_places_that_are_not_an_attack():
    b = {"Persistence": {"Hidden": [
        r"PROXY | HKCU\...\Internet Settings :: ProxyServer = http=127.0.0.1:7890;https=localhost:7890",
        r"PROXY | HKCU\...\Internet Settings :: ProxyEnable = 1",
        r"AUTORUN | HKCU\Control Panel\Desktop :: SCRNSAVE.EXE = C:\Windows\system32\Bubbles.scr",
        r"PRINT | HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\PDF Port :: Driver = pdfmon.dll",
        r"HIJACK | HKCU\SOFTWARE\Classes\txtfile\shell\open\command :: (default) = editor.exe %1",
        r"SECURITY | HKLM\SYSTEM\CurrentControlSet\Control\Lsa :: RunAsPPL = 1",                     # protection raised
        r"SECURITY | HKLM\SOFTWARE\Policies\Microsoft\Windows Defender :: DisableAntiSpyware = 0",
        r"REMOTE | HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server :: fDenyTSConnections = 1",
        "USER | svc (disabled=True)"]}}
    red, notes = bc.hidden_change_findings(b)
    assert red == [], red
    assert len(notes) == 5


def test_monitor_and_host_agree_on_the_change_kinds():
    """Every kind the monitor writes has a meaning on the host, and the new sections reach it."""
    import re
    ps = (ROOT / "sandbox" / "Inside-Sandbox.ps1").read_text(encoding="utf-8")
    kinds = set(re.findall(r'"([A-Z]+) \| \$', ps))
    assert kinds == {"AUTORUN", "EXTENSION", "HIJACK", "SECURITY", "REMOTE", "PROXY", "PRINT", "USER", "ROOTCERT"}
    for kind in kinds - {"SECURITY", "REMOTE", "PROXY"}:
        red, notes = bc.hidden_change_findings({"Persistence": {"Hidden": [f"{kind} | HKLM\\x :: a = b"]}})
        assert len(red) + len(notes) == 1, kind
    assert "AutostartFiles  =" in ps and "Hidden           =" in ps


def test_report_and_comparison_show_the_new_sections(tmp_path):
    base, target = bare_job(tmp_path / "a"), bare_job(tmp_path / "b")
    base.state["behavior"] = pipeline.sanitize_sandbox_json({"Target": "a.exe"})
    target.state["behavior"] = pipeline.sanitize_sandbox_json({"Target": "a.exe", "Persistence": {"Hidden": ["USER | x (disabled=False)"]},
                                                               "AutostartFiles": [_svc(r"C:\Program Files\Acme\svc.exe")]})
    for j in (base, target):
        pipeline.compute_verdict(j)
    pipeline.write_report(target)
    rep = (target.case_dir / "report.md").read_text(encoding="utf-8")
    assert "USER | x (disabled=False)" in rep and "AcmeSvc" in rep
    assert pipeline.compare_jobs(base, target)["behavior_diff"]["hidden_changes"] == ["USER | x (disabled=False)"]
