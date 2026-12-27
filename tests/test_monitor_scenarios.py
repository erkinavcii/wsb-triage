"""Whole analyses with the real monitor for the cases a user meets most: the demo package, a big signed installer, a web
page, a PDF and a setup window that draws its own buttons. Like test_monitor_live.py this changes the machine it runs on,
so it runs only in the CI job made for it, on GitHub's throw-away Windows machine (Windows Sandbox does not start there)."""
import os
import re
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path

import pytest

import app
import pipeline
import sandbox_manager as sbm

pytestmark = pytest.mark.skipif(
    os.name != "nt" or os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("SAFEBOX_LIVE_MONITOR") != "1",
    reason="changes the machine: only in the CI job made for it, on GitHub's throw-away Windows machine")

WORK = Path(r"C:\SandboxWork")            # the monitor's own folder, as in the sandbox
CHROME_MSI = "https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi"


def _env():
    """GitHub starts steps from PowerShell 7, whose module folder keeps Windows PowerShell from loading its own modules."""
    return {k: v for k, v in os.environ.items() if k.lower() != "psmodulepath"}


def _powershell(command, timeout=300):
    p = subprocess.run(["powershell", "-NoProfile", "-Command", command], capture_output=True, text=True, timeout=timeout,
                       env=_env(), errors="replace")
    print(p.stdout[-3000:], p.stderr[-2000:])
    return p


@pytest.fixture
def analyse(tmp_path, monkeypatch):
    """Runs a whole analysis; the monitor starts on this machine where a Windows Sandbox would open."""
    run = {}
    shutil.rmtree(WORK, ignore_errors=True)
    real_config = pipeline.sandbox_config
    roots = [p.name for p in Path("C:/").iterdir() if p.is_dir()]
    monkeypatch.setattr(pipeline, "sandbox_config", lambda *a: {**real_config(*a), "SkipRootDirs": roots})

    def launch(wsb):
        job = pipeline.JOBS[Path(wsb).parent.name]
        with open(tmp_path / "out.txt", "wb") as f:
            run["p"] = subprocess.Popen(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(job.tools_dir / "Inside-Sandbox.ps1"),
                 "-InputDir", str(job.input_dir), "-ToolsDir", str(job.tools_dir), "-OutputDir", str(job.output_dir),
                 "-WorkPath", str(WORK)], env=_env(), stdout=f, stderr=subprocess.STDOUT)
        return "sid"

    def stop(sid=None):
        if run.get("p"):
            run["p"].kill()
    monkeypatch.setattr(sbm, "windows_sandbox_available", lambda: True)
    monkeypatch.setattr(sbm, "launch_sandbox", launch)
    monkeypatch.setattr(sbm, "stop_sandbox", stop)
    monkeypatch.setattr(sbm, "sandbox_state", lambda: bool(run.get("p")) and run["p"].poll() is None)

    def _run(sample, minutes=1, **opts):
        opts = {"duration_min": minutes, "run_sandbox": True, "network": True, **opts}
        job = pipeline.create_job(str(sample), opts)
        try:
            end = time.time() + 900 + 60 * minutes
            while job.state["status"] == "running" and time.time() < end:
                time.sleep(1)
        finally:
            stop()
        log = (job.output_dir / "timeline.log").read_text(encoding="utf-8", errors="replace")
        out = (tmp_path / "out.txt").read_text(encoding="utf-8", errors="replace")
        print("\n".join(x for x in log.splitlines() if "CONNECTION" not in x and ("PROCESS" not in x or "[sample]" in x)))
        print("\n".join(x for x in out.splitlines() if x not in log)[-4000:])
        print("\n".join(x["msg"] for x in job.state["log"]))
        v = job.state["verdict"]
        print("LEVEL", v["level"], "\nRED", "\n".join(v["red"]), "\nNOTES", "\n".join(v["notes"]), sep="\n")
        print("HIDDEN", ((job.state["behavior"] or {}).get("Persistence") or {}).get("Hidden"))
        assert job.state["status"] == "done"
        assert "FullyQualifiedErrorId" not in out                   # an error the monitor did not handle
        assert job.state["behavior"] and not job.state["behavior"].get("Partial")
        assert job.state["sandbox"]["result_seal"] == "ok"
        assert "izleyici yazmamış" not in "\n".join(v["red"])
        return job, log
    yield _run
    stop()
    subprocess.run("taskkill /f /im msedge.exe & taskkill /f /im sbx_setup.exe", shell=True, capture_output=True, timeout=60)


def test_demo_package_finishes(analyse, tmp_path, monkeypatch):
    monkeypatch.setattr(app, "BASE_DIR", tmp_path)
    demo = app.make_demo()
    job, log = analyse(demo["path"], target=demo["target"])
    assert "Sample started" in log
    assert "PING.EXE" in [p["Name"].upper() for p in job.state["behavior"]["Processes"] if p.get("InTree")]


HTML = """<!doctype html><title>SBX page</title><h1>SafeBox test page</h1><script>
const a = document.createElement('a');
a.href = URL.createObjectURL(new Blob(['rem harmless page file'], {type: 'application/octet-stream'}));
a.download = 'page_drop.bat'; document.body.append(a); setTimeout(() => a.click(), 3000);
</script>"""


def test_web_page_opens_in_edge(analyse, tmp_path):
    page = tmp_path / "fatura.html"
    page.write_text(HTML, encoding="utf-8")
    job, log = analyse(page)
    assert "SBX page" in log                                       # the window title: the page was rendered
    assert any(f["name"] == "page_drop.bat" for f in job.state.get("downloads") or []), job.state.get("downloads")


def _pdf(text):
    stream = f"BT /F1 24 Tf 72 700 Td ({text}) Tj ET".encode()
    objs = [b"<</Type/Catalog/Pages 2 0 R>>", b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
            b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>",
            b"<</Length %d>>stream\n%s\nendstream" % (len(stream), stream),
            b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>"]
    out, at = b"%PDF-1.4\n", []
    for i, o in enumerate(objs, 1):
        at.append(len(out))
        out += b"%d 0 obj%s\nendobj\n" % (i, o)
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1) + b"".join(b"%010d 00000 n \n" % a for a in at)
    return out + b"trailer<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF" % (len(objs) + 1, xref)


def test_pdf_opens_in_edge(analyse, tmp_path):
    pdf = tmp_path / "fatura.pdf"
    pdf.write_bytes(_pdf("SafeBox test document"))
    job, log = analyse(pdf)
    assert re.search(r"\d+:fatura\.pdf - [^|]*\*", log)              # a window of the sample with the document's name ...
    assert re.search(r"fatura\.pdf - .*\[.*Contents", log)          # ... and the buttons of Edge's PDF viewer


# A setup window like Adobe's: one picture, no Windows buttons. Every page also holds a sentence with the button's word.
SETUP = r"""
using System; using System.Drawing; using System.IO; using System.Windows.Forms;
class P : Form {
    int step = 0; string[] t = { "Next", "Install", "Finish" }; Rectangle b = new Rectangle(470, 330, 130, 40);
    P() { Text = "Sbx Setup"; ClientSize = new Size(640, 400); FormBorderStyle = FormBorderStyle.None; StartPosition = FormStartPosition.CenterScreen; DoubleBuffered = true; }
    protected override void OnPaint(PaintEventArgs e) {
        var g = e.Graphics; g.Clear(Color.White);
        using (var h = new Font("Segoe UI", 18)) g.DrawString("Sbx Setup, page " + (step + 1), h, Brushes.Black, 30, 30);
        using (var f = new Font("Segoe UI", 11)) g.DrawString("Click " + t[step] + " to continue with the setup.", f, Brushes.Black, 32, 90);
        g.FillRectangle(new SolidBrush(Color.FromArgb(20, 115, 230)), b);
        using (var f = new Font("Segoe UI", 12, FontStyle.Bold)) {
            var sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
            g.DrawString(t[step], f, Brushes.White, b, sf);
        }
    }
    protected override void OnMouseDown(MouseEventArgs e) {
        string d = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
        if (!b.Contains(e.Location)) { File.AppendAllText(Path.Combine(d, "sbx_missed.txt"), t[step] + " " + e.Location + "\r\n"); return; }
        if (++step < t.Length) { Invalidate(); return; }
        File.WriteAllText(Path.Combine(d, "sbx_setup_done.bat"), "rem harmless");
        Close();
    }
    [STAThread] static void Main() { Application.Run(new P()); }
}
"""


def test_self_drawn_setup_is_clicked_through(analyse, tmp_path):
    src = tmp_path / "setup.cs"
    src.write_text(SETUP, encoding="utf-8")
    exe = tmp_path / "sbx_setup.exe"
    p = subprocess.run([r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe", "/nologo", "/target:winexe", f"/out:{exe}", str(src)],
                       capture_output=True, text=True, timeout=120)
    assert exe.is_file(), p.stdout
    done = Path.home() / "Downloads" / "sbx_setup_done.bat"
    missed = Path.home() / "Downloads" / "sbx_missed.txt"
    job, log = analyse(exe, minutes=4)
    print("MISSED", missed.read_text() if missed.exists() else "none")
    assert log.count("AUTO-CLICK by OCR") >= 3
    assert done.is_file()


REMOVE_CHROME = r"""
$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
foreach ($p in @(Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq 'Google Chrome' })) {
    "uninstall: $($p.PSChildName) $($p.UninstallString)"
    if ($p.PSChildName -like '{*') { Start-Process msiexec.exe -ArgumentList "/x $($p.PSChildName) /qn /norestart" -Wait }
}
Get-ChildItem 'C:\Program Files (x86)\Google\GoogleUpdater\*\updater.exe' -ErrorAction SilentlyContinue | ForEach-Object { Start-Process $_.FullName -ArgumentList '--uninstall --system' -Wait }
Get-Process updater -ErrorAction SilentlyContinue | Stop-Process -Force
foreach ($s in @(Get-CimInstance Win32_Service | Where-Object { $_.PathName -like '*\Google\*' })) { "service: $($s.Name)"; Stop-Service $s.Name -Force -ErrorAction SilentlyContinue; & sc.exe delete $s.Name }
Remove-Item 'C:\Program Files\Google', 'C:\Program Files (x86)\Google' -Recurse -Force -ErrorAction SilentlyContinue
"left: $(@(Get-CimInstance Win32_Service | Where-Object { $_.PathName -like '*\Google\*' }).Count)"
"""


def test_signed_installer_with_services_is_not_red_for_them(analyse, tmp_path):
    msi = tmp_path / "googlechromestandaloneenterprise64.msi"
    try:
        urllib.request.urlretrieve(CHROME_MSI, msi)
    except OSError as e:
        pytest.skip(f"Chrome could not be downloaded: {e}")
    _powershell(REMOVE_CHROME)
    job, log = analyse(msi, minutes=3)
    v, b = job.state["verdict"], job.state["behavior"]
    print(b["AutostartFiles"])
    assert Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe").is_file()
    assert any("google" in x["Name"].lower() and x["SigStatus"] == "Valid" for x in b["AutostartFiles"] if x["Kind"] == "service")
    assert "yeni servis kuruldu" not in "\n".join(v["red"])
    assert "imzalı program kendi servisini ekledi" in "\n".join(v["notes"])
