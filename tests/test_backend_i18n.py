"""English for backend texts: the catalog, the translation engine (Python and the panel's JavaScript copy) and the
endpoints that take lang=en. The backend keeps writing Turkish; English is display-only."""
import ast
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import backend_i18n as bi

ROOT = Path(__file__).resolve().parent.parent
CATALOG = ROOT / "static" / "i18n_backend_en.json"
PH = re.compile(r"\{(\d+)\}")


def _catalog():
    return json.loads(CATALOG.read_text(encoding="utf-8"))


def _placeholders(text):
    return sorted(PH.findall(text.replace("{{", "").replace("}}", "")))


def test_catalog_is_valid_and_placeholders_match():
    data = _catalog()
    seen = set()
    for e in data["entries"]:
        assert set(e) == {"tr", "en"}, e
        assert e["tr"] and e["en"], e
        assert e["tr"] not in seen, f"duplicate entry: {e['tr']!r}"
        seen.add(e["tr"])
        assert _placeholders(e["tr"]) == _placeholders(e["en"]), f"placeholders differ: {e}"
    assert len(data["entries"]) > 500
    assert not seen & set(data["internal"])


# --- every Turkish text the backend can show has an English entry ---------------------------------------------
TR_CH = re.compile(r"[çğıöşüÇĞİÖŞÜ]")
TR_WORDS = re.compile(
    r"\b(ve|bir|yok|için|değil|dosya|dosyası|analiz|kurulum|bitmedi|bulunamadı|hata|eksik|geçersiz|incele|örnek|"
    r"bağlantı|zararlı|sandbox'ta|kapalı|açık|var|olarak|sonra|önce|tamam|bekleniyor|başladı|bitti|alındı|"
    r"yüklenmedi|sorgulanmadı)\b", re.I)


def _template(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        out, n = [], 0
        for v in node.values:
            if isinstance(v, ast.Constant):
                out.append(v.value.replace("{", "{{").replace("}", "}}"))
            else:
                out.append("{%d}" % n)
                n += 1
        return "".join(out)
    return None


def _turkish_templates(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    skip = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.body \
                and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant):
            skip.add(id(n.body[0].value))  # docstrings
        if isinstance(n, ast.JoinedStr):
            for v in ast.walk(n):
                if v is not n:
                    skip.add(id(v))
    for n in ast.walk(tree):
        if id(n) in skip:
            continue
        t = _template(n)
        if t is not None and (TR_CH.search(t) or TR_WORDS.search(t)):
            yield n.lineno, t


def test_every_backend_text_has_an_english_entry():
    data = _catalog()
    known = {e["tr"] for e in data["entries"]} | set(data["internal"])
    missing = []
    for path in sorted(ROOT.glob("*.py")):
        if path.name == "backend_i18n.py":
            continue
        for line, t in _turkish_templates(path):
            if t not in known:
                missing.append(f"{path.name}:{line}  {t}")
    assert not missing, ("Add these to static/i18n_backend_en.json (f-string parts as {0}, {1}...), or to "
                         "'internal' if they are never shown:\n" + "\n".join(missing))


# --- the engine ------------------------------------------------------------------------------------------------
def test_translate_exact_template_and_untouched_text():
    assert bi.translate("Statik Analiz") == "Static Analysis"
    assert bi.translate("Statik Analiz", "tr") == "Statik Analiz"
    out = bi.translate(r"Dosya veya klasör bulunamadı: C:\Users\x\Kurulum.exe")
    assert out.endswith(r": C:\Users\x\Kurulum.exe") and "Dosya" not in out
    assert bi.translate("rastgele metin") == "rastgele metin"
    assert bi.translate("") == ""


def test_translate_deep_keeps_raw_fields():
    job = {"sample": "Kurulum", "name": "Statik Analiz", "verdict": {"label": "Statik Analiz",
                                                                     "red": ["Statik Analiz"]}}
    out = bi.translate_deep(job)
    assert out["sample"] == "Kurulum" and out["name"] == "Statik Analiz"
    assert out["verdict"]["label"] == "Static Analysis"
    assert out["verdict"]["red"] == ["Static Analysis"]
    assert job["verdict"]["label"] == "Statik Analiz"  # input left as it was


def test_translate_markdown_skips_code_blocks():
    md = "## Statik Analiz\n```\nStatik Analiz\n```\n| Statik Analiz | Kurulum.exe |"
    out = bi.translate_markdown(md, "en").split("\n")
    assert out[0] == "## Static Analysis"
    assert out[2] == "Statik Analiz"
    assert out[4] == "| Static Analysis | Kurulum.exe |"
    assert bi.translate_markdown(md, "tr") == md


def _samples():
    """Each catalog template filled with neutral values, plus a few texts it must leave alone."""
    out = []
    for i, e in enumerate(_catalog()["entries"]):
        t = e["tr"].replace("{{", "\0").replace("}}", "\1")
        t = PH.sub(lambda m: f"v{i}_{m.group(1)}", t).replace("\0", "{").replace("\1", "}")
        out.append(t)
    return out + ["rastgele metin", "Kurulum.exe", "Statik Analiz: x + Statik Analiz"]


@pytest.mark.skipif(not shutil.which("node"), reason="needs Node")
def test_sample_tag_is_translated_only_where_the_report_writes_it():
    tr = bi.translate_markdown
    assert tr("- evil.example ×2 (`a.exe, b.exe` [örnek])") == "- evil.example ×2 (`a.exe, b.exe` [sample])"
    assert tr("- 10:00 a.exe → 1.2.3.4:443 [örnek]").endswith(":443 [sample]")
    assert tr("- 10:00:00 a.exe (12) **ŞÜPHELİ** [örnek]: `a.exe`").endswith("[sample]: `a.exe`")
    assert tr("- **[indirilen] a.exe** — risk 45/100, imza: NotSigned; x") == "- **[downloaded] a.exe** — risk 45/100, signature: NotSigned; x"
    assert tr("- a.exe (12 bayt) sha256 ab") == "- a.exe (12 bytes) sha256 ab"
    # text that belongs to the sample stays as it is
    assert tr("- 10:00:00 a.exe (12) [örnek]: `cmd /c x [örnek]`") == "- 10:00:00 a.exe (12) [sample]: `cmd /c x [örnek]`"
    assert tr("- `C:\\x [örnek]`") == "- `C:\\x [örnek]`"
    assert tr("- 10:00 a.exe [örnek]", "tr").endswith("[örnek]")


def test_panel_javascript_translates_like_python(tmp_path):
    samples = _samples()
    (tmp_path / "in.json").write_text(json.dumps(samples, ensure_ascii=False), encoding="utf-8")
    probe = tmp_path / "probe.js"
    probe.write_text(
        "const fs = require('fs'), vm = require('vm');\n"
        "const ctx = { window: {}, localStorage: { getItem(){ return 'en'; }, setItem(){} } };\n"
        "vm.runInNewContext(fs.readFileSync(process.argv[2], 'utf8'), ctx);\n"
        "const i18n = ctx.window.SafeBoxI18n;\n"
        "i18n.setBackendCatalog(JSON.parse(fs.readFileSync(process.argv[3], 'utf8')));\n"
        "const s = JSON.parse(fs.readFileSync(process.argv[4], 'utf8'));\n"
        "process.stdout.write(JSON.stringify(s.map(x => i18n.trBackend(x))));\n", encoding="utf-8")
    res = subprocess.run(["node", str(probe), str(ROOT / "static" / "i18n.js"), str(CATALOG),
                          str(tmp_path / "in.json")], capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert res.returncode == 0, res.stderr
    js = json.loads(res.stdout)
    diffs = [(s, bi.translate(s), j) for s, j in zip(samples, js) if bi.translate(s) != j]
    assert not diffs, diffs[:10]


# --- reports, IOC exports and API errors ----------------------------------------------------------------------
@pytest.fixture
def client():
    from fastapi.testclient import TestClient

    import app as app_module
    c = TestClient(app_module.app, base_url=f"http://127.0.0.1:{app_module.PORT}")
    c.headers.update({"X-SafeBox-Token": app_module.API_TOKEN})
    return c


def _report_case(cases):
    case_dir = cases / "test-i18n"
    case_dir.mkdir(parents=True)
    md = "# SafeBox Raporu\n\n## Statik Analiz\n\n- **KIRMIZI:** Statik Analiz\n- NOT: Statik Analiz\n"
    (case_dir / "report.md").write_text(md, encoding="utf-8")
    (case_dir / "report.html").write_text("<h1>eski</h1>", encoding="utf-8")
    (case_dir / "state.json").write_text('{"id":"test-i18n","status":"done","verdict":{"level":"red"}}',
                                         encoding="utf-8")
    return case_dir


def test_report_in_english(client, isolated):
    _report_case(isolated)
    tr = client.get("/api/jobs/test-i18n/report")
    assert "## Statik Analiz" in tr.text
    en = client.get("/api/jobs/test-i18n/report?lang=en")
    assert en.status_code == 200 and "## Static Analysis" in en.text

    html_tr = client.get("/api/jobs/test-i18n/report?format=html")
    assert "<h1>eski</h1>" in html_tr.text  # the file on disk, as before
    html_en = client.get("/api/jobs/test-i18n/report?format=html&lang=en")
    assert html_en.status_code == 200
    assert '<html lang="en">' in html_en.text
    assert "RED:" in html_en.text and "NOTE:" in html_en.text and "Static Analysis" in html_en.text
    assert "KIRMIZI" not in html_en.text
    assert "default-src 'none'" in html_en.headers.get("Content-Security-Policy", "")

    assert client.get("/api/jobs/test-i18n/report?format=json&lang=en").json()["id"] == "test-i18n"


def test_html_report_turkish_is_unchanged(isolated):
    import pipeline
    _report_case(isolated)
    job = pipeline.get_job("test-i18n")
    lines = (isolated / "test-i18n" / "report.md").read_text(encoding="utf-8").split("\n")
    out = pipeline.render_html_report(job, lines)
    assert '<html lang="tr">' in out and "KIRMIZI" in out and "Statik Analiz" in out


def test_ioc_exports_take_lang(client, isolated):
    _report_case(isolated)
    assert client.get("/api/jobs/test-i18n/iocs?format=csv&lang=en").status_code == 200
    assert client.get("/api/jobs/test-i18n/iocs?format=stix&lang=en").json()["type"] == "bundle"


def test_api_errors_in_english_on_request(client):
    tr = client.post("/api/auth", json={"token": "wrong"})
    assert tr.status_code == 401 and tr.json()["detail"] == "Geçersiz erişim belirteci (token)."
    en = client.post("/api/auth", json={"token": "wrong"}, headers={"X-SafeBox-Lang": "en"})
    assert en.status_code == 401 and "token" in en.json()["detail"] and "Geçersiz" not in en.json()["detail"]
    bad_host = client.get("/api/jobs?lang=en", headers={"host": "evil.example"})
    assert bad_host.status_code == 403 and bad_host.json()["detail"] != "Sadece yerel erişim."
