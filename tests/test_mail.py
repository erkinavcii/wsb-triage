"""E-mail files and inner archives: attachments are saved, checked and offered to the sandbox. All content is harmless."""
import io
import struct
import zipfile
from email.message import EmailMessage
from pathlib import Path

import pytest

import doc_inspect as di
import mail_inspect as mi
import pipeline
from analyzer import analyze_single_file
from conftest import bare_job
from test_extract import _locked_zip

UNSIGNED = {"status": "NotSigned", "message": "", "signer": "", "issuer": ""}
FAKE_EXE = b"MZ" + b"\x00" * 200


def eml(files=(), sender='"Kargo" <info@kargo.example>', text="Merhaba", html="", **headers):
    m = EmailMessage()
    m["From"], m["Subject"] = sender, "Fatura çıktı"
    for k, v in headers.items():
        m[k.replace("_", "-")] = v
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    for name, body in files:
        m.add_attachment(body, maintype="application", subtype="octet-stream", filename=name)
    return m.as_bytes()


def make_zip(**files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, body in files.items():
            zf.writestr(name.replace("__", "."), body)
    return buf.getvalue()


def cats(findings, *levels):
    return {f["category"] for f in findings if not levels or f["severity"] in levels}


def make_msg(tree):
    """A minimal compound file with storages: {"name": bytes or {...}}."""
    sec, body, fat = 512, [], []

    def store(data):
        first = len(body)
        parts = [data[i:i + sec].ljust(sec, b"\x00") for i in range(0, len(data), sec)] or [bytes(sec)]
        for i, part in enumerate(parts):
            body.append(part)
            fat.append(first + i + 1 if i + 1 < len(parts) else 0xFFFFFFFE)
        return first

    rows = [["Root Entry", 5, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFE, 0]]

    def add(level):
        """Adds one level as a chain of right siblings and returns its first entry."""
        ids = []
        for name, content in level.items():
            ids.append(len(rows))
            if isinstance(content, dict):
                rows.append([name, 1, 0xFFFFFFFF, 0xFFFFFFFF, 0, 0])
                rows[ids[-1]][3] = add(content)
            else:
                rows.append([name, 2, 0xFFFFFFFF, 0xFFFFFFFF, store(content.ljust(4096, b"\x00")), max(4096, len(content))])
        for a, b in zip(ids, ids[1:]):
            rows[a][2] = b
        return ids[0]

    rows[0][3] = add(tree)
    raw = b""
    for name, kind, right, child, start, size in rows:
        n = name.encode("utf-16le") + b"\x00\x00"
        raw += (n.ljust(64, b"\x00") + struct.pack("<HBBIII", len(n), kind, 1, 0xFFFFFFFF, right, child)).ljust(116, b"\x00") + struct.pack("<IQ", start, size)
    dir_start, fat_sector = store(raw), len(body)
    fat.append(0xFFFFFFFD)
    assert len(fat) <= 128
    body.append(struct.pack(f"<{len(fat)}I", *fat).ljust(sec, b"\xff"))
    head = (di.OLE_MAGIC + bytes(16) + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + bytes(6)
            + struct.pack("<IIIIIIIII", 0, 1, dir_start, 0, 4096, 0xFFFFFFFE, 0, 0xFFFFFFFE, 0) + struct.pack("<I", fat_sector)).ljust(sec, b"\xff")
    return head + b"".join(body)


def u(s):
    return s.encode("utf-16le")


# ---------------------------------------------------------------- reading
def test_eml_parts_are_read_and_an_attached_message_too():
    inner = EmailMessage()
    inner["From"] = "x@y.example"
    inner.set_content("iç posta")
    inner.add_attachment(b"abc", maintype="application", subtype="octet-stream", filename="ic.js")
    m = EmailMessage()
    m["From"], m["Subject"] = "a@b.example", "Şifre"
    m.set_content("dış metin")
    m.add_attachment(inner)
    m.add_attachment(b"%PDF-1.4", maintype="application", subtype="pdf", filename="fatura ığüş.pdf")
    mail = mi.parse(m.as_bytes())
    assert [n for n, _ in mail.files] == ["ic.js", "fatura ığüş.pdf"]
    assert "dış metin" in mail.text and "iç posta" in mail.text and mail.headers["subject"] == "Şifre"


def test_msg_attachments_keep_their_own_names():
    def att(name, data):
        return {"__substg1.0_37010102": data, "__substg1.0_3707001F": u(name)}
    data = make_msg({
        "__properties_version1.0": b"\x00" * 32,
        "__substg1.0_0037001F": u("Fatura"), "__substg1.0_1000001F": u("Şifre: 4821"),
        "__substg1.0_0C1A001F": u("Banka destek@banka.example"), "__substg1.0_5D01001F": u("x@evil.example"),
        "__attach_version1.0_#00000000": att("a.txt", b"one"), "__attach_version1.0_#00000001": att("b.exe", FAKE_EXE),
        "__attach_version1.0_#00000002": {"__substg1.0_3701000D": {"__substg1.0_1000001F": u("ekli posta"),
                                                                    "__attach_version1.0_#00000000": att("c.js", b"var a")}},
    })
    assert mi.is_mail(".bin", data)
    mail = mi.parse(data)
    assert [(n.rstrip("\x00"), b[:5].rstrip(b"\x00")) for n, b in mail.files] == [("a.txt", b"one"), ("b.exe", b"MZ"), ("c.js", b"var a")]
    assert "4821" in mail.text and "ekli posta" in mail.text
    findings, _ = mi.inspect(mail)
    assert cats(findings, "high") == {"E-posta Eki: Çalıştırılabilir Dosya"} and "Gönderen Kılığı" in cats(findings, "medium")


@pytest.mark.parametrize("name,out", [
    ("..\\..\\Windows\\evil.exe", "evil.exe"), ("/etc/passwd", "passwd"), ("CON.txt", "_CON.txt"), ("a:b?.js", "a_b_.js"),
    ("invoice.exe. . ", "invoice.exe"), ("..", "_"), ("", "_"), ("x" * 300 + ".exe", "x" * 96 + ".exe")])
def test_attachment_names_stay_in_their_folder(name, out):
    assert mi.safe_name(name) == out


def test_same_names_and_hostile_content_do_not_stop_anything(tmp_path):
    mail = mi.parse(eml([("a.txt", b"1"), ("A.TXT", b"2"), ("a.txt", b"3")]))
    assert mi.save_attachments(mail, tmp_path / "x") == 3
    assert sorted(p.name for p in (tmp_path / "x").iterdir()) == ["A (2).TXT", "a (3).txt", "a.txt"]
    for junk in (b"", b"\x00" * 100, di.OLE_MAGIC + b"\xff" * 2000, b"Content-Type: multipart/mixed; boundary=\"\"\n\n--", b"From: =?x?q?=FF?=\n\n<a href='http://[bad'>http://a.b</a>",
                 b"Content-Type: text/html; charset=nonsense\n\n<a href='http://[bad'>good.example</a><"):
        mi.inspect(mi.parse(junk))


# ---------------------------------------------------------------- findings
def test_what_the_message_says_about_itself():
    data = eml(sender='"service@paypal.example" <x@evil.example>', Reply_To="a@gmail.com",
               Authentication_Results="mx.example; spf=pass; dkim=none; dmarc=fail (p=REJECT)",
               html='<a href="https://login.evil.example/x">www.paypal.example/giris</a><style>a{}</style>')
    findings, text = mi.inspect(mi.parse(data))
    assert cats(findings) == {"Gönderen Kılığı", "Gönderen Doğrulanamadı", "Yanıt Adresi Farklı", "Bağlantı Göründüğü Yere Gitmiyor"}
    assert not cats(findings, "high", "critical") and "https://login.evil.example/x" in text


def test_an_ordinary_mail_has_no_finding():
    data = eml([("rapor.pdf", b"%PDF-1.4"), ("foto.jpg", b"\xff\xd8\xff"), ("belge.zip", make_zip(a__txt="x"))],
               sender='"Ali Veli" <ali@firma.com.tr>', text="Parola: 1234 ile giriş yapabilirsiniz", Reply_To="ali@mail.firma.com.tr",
               Authentication_Results="mx; spf=pass; dkim=pass; dmarc=pass",
               html='<a href="https://www.firma.com.tr/x">firma.com.tr</a> <a href="https://t.example/1">Buraya tıklayın</a>')
    assert mi.inspect(mi.parse(data))[0] == []


def test_dangerous_attachments_are_red():
    locked = bytearray(make_zip(a__js="x"))
    locked[6] |= 1                                                   # "encrypted" in the local and the central header
    locked[locked.index(b"PK\x01\x02") + 8] |= 1
    data = eml([("fatura.pdf.exe", FAKE_EXE), ("belge.iso", b"x"), ("k.zip", bytes(locked))], text="Arşiv şifresi: 7788")
    assert cats(mi.inspect(mi.parse(data))[0], "high") == {"E-posta Eki: Çalıştırılabilir Dosya", "E-posta Eki: Disk Görüntüsü", "E-posta Eki: Şifreli Arşiv"}


def test_analyzer_reads_mails(tmp_path):
    p = tmp_path / "x.eml"
    p.write_bytes(eml([("a.js", b"x")], text="bkz. https://evil-site.example/yukle"))
    res = analyze_single_file(str(p), UNSIGNED)
    assert "E-posta Eki: Çalıştırılabilir Dosya" in cats(res["format_findings"])
    assert any("evil-site.example" in x for x in res["interesting_urls"])


# ---------------------------------------------------------------- pipeline
def extract(tmp_path, sample):
    job = bare_job(tmp_path, "m1")
    job.input_dir.mkdir(parents=True, exist_ok=True)
    job.state["sample"] = str(sample)
    pipeline.stage_extract(job)
    return job


def names(root):
    return sorted(p.relative_to(root).as_posix() for p in Path(root).rglob("*") if p.is_file()) if Path(root).is_dir() else []


def test_attachments_of_a_mail_can_run_in_the_sandbox(tmp_path):
    src = tmp_path / "Fatura 12.eml"
    src.write_bytes(eml([("teklif.zip", make_zip(oku__txt="x", teklif__js="var a"))]))
    job = extract(tmp_path, src)
    assert names(job.input_dir) == ["Fatura 12.eml", "Fatura_12_attachments/teklif.zip", "Fatura_12_attachments/teklif.zip_content/oku.txt",
                                    "Fatura_12_attachments/teklif.zip_content/teklif.js"]
    assert names(job.unpacked_dir) == []                             # not unpacked a second time
    assert [Path(t).name for t in pipeline.list_runnable_targets(job)] == ["teklif.js"]


def test_mails_in_the_users_folder_are_unpacked_elsewhere(tmp_path):
    folder = tmp_path / "gelen" / "alt"
    folder.mkdir(parents=True)
    (folder / "a.eml").write_bytes(eml([("x.js", b"var a")]))
    job = extract(tmp_path, folder.parent)
    assert names(folder.parent) == ["alt/a.eml"] and names(job.unpacked_dir) == ["mail_1_a/x.js"]


def test_an_inner_archive_is_opened_only_when_nothing_else_can_run(tmp_path):
    inner = make_zip(setup__exe=FAKE_EXE)
    a, b = tmp_path / "a.zip", tmp_path / "b.zip"
    a.write_bytes(make_zip(paket__zip=inner, oku__txt="merhaba"))
    b.write_bytes(make_zip(paket__zip=inner, kur__bat="echo"))
    job = extract(tmp_path / "1", a)
    assert "paket.zip_content/setup.exe" in names(job.input_dir) and names(job.unpacked_dir) == []
    job = extract(tmp_path / "2", b)
    assert names(job.input_dir) == ["kur.bat", "paket.zip"] and [n.split("/")[-1] for n in names(job.unpacked_dir)] == ["setup.exe"]


def test_a_locked_inner_archive_with_its_password_in_a_text_file_can_run(tmp_path, monkeypatch):
    """The usual shape of a fake crack: Setup.zip holding a locked archive and "Password 2025.txt"."""
    monkeypatch.setattr(pipeline.sbm, "seven_zip_path", lambda: "")
    locked = _locked_zip(tmp_path / "Setup.zip", "Setup.bat", b"@echo off", "2025").read_bytes()
    src = tmp_path / "Crack.zip"
    with zipfile.ZipFile(src, "w") as zf:
        zf.writestr("Setup.zip", locked)
        zf.writestr("Password 2025.txt", "see file name")
    job = extract(tmp_path / "1", src)
    assert [Path(t).as_posix() for t in pipeline.list_runnable_targets(job)] == ["Setup.zip_content/Setup.bat"]
    assert job.state["not_unpacked"] == []
