"""Static checks of documents and other files that open instead of run: Office (old and new), RTF, OneNote, PDF, HTML /
SVG, shortcuts to remote places, encoded scripts, Java archives. Nothing is executed or opened with its own program;
every parser works on bytes that may be hostile, so sizes, counts and depths are limited.

inspect(name, ext, data) returns (findings, text). A finding has the shape analyzer.py uses (category, severity, points,
description); "high" and above make the verdict red. The text is what was unpacked on the way (macro source, page
scripts, PDF actions), for the string and YARA rules that run afterwards."""
from __future__ import annotations

import base64
import io
import re
import struct
import zipfile
import zlib
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any, Dict, Iterator, List, Optional, Tuple

Finding = Dict[str, Any]

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
ONENOTE_MAGIC = bytes.fromhex("e4525c7b8cd8a74daeb15378d02996d3")
_ONENOTE_FILE = bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac")

RUN_EXT = {".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
           ".wsh", ".hta", ".lnk", ".jar", ".reg", ".url", ".chm", ".iso", ".img", ".vhd", ".vhdx"}
_MAX_TEXT = 8 * 1024 * 1024
_MAX_PART = 16 * 1024 * 1024


def _f(category: str, severity: str, points: int, description: str) -> Finding:
    return {"category": category, "severity": severity, "points": points, "description": description}


def _short(s: str, n: int = 120) -> str:
    s = re.sub(r"\s+", " ", "".join(c if c.isprintable() else " " for c in s)).strip()
    return s if len(s) <= n else s[:n] + "…"


def sniff(data: bytes) -> str:
    """What a carved-out block really is: a file type that can do harm when opened, or ""."""
    head = data[:16]
    if head[:2] == b"MZ":
        return "Windows programı"
    if head[:4] == b"PK\x03\x04":
        return "zip arşivi"
    if head[:4] == b"Rar!" or head[:6] == b"7z\xbc\xaf\x27\x1c" or head[:2] == b"\x1f\x8b" or head[:4] == b"MSCF":
        return "arşiv"
    if head[:8] == OLE_MAGIC:
        return "Office / MSI dosyası"
    if head[:4] == b"\x4c\x00\x00\x00" and data[4:8] == b"\x01\x14\x02\x00":
        return "kısayol (.lnk)"
    if data[0x8001:0x8006] == b"CD001":
        return "disk görüntüsü (.iso)"
    if head[:4] == b"ITSF":
        return "yardım dosyası (.chm)"
    text = data[:4096].replace(b"\x00", b"").lower()
    if re.search(rb"<hta:|<script|wscript\.|createobject|powershell|@echo off|cmd(?:\.exe)? ?/c|\bmshta\b|frombase64string|start-process", text):
        return "betik"
    return ""


# ---------------------------------------------------------------- compound files (.doc, .xls, .ppt, vbaProject.bin, .msg)
class Ole:
    """A read-only view of a compound file: stream name -> bytes, and tree: "storage/storage/stream" -> bytes. Damaged
    tables give fewer streams, not an error."""

    def __init__(self, data: bytes):
        self.data = data
        self.streams: Dict[str, bytes] = {}
        self.tree: Dict[str, bytes] = {}
        self._entries: Dict[int, Tuple[str, int, int, int]] = {}       # number -> name, left, right, child
        self._bodies: Dict[int, bytes] = {}
        try:
            self._read()
        except (struct.error, IndexError, ValueError, OverflowError):
            pass
        self._walk()

    def _sector(self, n: int) -> bytes:
        off = (n + 1) * self.ssize
        return self.data[off:off + self.ssize]

    def _chain(self, start: int, table: List[int], limit: int) -> Iterator[int]:
        seen = 0
        while 0 <= start < len(table) and seen < limit:
            yield start
            seen += 1
            start = table[start]

    def _walk(self) -> None:
        """Places every stream under the storages it belongs to."""
        todo: List[Tuple[int, str]] = [(self._entries[0][3], "")] if 0 in self._entries else []
        seen = set()
        while todo:
            n, prefix = todo.pop()
            if n in seen or n not in self._entries:
                continue
            seen.add(n)
            name, left, right, child = self._entries[n]
            todo += [(left, prefix), (right, prefix)]
            if n in self._bodies:
                self.tree.setdefault(prefix + name, self._bodies[n])
            else:
                todo.append((child, f"{prefix}{name}/"))

    def _read(self) -> None:
        d = self.data
        if d[:8] != OLE_MAGIC:
            return
        shift, mini_shift = struct.unpack_from("<HH", d, 30)
        if shift not in (9, 12) or mini_shift != 6:
            return
        self.ssize = 1 << shift
        n_fat, dir_start = struct.unpack_from("<II", d, 44)
        cutoff, mini_start, n_mini, difat_start, n_difat = struct.unpack_from("<IIIII", d, 56)
        total = len(d) // self.ssize + 1
        difat = [x for x in struct.unpack_from("<109I", d, 76) if x < 0xFFFFFFFA]
        nxt, hops = difat_start, 0
        while nxt < 0xFFFFFFFA and hops < min(n_difat, total):
            sec = self._sector(nxt)
            vals = struct.unpack(f"<{self.ssize // 4}I", sec)
            difat += [x for x in vals[:-1] if x < 0xFFFFFFFA]
            nxt, hops = vals[-1], hops + 1
        fat: List[int] = []
        for s in difat[:min(n_fat, total)]:
            sec = self._sector(s)
            if len(sec) == self.ssize:
                fat += struct.unpack(f"<{self.ssize // 4}I", sec)
        directory = b"".join(self._sector(s) for s in self._chain(dir_start, fat, total))
        mini_fat: List[int] = []
        for s in self._chain(mini_start, fat, min(max(n_mini, 1), total)):
            sec = self._sector(s)
            if len(sec) == self.ssize:
                mini_fat += struct.unpack(f"<{self.ssize // 4}I", sec)
        mini = b""
        budget = 64 * 1024 * 1024
        for i in range(0, min(len(directory), 128 * 4096), 128):
            e = directory[i:i + 128]
            if len(e) < 128 or e[66] not in (1, 2, 5):
                continue
            n = struct.unpack_from("<H", e, 64)[0]
            name = e[:max(0, min(n, 64) - 2)].decode("utf-16le", "replace")
            self._entries[i // 128] = (name, *struct.unpack_from("<III", e, 68))
            if e[66] == 1:
                continue
            start = struct.unpack_from("<I", e, 116)[0]
            size = struct.unpack_from("<Q", e, 120)[0] & (0xFFFFFFFF if shift == 9 else 0xFFFFFFFFFFFFFFFF)
            if size > len(d) or size > budget:
                continue
            budget -= size
            if e[66] == 5:
                mini = b"".join(self._sector(s) for s in self._chain(start, fat, total))[:size]
                continue
            if size < cutoff:
                body = b"".join(mini[s * 64:(s + 1) * 64] for s in self._chain(start, mini_fat, size // 64 + 1))
            else:
                body = b"".join(self._sector(s) for s in self._chain(start, fat, size // self.ssize + 1))
            key = name
            while key in self.streams:
                key += "'"
            self.streams[key] = self._bodies[i // 128] = body[:size]


def vba_decompress(data: bytes) -> bytes:
    """MS-OVBA 2.4.1: the compressed macro source in a module stream."""
    if data[:1] != b"\x01":
        return b""
    out = bytearray()
    pos = 1
    while pos + 2 <= len(data) and len(out) < _MAX_TEXT:
        head = struct.unpack_from("<H", data, pos)[0]
        if (head >> 12) & 7 != 3:
            break
        end = min(len(data), pos + (head & 0x0FFF) + 3)
        pos += 2
        chunk_start = len(out)
        if not head & 0x8000:
            out += data[pos:pos + 4096]
            pos = end
            continue
        while pos < end:
            flags = data[pos]
            pos += 1
            for bit in range(8):
                if pos >= end:
                    break
                if not flags >> bit & 1:
                    out.append(data[pos])
                    pos += 1
                    continue
                if pos + 2 > end:
                    pos = end
                    break
                token = struct.unpack_from("<H", data, pos)[0]
                pos += 2
                diff = len(out) - chunk_start
                bits = max(4, (diff - 1).bit_length()) if diff > 1 else 4
                length = (token & (0xFFFF >> bits)) + 3
                offset = (token >> (16 - bits)) + 1
                if offset > diff:
                    return bytes(out)
                for _ in range(length):
                    out.append(out[-offset])
    return bytes(out)


def vba_source(ole: Ole) -> str:
    """Source of all macro modules. A module stream starts with compiled code; the source follows it, and always begins
    with the text "Attribut" (compressed, so with a flag byte in front)."""
    parts: List[str] = []
    for body in ole.streams.values():
        pos = body.find(b"\x00Attribut\x00e")
        if pos < 3:
            continue
        text = vba_decompress(body[pos - 3:])
        if text:
            parts.append(text.decode("cp1252", "replace"))
    return "\n".join(parts)[:_MAX_TEXT]


_VBA_AUTO_RX = re.compile(r"(?i)\b(Auto_?(?:Open|Exec|Close|New|Exit)|Document_(?:Open|Close|New|BeforeClose)|Workbook_(?:Open|Activate|BeforeClose|SheetActivate)|"
                          r"Worksheet_(?:Activate|Change)|\w+_(?:Layout|Painted|GotFocus|MouseMove|MouseHover))\b")
_VBA_RUN_RX = re.compile(r"(?i)\b(WScript\.Shell|Shell\.Application|ShellExecuteA?|Shell(?=\s*[(\"$])|PowerShell|URLDownloadToFileA?|MSXML2\.\w*XMLHTTP|"
                         r"WinHttp\.WinHttpRequest|Adodb\.Stream|Win32_Process|CreateObject|GetObject|VirtualAlloc\w*|CreateThread|RtlMoveMemory|"
                         r"CallByName|Application\.Run|cmd\.exe|mshta|rundll32|regsvr32|certutil)\b")
_WEAK_RUN = {"createobject", "getobject", "application.run", "callbyname"}


def _macro_finding(source: str, category: str) -> Finding:
    auto = sorted({m.group(0) for m in _VBA_AUTO_RX.finditer(source)}, key=str.lower)
    run = sorted({m.group(0) for m in _VBA_RUN_RX.finditer(source)}, key=str.lower)
    strong = [r for r in run if r.lower() not in _WEAK_RUN]
    if auto and strong:
        return _f(category, "high", 35, "Belge açılınca kendiliğinden çalışan ve program başlatabilen ya da indirme yapabilen "
                                        f"makro var: {', '.join((auto + strong)[:8])}")
    if auto or run:
        return _f(category, "medium", 15, f"Belgede makro var: {', '.join((auto + run)[:8])}")
    return _f(category, "medium", 10, "Belgede makro var (kendiliğinden çalışan ya da program başlatan bir parça görülmedi).")


def _embedded_files(ole: Ole) -> List[Tuple[str, bytes]]:
    """Files packed into a document as objects: (name, content)."""
    out: List[Tuple[str, bytes]] = []
    for name, body in ole.streams.items():
        if name.rstrip("'") == "\x01Ole10Native" and len(body) > 6:
            m = re.match(rb".{4}\x02\x00([^\x00]{0,260})\x00([^\x00]{0,520})\x00", body, re.S)
            label = m.group(1).decode("cp1252", "replace") if m else ""
            payload = b""
            if m:
                pos = m.end() + 4
                n = struct.unpack_from("<I", body, pos)[0] if pos + 4 <= len(body) else 0
                pos += 4 + min(n, 520)
                size = struct.unpack_from("<I", body, pos)[0] if pos + 4 <= len(body) else 0
                payload = body[pos + 4:pos + 4 + size]
            out.append((label, payload or body[4:]))
        elif name.rstrip("'").upper() in ("PACKAGE", "CONTENTS"):
            out.append((name, body))
    return out[:50]


def _object_findings(ole: Ole) -> List[Finding]:
    out: List[Finding] = []
    if any(k.rstrip("'").lower() == "equation native" for k in ole.streams):
        out.append(_f("Denklem Düzenleyici Nesnesi", "high", 35,
                      "Belgede eski Denklem Düzenleyici nesnesi var. Bu bileşenin açıkları (CVE-2017-11882) belge açılınca program çalıştırmak için kullanılır."))
    for name, body in _embedded_files(ole):
        kind = sniff(body)
        ext = PureWindowsPath(name).suffix.lower()
        if ext in RUN_EXT or kind in ("Windows programı", "betik", "kısayol (.lnk)"):
            out.append(_f("Office Gömülü Çalıştırılabilir", "critical", 40,
                          f"Belgede çalıştırılabilir bir dosya gömülü: {_short(name) or 'adsız'}" + (f" ({kind})" if kind else "")))
    return out


# ---------------------------------------------------------------- Office
_FIELD_DDE_RX = re.compile(r"(?i)\bDDE(?:AUTO)?\b[^<]{0,20}(?:cmd|powershell|mshta|wscript|\\\\|https?:|excel|c:)")
_REMOTE_REL_RX = re.compile(r'(?i)<Relationship\b[^>]*>')


def _xls_macro_sheets(book: bytes) -> Tuple[int, int, bool]:
    """(Excel 4.0 macro sheets, hidden ones, starts by itself) from the records of a .xls workbook."""
    sheets = hidden = 0
    auto = False
    pos = 0
    for _ in range(20000):
        if pos + 4 > len(book):
            break
        rec, size = struct.unpack_from("<HH", book, pos)
        body = book[pos + 4:pos + 4 + size]
        if rec == 0x85 and len(body) >= 8 and body[5] == 1:
            sheets += 1
            hidden += bool(body[4] & 3)
        elif rec == 0x18 and len(body) > 15:
            if body[0] & 0x20 and body[15] in (1, 2) or b"auto_open" in body.replace(b"\x00", b"").lower():
                auto = True
        elif rec == 0 and size == 0:
            break
        pos += 4 + size
    return sheets, hidden, auto


def _macro_sheet_finding(sheets: int, hidden: int, auto: bool) -> Finding:
    strong = hidden or auto
    return _f("Excel 4.0 Makrosu", "high" if strong else "medium", 35 if strong else 15,
              f"Excel dosyasında {sheets} eski tip (4.0) makro sayfası var" + (", gizlenmiş" if hidden else "")
              + (", kendiliğinden çalışıyor" if auto else "") + ". Zararlılar yeni makro korumalarını aşmak için kullanır.")


def inspect_ole(data: bytes) -> Tuple[List[Finding], str]:
    ole = Ole(data)
    findings: List[Finding] = []
    source = vba_source(ole)
    if not source:
        plain = "\n".join(m.replace(b"\x00", b"").decode("ascii") for m in re.findall(rb"(?:[\x20-\x7e]\x00?){4,}", data[:5 * 1024 * 1024]))
        if re.search(r"_VBA_PROJECT|\bVBA\b", plain) and (_VBA_AUTO_RX.search(plain) or _VBA_RUN_RX.search(plain)):
            source = plain
    if source:
        findings.append(_macro_finding(source, "Eski Office Makro (OLE2/VBA)"))
    book = ole.streams.get("Workbook") or ole.streams.get("Book")
    if book:
        sheets, hidden, auto = _xls_macro_sheets(book)
        if sheets:
            findings.append(_macro_sheet_finding(sheets, hidden, auto))
    findings += _object_findings(ole)
    if "EncryptedPackage" in ole.streams:
        findings.append(_f("Şifreli Belge", "medium", 10, "Belge parolayla şifrelenmiş; içindekiler incelenemedi. Zararlılar taranmamak için parolalı belge gönderir."))
    word = ole.streams.get("WordDocument")
    if word and _FIELD_DDE_RX.search(word.replace(b"\x00", b"").decode("latin-1")):
        findings.append(_f("Belge İçi Komut (DDE)", "high", 35, "Word belgesinde açılışta başka program başlatan DDE alanı var."))
    return findings, source


def _read_part(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int = _MAX_PART) -> bytes:
    try:
        with zf.open(info) as f:
            return f.read(limit)
    except (RuntimeError, NotImplementedError, zipfile.BadZipFile, zlib.error, EOFError, OSError):
        return b""


def inspect_ooxml(zf: zipfile.ZipFile, infos: List[zipfile.ZipInfo]) -> Tuple[List[Finding], str]:
    findings: List[Finding] = []
    texts: List[str] = []
    remote: List[str] = []
    dde = False
    sheets = hidden = 0
    auto = False
    for info in infos[:3000]:
        low = info.filename.lower()
        if low.endswith("vbaproject.bin"):
            raw = _read_part(zf, info)
            ole = Ole(raw)
            source = vba_source(ole)
            if not source:                      # source removed or damaged: the names left in the compiled part
                source = "\n".join(m.decode("ascii") for m in re.findall(rb"[\x20-\x7e]{4,}", raw))
            texts.append(source)
            findings.append(_macro_finding(source, "Office Makro (VBA)"))
        elif low.endswith(".rels"):
            for m in _REMOTE_REL_RX.finditer(_read_part(zf, info, 1024 * 1024).decode("utf-8", "replace")):
                tag = m.group(0)
                target = re.search(r'(?i)\bTarget="([^"]+)"', tag)
                kind = (re.search(r'(?i)\bType="[^"]*/([A-Za-z]+)"', tag) or [None, ""])[1].lower()
                if 'targetmode="external"' not in tag.lower() or not target or kind == "hyperlink":
                    continue            # an ordinary link in the text opens only when clicked
                url = target.group(1)
                if re.match(r"(?i)(?:mhtml:|https?:|ftp:|file:|\\\\|ms-)", url) and kind not in ("image", "video", "audio", "media"):
                    remote.append(f"{kind}: {_short(url)}")
        elif low.startswith("xl/macrosheets/") and low.endswith(".xml"):
            sheets += 1
        elif low == "xl/workbook.xml":
            wb = _read_part(zf, info, 4 * 1024 * 1024).decode("utf-8", "replace")
            hidden = len(re.findall(r'(?i)<sheet\b[^>]*state="(?:very)?hidden"', wb))
            auto = bool(re.search(r"(?i)_xlnm\.Auto_Open|>\s*auto_open", wb))
        elif low in ("word/document.xml", "word/footnotes.xml", "word/header1.xml"):
            plain = re.sub(r"<[^>]+>", "", _read_part(zf, info).decode("utf-8", "replace"))
            dde = dde or bool(_FIELD_DDE_RX.search(plain))
        elif "externallinks/" in low and low.endswith(".xml"):
            body = _read_part(zf, info, 1024 * 1024).decode("utf-8", "replace")
            dde = dde or bool(re.search(r'(?i)<ddeLink\b[^>]*ddeService="(?:cmd|powershell|mshta|msexcel|wscript)', body))
        elif "/embeddings/" in low:
            ext = PurePosixPath(low).suffix
            raw = _read_part(zf, info)
            if ext in RUN_EXT or sniff(raw) in ("Windows programı", "betik", "kısayol (.lnk)"):
                findings.append(_f("Office Gömülü Çalıştırılabilir", "critical", 40, f"Belgede çalıştırılabilir bir dosya gömülü: {_short(info.filename)}"))
            elif raw[:8] == OLE_MAGIC:
                findings += _object_findings(Ole(raw))
    if remote:
        findings.append(_f("Office Harici Şablon / Bağlantı", "high", 35,
                           f"Belge açılınca başka bir adresten şablon / nesne yüklüyor: {'; '.join(remote[:3])}"))
    if dde:
        findings.append(_f("Belge İçi Komut (DDE)", "high", 35, "Belgede açılışta başka program başlatan DDE alanı var."))
    if sheets:
        findings.append(_macro_sheet_finding(sheets, hidden, auto))
    return findings, "\n".join(texts)


# ---------------------------------------------------------------- RTF
def inspect_rtf(data: bytes) -> Tuple[List[Finding], str]:
    findings: List[Finding] = []
    text = data.decode("latin-1")
    m = re.search(r"(?i)\\\*?\\template\b\s*([^}\\]*(?:\\\\[^}\\]*)*)", text)
    if m and re.search(r"(?i)https?:|\\\\\\\\|file:", m.group(1)):
        findings.append(_f("Office Harici Şablon / Bağlantı", "high", 35, f"RTF belgesi şablonunu başka bir adresten yüklüyor: {_short(m.group(1))}"))
    update = bool(re.search(r"(?i)\\objupdate|\\objautlink", text))
    kinds: List[str] = []
    for m in list(re.finditer(r"(?i)\\objdata\b", text))[:30]:
        # the object is written as hex digits; anything between them (spaces, control words, groups) is ignored by Word
        chunk = text[m.end():m.end() + 4 * 1024 * 1024]
        end = chunk.find("}}")
        chunk = re.sub(r"\\bin\d*|\\'[0-9a-fA-F]{2}|\\[a-zA-Z]+-?\d*|[^0-9a-fA-F]", "", chunk[:end] if end > 0 else chunk)
        raw = bytes.fromhex(chunk[:len(chunk) // 2 * 2])
        low = raw[:512].lower()
        pos = raw.find(OLE_MAGIC)
        if b"equation" in low:
            kinds.append("Equation")
        elif b"ole2link" in low or b"htmlfile" in low:
            kinds.append("OLE2Link")
        elif b"package" in low:
            kinds.append("Package")
            if re.search(rb"(?i)\.(?:exe|scr|js|jse|vbs|vbe|hta|bat|cmd|ps1|lnk|wsf|msi|jar)\x00", raw):
                findings.append(_f("Office Gömülü Çalıştırılabilir", "critical", 40, "RTF belgesinde çalıştırılabilir bir dosya gömülü."))
        if pos >= 0:
            findings += _object_findings(Ole(raw[pos:]))
    if "Equation" in kinds and not any(f["category"] == "Denklem Düzenleyici Nesnesi" for f in findings):
        findings.append(_f("Denklem Düzenleyici Nesnesi", "high", 35,
                           "Belgede eski Denklem Düzenleyici nesnesi var. Bu bileşenin açıkları (CVE-2017-11882) belge açılınca program çalıştırmak için kullanılır."))
    if "OLE2Link" in kinds:
        findings.append(_f("Office Harici Şablon / Bağlantı", "high", 35, "RTF belgesinde açılınca bağlantı kuran bir nesne (OLE2Link) var."))
    if update and not findings:
        findings.append(_f("Kendiliğinden Güncellenen Nesne", "medium", 15, "RTF belgesinde, tıklanmadan yüklenen gömülü nesne var (\\objupdate)."))
    return _dedupe(findings), ""


# ---------------------------------------------------------------- OneNote
def inspect_onenote(data: bytes) -> Tuple[List[Finding], str]:
    found: List[str] = []
    texts: List[str] = []
    pos = 0
    while len(found) < 20:
        pos = data.find(_ONENOTE_FILE, pos)
        if pos < 0 or pos + 36 > len(data):
            break
        size = struct.unpack_from("<Q", data, pos + 16)[0]
        body = data[pos + 36:pos + 36 + min(size, _MAX_PART)]
        kind = sniff(body)
        if kind:
            found.append(kind)
            if kind == "betik":
                texts.append(body.replace(b"\x00", b"").decode("latin-1"))
        pos += 36
    if not found:
        return [], ""
    return [_f("Belgeye Gömülü Çalıştırılabilir", "critical", 40,
               f"OneNote dosyasında gömülü dosya var ({', '.join(dict.fromkeys(found))}). Sahte 'Aç' düğmesinin altına saklanan dosyalar bu yolla yayılır.")], "\n".join(texts)


# ---------------------------------------------------------------- PDF
def _pdf_plain(data: bytes) -> bytes:
    """The PDF with its Deflate-packed object streams opened and #41-style names written out."""
    parts = [data]
    total = 0
    for m in re.finditer(rb"stream\r?\n", data):
        head = data[max(0, m.start() - 600):m.start()]
        head = head[head.rfind(b"obj"):]
        if b"/FlateDecode" not in head and b"/Fl" not in head or b"/Image" in head or b"/FontFile" in head:
            continue
        if not re.search(rb"/ObjStm|/EmbeddedFile|/JavaScript|/JS\b", head) and b"/Type" in head:
            continue
        try:
            raw = zlib.decompressobj().decompress(data[m.end():m.end() + _MAX_PART], 4 * 1024 * 1024)
        except zlib.error:
            continue
        # page content (drawing commands) is of no interest and can be large
        if b"/ObjStm" in head or b"/EmbeddedFile" in head or re.search(rb"/S\s*/|function|app\.|eval|this\.", raw[:200000]):
            parts.append(raw)
            total += len(raw)
        if total > 32 * 1024 * 1024 or len(parts) > 400:
            break
    out = b"\n".join(parts)
    return re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m.group(1), 16)]), out) if b"#" in data[:_MAX_PART] else out


_PDF_BAD_JS_RX = re.compile(rb"(?i)exportDataObject|launchURL|getAnnots|util\.printd|collab\.|media\.newplayer|spell\.customdictionary|unescape\s*\(|String\.fromCharCode|eval\s*\(")


def inspect_pdf(data: bytes) -> Tuple[List[Finding], str]:
    start = data[:1024].find(b"%PDF-")
    if start < 0:
        return [], ""
    plain = _pdf_plain(data)
    tags = sorted({m.decode("ascii") for m in re.findall(rb"/(?:JavaScript|JS|OpenAction|AA|Launch|EmbeddedFile|RichMedia|SubmitForm|GoToR|GoToE|XFA)\b", plain)})
    have = set(tags)
    findings: List[Finding] = []
    has_js = bool(have & {"/JavaScript", "/JS"})
    has_auto = bool(have & {"/OpenAction", "/AA"})
    if "/Launch" in have or (has_auto and has_js):
        findings.append(_f("Şüpheli PDF Eylemi", "high", 25, f"PDF belgesinde otomatik tetiklenen komut/JavaScript/Launch eylemi var: {', '.join(tags)}"))
    elif has_js or "/EmbeddedFile" in have:
        findings.append(_f("PDF Gömülü Kod / Dosya", "medium", 10, f"PDF belgesinde gömülü betik veya ek dosya etiketleri: {', '.join(tags)}"))
    if has_js and _PDF_BAD_JS_RX.search(plain):
        findings.append(_f("PDF İçinde Şüpheli Betik", "high", 25, "PDF içindeki betik, dosya çıkarma ya da gizlenmiş kod çalıştırma işlevleri kullanıyor."))
    names = {_short(n.replace(b"\x00", b"").decode("latin-1"), 80) for n in re.findall(rb"/U?F\s*\(((?:[^()\\]|\\.){3,260})\)", plain)}
    bad = sorted(n for n in names if PureWindowsPath(n).suffix.lower() in RUN_EXT | {".zip", ".rar", ".7z"})
    if bad and "/EmbeddedFile" in have:
        findings.append(_f("Belgeye Gömülü Çalıştırılabilir", "high", 35, f"PDF içinde ek olarak program / arşiv var: {', '.join(bad[:4])}"))
    if re.search(rb"/(?:GoToR|GoToE|Launch|SubmitForm|URI|F)\b[^\r\n>]{0,200}\((?:\\\\\\\\|file:)", plain):
        findings.append(_f("Uzak Paylaşıma Bağlanan Belge", "high", 25, "PDF açılınca bir ağ paylaşımına bağlanıyor; bu yolla Windows parola özeti çalınabilir."))
    urls = [u.decode("latin-1") for u in re.findall(rb"/URI\s*\(((?:[^()\\]|\\.){8,400})\)", plain)]
    text = "\n".join(dict.fromkeys(urls[:200]))
    if has_js:
        text += "\n" + "".join(chr(b) if 32 <= b < 127 or b in (10, 13, 9) else " " for b in plain[len(data):len(data) + 1024 * 1024])
    return findings, text


# ---------------------------------------------------------------- web pages (.html, .svg)
_B64_BLOB_RX = re.compile(r"[A-Za-z0-9+/]{400,}={0,2}")
_CLIP_RX = re.compile(r"(?i)navigator\.clipboard\.writeText|execCommand\(\s*['\"]copy")
_CLIP_CMD_RX = re.compile(r"(?i)\b(?:powershell|pwsh|mshta|cmd(?:\.exe)?\s*/c|curl(?:\.exe)?\s|msiexec|rundll32|wscript|conhost|certutil|regsvr32)\b")
_CLIP_WORDS_RX = re.compile(r"(?i)win(?:dows)?\s*(?:key|tuşu)?\s*\+\s*[rx]\b|ctrl\s*\+\s*v|press\s+enter|enter'a\s+bas|run\s+dialog|çalıştır\s+pencere")


def inspect_web_page(ext: str, text: str) -> Tuple[List[Finding], str]:
    findings: List[Finding] = []
    decoded: List[str] = []
    packed: List[str] = []
    for m in list(_B64_BLOB_RX.finditer(text))[:40]:
        blob = m.group(0)
        if re.search(r"(?i)(?:src|href)\s*=\s*[\"']data:(?:image|font|audio|video)/[\w.+-]+;base64,$|url\(\s*[\"']?data:(?:image|font|application/(?:x-)?font)[^,]*,$", text[max(0, m.start() - 90):m.start()]):
            continue                  # pictures and fonts inside the page
        try:
            raw = base64.b64decode(blob[:len(blob) // 4 * 4])
        except ValueError:
            continue
        kind = sniff(raw)
        if kind:
            packed.append(kind)
            if kind == "betik":
                decoded.append(raw.replace(b"\x00", b"").decode("latin-1")[:200000])
    saves = re.search(r"(?i)createObjectURL|msSaveOrOpenBlob|msSaveBlob|\.download\s*=|\bdownload\s*=\s*[\"'][^\"']+\.(?:zip|iso|img|exe|js|rar|7z|vhdx?|lnk|hta)", text)
    builds = re.search(r"(?i)new\s+(?:window\.)?(?:Blob|File)\s*\(|\batob\s*\(|Uint8Array", text)
    if saves and packed or packed and any(k in ("Windows programı", "disk görüntüsü (.iso)", "kısayol (.lnk)") for k in packed):
        findings.append(_f("HTML İçinde Saklı Dosya", "critical", 45,
                           f"Sayfanın içine {', '.join(dict.fromkeys(packed))} gömülmüş ve açılınca indiriliyor (HTML smuggling). E-posta ve ağ filtrelerini aşmak için kullanılır."))
    elif saves and builds and re.search(r"(?i)\batob\s*\(|fromCharCode|charCodeAt|unescape\s*\(|\^\s*(?:0x)?[0-9a-f]+", text) and len(text) > 20000:
        findings.append(_f("HTML İçinde Saklı Dosya", "medium", 20, "Sayfa, içindeki şifrelenmiş veriden bir dosya oluşturup indiriyor (HTML smuggling olabilir)."))
    if _CLIP_RX.search(text) and _CLIP_CMD_RX.search(text) and _CLIP_WORDS_RX.search(text):
        findings.append(_f("Kopyala-Yapıştır Tuzağı (ClickFix)", "critical", 45,
                           "Sayfa panoya komut kopyalayıp bunu Windows'ta çalıştırmanızı istiyor. Sahte doğrulama (CAPTCHA) sayfalarının yöntemidir."))
    is_svg = ext == ".svg" or re.match(r"(?is)\s*(?:<\?xml[^>]*>|<!--.*?-->|<!doctype[^>]*>|\s)*<svg\b", text[:4000])
    if is_svg and re.search(r"(?i)<script\b|\bon(?:load|click|mouseover)\s*=|<foreignObject\b[^>]*>(?:(?!</foreignObject>).){0,4000}<(?:iframe|form|a)\b|href\s*=\s*[\"']\s*(?:javascript|data:text/html):", text, re.S):
        go = re.search(r"(?i)(?:window\.|document\.|top\.)?location(?:\.href|\.replace|\.assign)?\s*[=(]|window\.open|atob\s*\(|eval\s*\(|fromCharCode", text)
        findings.append(_f("Resim Dosyasında Betik (SVG)", "high" if go else "medium", 30 if go else 10,
                           "SVG resminin içinde betik var" + (" ve sizi başka bir sayfaya yönlendiriyor ya da gizli kod çalıştırıyor." if go else ".")))
    form = re.search(r"(?is)<form\b[^>]*action\s*=\s*[\"']?(https?://[^\"'\s>]+)", text)
    if re.search(r"(?i)<input\b[^>]*type\s*=\s*[\"']?password", text) and (form or re.search(r"(?i)api\.telegram\.org/bot|\bfetch\s*\(\s*[\"']https?://|\$\.(?:ajax|post)\s*\(|XMLHttpRequest", text)):
        findings.append(_f("Parola İsteyen Yerel Sayfa", "high", 30,
                           "Bilgisayarınızdan açılan bu sayfa parola istiyor ve bir adrese gönderiyor" + (f": {_short(form.group(1), 80)}" if form else "") + ". Kimlik avı sayfaları e-posta ekinde böyle gelir."))
    return findings, "\n".join(decoded)


# ---------------------------------------------------------------- small files that point elsewhere
_REMOTE_PATH_RX = re.compile(r"(?i)(?:\\\\[\w.-]+(?:@(?:ssl|\d+))?\\|file://+[\w.-]+\.[\w.-]+/|https?://)[^\s\"'<>]*")


def inspect_pointer(ext: str, text: str) -> List[Finding]:
    """.url, .library-ms, .search-ms, .theme, .scf, .rdp...: tiny text files that make Windows load something from
    another computer, sometimes as soon as the folder is shown."""
    if ext == ".url":
        url = (re.search(r"(?im)^\s*URL\s*=\s*(.+)$", text) or [None, ""])[1].strip()
        icon = (re.search(r"(?im)^\s*IconFile\s*=\s*(.+)$", text) or [None, ""])[1].strip()
        if re.match(r"(?i)file:|\\\\", url) or PureWindowsPath(url.split("?")[0]).suffix.lower() in RUN_EXT - {".com", ".url"}:
            return [_f("Uzak Dosyayı Açan Kısayol", "high", 35, f"İnternet kısayolu bir web sayfası değil, başka bilgisayardaki bir dosyayı açıyor: {_short(url)}")]
        if icon.startswith("\\\\"):
            return [_f("Uzak Dosyayı Açan Kısayol", "high", 25, f"Kısayol simgesini bir ağ paylaşımından yüklüyor; klasörü açmak bile Windows parola özetini sızdırabilir: {_short(icon)}")]
        return []
    if ext in {".library-ms", ".search-ms", ".searchconnector-ms", ".scf", ".theme", ".themepack", ".settingcontent-ms", ".desklink"}:
        m = _REMOTE_PATH_RX.search(re.sub(r"(?i)xmlns(?::\w+)?\s*=\s*\"[^\"]*\"", "", text))
        cmd = re.search(r"(?i)<DeepLink>([^<]*(?:cmd|powershell|mshta|wscript)[^<]*)", text)
        if cmd:
            return [_f("Uzak Dosyayı Açan Kısayol", "critical", 40, f"Ayar kısayolu komut çalıştırıyor: {_short(cmd.group(1))}")]
        if m:
            return [_f("Uzak Dosyayı Açan Kısayol", "high", 30, f"Windows'un küçük yapılandırma dosyası ({ext}) başka bir bilgisayara bağlanıyor: {_short(m.group(0))}")]
    if ext == ".rdp":
        host = (re.search(r"(?im)^\s*full address:s:(.+)$", text) or [None, ""])[1].strip()
        shares = re.search(r"(?im)^\s*(?:drivestoredirect:s:\s*\S|redirectclipboard:i:1|redirectdrives:i:1)", text)
        if host and shares:
            return [_f("Uzak Masaüstü Dosyası", "medium", 20, f"Uzak masaüstü bağlantısı '{_short(host, 60)}' bilgisayarına disklerinizi ya da panonuzu açıyor. Tanımıyorsanız açmayın.")]
    return []


def inspect_encoded_script(ext: str, data: bytes) -> List[Finding]:
    if b"#@~^" in data[:65536] and (ext in {".vbe", ".jse", ".vbs", ".js", ".wsf", ".hta", ".html", ".htm", ".sct", ".asp"}):
        return [_f("Kodlanmış Betik", "high", 25, "Betiğin içeriği Microsoft Script Encoder ile okunmaz hâle getirilmiş (#@~^). Günümüzde neredeyse yalnızca zararlılar kullanır.")]
    return []


# ---------------------------------------------------------------- Java
def inspect_jar(zf: zipfile.ZipFile, infos: List[zipfile.ZipInfo]) -> Tuple[List[Finding], str]:
    """Class files are packed, so their texts are invisible from outside."""
    out: List[str] = []
    left = 6 * 1024 * 1024
    bad: List[str] = []
    for info in infos[:4000]:
        low = info.filename.lower()
        if PurePosixPath(low).suffix in RUN_EXT - {".js", ".url", ".com"}:
            bad.append(info.filename)
        if left > 0 and low.endswith((".class", ".mf", ".js", ".properties", ".txt")):
            raw = _read_part(zf, info, min(left, 1024 * 1024))
            left -= len(raw)
            out.append("\n".join(m.decode("ascii") for m in re.findall(rb"[\x20-\x7e]{5,400}", raw)))
    text = "\n".join(out)
    findings: List[Finding] = []
    runs = re.search(r"java/lang/(?:Runtime|ProcessBuilder)", text)
    if runs and re.search(r"defineClass|javax/crypto/Cipher|java/util/Base64", text) and re.search(r"java/net/(?:URL|Socket)|HttpURLConnection", text):
        findings.append(_f("Şüpheli Java Arşivi", "medium", 20, "Java programı hem internete bağlanıyor, hem şifre çözüyor, hem de başka program başlatıyor; Java tabanlı uzaktan erişim araçlarında görülen birleşim."))
    if bad:
        findings.append(_f("Şüpheli Java Arşivi", "medium", 15, f"Java arşivinin içinde Windows programı / betiği var: {', '.join(_short(b, 60) for b in bad[:4])}"))
    return findings, text


def _dedupe(findings: List[Finding]) -> List[Finding]:
    out: List[Finding] = []
    seen = set()
    for f in findings:
        key = (f["category"], f["description"])
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out[:12]


WEB_EXT = {".html", ".htm", ".xhtml", ".shtml", ".svg", ".hta", ".mht", ".mhtml"}
POINTER_EXT = {".url", ".library-ms", ".search-ms", ".searchconnector-ms", ".scf", ".theme", ".themepack", ".settingcontent-ms", ".desklink", ".rdp"}
OFFICE_EXT = {".doc", ".dot", ".docx", ".docm", ".dotx", ".dotm", ".xls", ".xlt", ".xla", ".xlsx", ".xlsm", ".xlsb", ".xltx", ".xltm", ".xlam",
              ".ppt", ".pot", ".pps", ".pptx", ".pptm", ".potx", ".potm", ".ppsx", ".ppsm", ".ppam", ".sldm", ".rtf", ".wbk", ".iqy", ".slk"}
# Files this module looks into. They are read, never uploaded: documents may be private.
DOCUMENT_EXT = OFFICE_EXT | (WEB_EXT - {".hta"}) | POINTER_EXT | {".pdf", ".one", ".onepkg", ".chm"}


def inspect(name: str, ext: str, data: bytes, path: Optional[str] = None) -> Tuple[List[Finding], str]:
    """Chooses the checks by content first, by extension second: Word opens an RTF file named .doc just as well."""
    findings: List[Finding] = inspect_encoded_script(ext, data)
    text = ""
    lead = data[:512].lstrip()
    try:
        if data[:8] == OLE_MAGIC and ext != ".msi":
            more, text = inspect_ole(data)
        elif lead[:4] == b"{\\rt":
            more, text = inspect_rtf(data)
        elif data[:16] == ONENOTE_MAGIC:
            more, text = inspect_onenote(data)
        elif b"%PDF-" in data[:1024]:
            more, text = inspect_pdf(data)
        elif data[:4] == b"PK\x03\x04":
            more = []
            with zipfile.ZipFile(path or io.BytesIO(data)) as zf:
                infos = zf.infolist()
                names = {i.filename.lower() for i in infos[:5000]}
                if ("[content_types].xml" in names or ext in OFFICE_EXT) and any(n.startswith(("word/", "xl/", "ppt/")) for n in names):
                    more, text = inspect_ooxml(zf, infos)
                elif ext == ".jar" or "meta-inf/manifest.mf" in names and any(n.endswith(".class") for n in names):
                    more, text = inspect_jar(zf, infos)
        elif ext in POINTER_EXT:
            more = inspect_pointer(ext, _as_text(data))
        elif ext in WEB_EXT or ext in {".xml", ".txt", ""} and re.match(rb"(?is)(?:\xef\xbb\xbf)?\s*(?:<!doctype html|<html|<svg)", data[:1024]):
            more, text = inspect_web_page(ext, _as_text(data))
        elif ext == ".slk" or ext == ".iqy":
            more = _inspect_sheet_text(ext, _as_text(data))
        elif data[:4] == b"ITSF":
            more = [_f("Derlenmiş Yardım Dosyası", "medium", 10, "Yardım dosyaları (.chm) açılınca betik çalıştırabilir; bilinmeyen kaynaktan geldiyse açmayın.")]
        else:
            more = []
    except (zipfile.BadZipFile, zlib.error, struct.error, OSError, ValueError, IndexError, RecursionError):
        more = []
    return _dedupe(findings + more), text[:_MAX_TEXT]


def _inspect_sheet_text(ext: str, text: str) -> List[Finding]:
    """.slk and .iqy: plain text that Excel opens without the usual warnings."""
    if ext == ".iqy" and re.search(r"(?im)^\s*https?://", text):
        return [_f("Office Harici Şablon / Bağlantı", "high", 30, "Excel web sorgusu (.iqy) açılınca başka bir adresten veri ve formül yüklüyor.")]
    if ext == ".slk" and re.search(r"(?i)\bEXEC\(|\bO;E\b|Auto_open", text):
        return [_f("Excel 4.0 Makrosu", "high", 35, "SYLK (.slk) dosyasında kendiliğinden çalışan eski tip makro var; Excel bunu makro uyarısı vermeden açabilir.")]
    return []


def _as_text(data: bytes) -> str:
    data = data[:_MAX_TEXT]
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    return data.decode("utf-8-sig", "replace")
