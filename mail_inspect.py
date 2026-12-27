"""E-mail files (.eml, Outlook's .msg): what the message says about its sender, its links, and the files it carries.

Nothing is opened or loaded from the internet. parse() reads a message, save_attachments() writes its files into a folder
of the case so the normal stages look at them, inspect() gives findings in the shape doc_inspect.py uses."""
from __future__ import annotations

import email
import email.header
import email.policy
import email.utils
import io
import re
import zipfile
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from doc_inspect import Finding, OLE_MAGIC, Ole, RUN_EXT, _dedupe, _f, _short, sniff

MAIL_EXT = {".eml", ".msg"}
MAX_MAIL_BYTES = 128 * 1024 * 1024
MAX_ATTACHMENTS = 100
_MAX_TEXT = 2 * 1024 * 1024
_MAX_NESTED = 3                 # a message inside a message inside a message

# "Password: 2025", "şifre 1234": also used for locked archives lying next to a text file (pipeline.py)
PASSWORD_LINE_RX = re.compile(r"(?:pass(?:word|code|wd)?|pwd?|parola(?:sı)?|(?:arşiv\s+)?şifre(?:si)?|sifre(?:si)?)\b\s*((?:is\b|:|=|-|–|→)*)\s*[\"'`]?"
                              r"([^\s\"'`<>|]{2,40})", re.I)
_FREE_MAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "yandex.com", "yandex.ru", "mail.ru",
              "proton.me", "protonmail.com", "aol.com", "gmx.com", "gmx.net", "icloud.com", "tutanota.com", "mail.com"}
_TWO_PART_SUFFIX = re.compile(r"\.(?:com|net|org|gov|edu|gen|bel|k12|av|dr|web|info|biz|co|ac|or|ne|go|gob|mil)\.[a-z]{2}$")
_DISC_EXT = {".iso", ".img", ".vhd", ".vhdx"}


@dataclass
class Mail:
    headers: Dict[str, str] = field(default_factory=dict)
    text: str = ""
    links: List[Tuple[str, str]] = field(default_factory=list)              # (address, the text the reader sees)
    files: List[Tuple[str, bytes]] = field(default_factory=list)


class _Page(HTMLParser):
    """The visible text of an HTML mail and its links."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: List[str] = []
        self.links: List[Tuple[str, str]] = []
        self._href: Optional[str] = None
        self._label: List[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("style", "script"):
            self._skip += 1
        elif tag == "a":
            self._close()
            self._href = dict(attrs).get("href") or ""
        elif tag in ("br", "p", "div", "tr", "li"):
            self.out.append("\n")

    def handle_endtag(self, tag):
        if tag in ("style", "script"):
            self._skip = max(0, self._skip - 1)
        elif tag == "a":
            self._close()

    def handle_data(self, data):
        if self._skip:
            return
        self.out.append(data)
        if self._href is not None:
            self._label.append(data)

    def _close(self) -> None:
        if self._href and len(self.links) < 500:
            self.links.append((self._href.strip(), " ".join("".join(self._label).split())))
        self._href, self._label = None, []


def _add_html(mail: Mail, html: str) -> None:
    page = _Page()
    try:
        page.feed(html[:_MAX_TEXT])
        page.close()
    except (AssertionError, ValueError):
        pass
    page._close()
    mail.links += page.links
    mail.text += "\n" + "".join(page.out) + "\n" + "\n".join(h for h, _ in page.links)


# ---------------------------------------------------------------- .eml
def _parse_eml(data: bytes) -> Mail:
    mail = Mail()
    msg = email.message_from_bytes(data, policy=email.policy.compat32)
    for key in ("From", "Reply-To", "Return-Path", "Subject"):
        value = msg.get(key)
        if value is not None:
            mail.headers[key.lower()] = _decoded(value)
    mail.headers["authentication-results"] = "\n".join(str(v) for v in msg.get_all("Authentication-Results") or [])[:8000]
    parts = 0
    for part in msg.walk():
        parts += 1
        if parts > 1000 or len(mail.files) >= MAX_ATTACHMENTS:
            break
        kind = part.get_content_type()
        if part.is_multipart():             # also a message sent along as an attachment: its parts come next
            continue
        name = _decoded(part.get_filename() or "")
        body = part.get_payload(decode=True) or b""
        shown = kind in ("text/plain", "text/html") and not name and part.get_content_disposition() != "attachment"
        if shown:
            text = _to_text(body, part.get_content_charset())
            if kind == "text/html":
                _add_html(mail, text)
            else:
                mail.text += "\n" + text
        elif body:
            mail.files.append((name or _nameless(kind, len(mail.files)), body))
    return mail


def _decoded(value: object) -> str:
    try:
        return str(email.header.make_header(email.header.decode_header(str(value))))
    except (ValueError, LookupError, UnicodeError):
        return str(value)


def _to_text(body: bytes, charset: Optional[str]) -> str:
    for enc in (charset, "utf-8"):
        try:
            return body[:_MAX_TEXT].decode(enc or "utf-8")
        except (LookupError, UnicodeError):
            continue
    return body[:_MAX_TEXT].decode("latin-1")


def _nameless(kind: str, n: int) -> str:
    ext = {"text/html": ".html", "application/pdf": ".pdf", "application/zip": ".zip", "image/png": ".png", "image/jpeg": ".jpg",
           "image/gif": ".gif", "text/calendar": ".ics", "text/plain": ".txt"}.get(kind, ".bin")
    return f"ek-{n + 1}{ext}"


# ---------------------------------------------------------------- .msg
def _msg_value(tree: Dict[str, bytes], prefix: str, tag: str) -> str:
    """A text property of the message or attachment stored under this prefix ("" = the message itself)."""
    body = tree.get(f"{prefix}__substg1.0_{tag}001F")
    if body is not None:
        return body[:2 * _MAX_TEXT].decode("utf-16le", "replace").rstrip("\x00")
    body = tree.get(f"{prefix}__substg1.0_{tag}001E")
    return body[:_MAX_TEXT].decode("utf-8", "replace").rstrip("\x00") if body is not None else ""


def _parse_msg(data: bytes) -> Mail:
    tree = Ole(data).tree
    mail = Mail()
    raw_headers = _msg_value(tree, "", "007D")
    if raw_headers:
        mail.headers = _parse_eml(raw_headers.encode("utf-8", "replace")).headers
    if not mail.headers.get("from"):
        address = _msg_value(tree, "", "5D01") or _msg_value(tree, "", "0C1F")
        name = _msg_value(tree, "", "0C1A").replace('"', "")
        mail.headers["from"] = f'"{name}" <{address if "@" in address else ""}>'
    mail.headers["subject"] = _msg_value(tree, "", "0037") or mail.headers.get("subject", "")
    _read_msg_level(mail, tree, "", 0)
    return mail


def _read_msg_level(mail: Mail, tree: Dict[str, bytes], prefix: str, depth: int) -> None:
    mail.text += "\n" + _msg_value(tree, prefix, "1000")
    page = tree.get(f"{prefix}__substg1.0_10130102")
    html = _to_text(page, None) if page else _msg_value(tree, prefix, "1013")
    if html:
        _add_html(mail, html)
    rest = [k[len(prefix):] for k in tree if k.startswith(prefix + "__attach_version1.0_")]
    for folder in sorted({k.split("/", 1)[0] for k in rest}):
        if len(mail.files) >= MAX_ATTACHMENTS:
            break
        at = f"{prefix}{folder}/"
        inner = at + "__substg1.0_3701000D/"
        if any(k.startswith(inner) for k in tree):
            if depth < _MAX_NESTED:
                _read_msg_level(mail, tree, inner, depth + 1)
            continue
        body = tree.get(at + "__substg1.0_37010102")
        if body:
            name = _msg_value(tree, at, "3707") or _msg_value(tree, at, "3704") or _msg_value(tree, at, "3001")
            mail.files.append((name or f"ek-{len(mail.files) + 1}.bin", body))


# ---------------------------------------------------------------- shared
def is_mail(ext: str, data: bytes) -> bool:
    if data[:8] == OLE_MAGIC:
        return ext == ".msg" or b"_\x00_\x00p\x00r\x00o\x00p\x00e\x00r\x00t\x00i\x00e\x00s\x00_\x00v\x00e\x00r\x00s\x00i\x00o\x00n\x001\x00" in data[:2 * 1024 * 1024]
    return ext == ".eml"


def parse(data: bytes) -> Mail:
    return _parse_msg(data) if data[:8] == OLE_MAGIC else _parse_eml(data)


def read(path: Path) -> Optional[Mail]:
    """The message in a file; None when it is too large or cannot be read."""
    try:
        if path.stat().st_size > MAX_MAIL_BYTES:
            return None
        return parse(path.read_bytes())
    except (OSError, ValueError, LookupError, RecursionError, MemoryError):
        return None


_RESERVED_NAME = re.compile(r"^(?:con|prn|aux|nul|com\d|lpt\d|conin\$|conout\$)(?:\.|$)", re.I)


def safe_name(name: str) -> str:
    """A name Windows can store, that stays in its folder and keeps its extension. Direction characters that hide the real
    extension are kept: the file check reports them."""
    name = re.split(r"[/\\]", name)[-1]
    name = "".join("_" if c in '<>:"|?*' or ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF else c for c in name).strip().rstrip(". ")
    if len(name) > 100:
        ext = PurePosixPath(name).suffix[:12]
        name = name[:100 - len(ext)].rstrip(". ") + ext
    if not name or name.startswith("..") or _RESERVED_NAME.match(name):
        name = "_" + name
    return name


def save_attachments(mail: Mail, dest: Path) -> int:
    """Writes the attached files into dest and returns how many."""
    used = set()
    written = 0
    for name, body in mail.files:
        name = safe_name(name)
        stem, ext, n = name[:len(name) - len(PurePosixPath(name).suffix)], PurePosixPath(name).suffix, 2
        while name.lower() in used:
            name, n = f"{stem} ({n}){ext}", n + 1
        used.add(name.lower())
        dest.mkdir(parents=True, exist_ok=True)
        try:
            (dest / name).write_bytes(body)
            written += 1
        except OSError:                     # an antivirus may take it away at once
            continue
    return written


def _base_domain(host: str) -> str:
    host = host.lower().strip().strip(".")
    parts = host.split(".")
    keep = 3 if len(parts) > 2 and _TWO_PART_SUFFIX.search(host) else 2
    return ".".join(parts[-keep:])


def _host(address: str) -> str:
    try:
        return (urlsplit(address if "//" in address else "//" + address).hostname or "").lower()
    except ValueError:
        return ""


def _sender_findings(mail: Mail) -> List[Finding]:
    out: List[Finding] = []
    shown, address = email.utils.parseaddr(mail.headers.get("from", "").replace("\r", "").replace("\n", " "))
    domain = address.rpartition("@")[2].lower()
    named = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", shown)
    if named and domain and _base_domain(named.group(1)) != _base_domain(domain):
        out.append(_f("Gönderen Kılığı", "medium", 15, f"Postada gönderen adı olarak {_short(named.group(0), 80)} yazıyor, ama gerçek adres {_short(address, 80)}."))
    results = mail.headers.get("authentication-results", "").lower()
    if re.search(r"\bdmarc\s*=\s*fail", results):
        out.append(_f("Gönderen Doğrulanamadı", "medium", 15, "Postayı alan sunucu gönderenin alan adını doğrulayamadı (DMARC başarısız); gönderen adresi sahte olabilir."))
    elif re.search(r"\bspf\s*=\s*(?:hard)?fail", results) and not re.search(r"\bdkim\s*=\s*pass", results):
        out.append(_f("Gönderen Doğrulanamadı", "medium", 10, "Posta, gönderenin alan adının izin verdiği bir sunucudan gelmemiş (SPF başarısız); gönderen adresi sahte olabilir."))
    reply = email.utils.parseaddr(mail.headers.get("reply-to", ""))[1].rpartition("@")[2].lower()
    if reply in _FREE_MAIL and domain and domain not in _FREE_MAIL:
        out.append(_f("Yanıt Adresi Farklı", "low", 5, f"Yanıtlar gönderenin alan adına ({_short(domain, 60)}) değil, ücretsiz bir posta adresine ({reply}) gidiyor."))
    return out


_LOOKS_LIKE_HOST = re.compile(r"^(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})(?:[/?#:]\S*)?$", re.I)


def _link_findings(mail: Mail) -> List[Finding]:
    for href, label in mail.links:
        m = _LOOKS_LIKE_HOST.match(label)
        host = _host(href) if re.match(r"(?i)https?://", href) else ""
        if m and host and _base_domain(m.group(1)) != _base_domain(host):
            return [_f("Bağlantı Göründüğü Yere Gitmiyor", "medium", 10,
                       f"Postadaki bağlantıda {_short(m.group(1), 60)} yazıyor, ama tıklayınca {_short(host, 80)} açılıyor.")]
    return []


def _file_findings(mail: Mail) -> List[Finding]:
    out: List[Finding] = []
    password = PASSWORD_LINE_RX.search(mail.text)
    for name, body in mail.files:
        ext = PurePosixPath(name.strip().rstrip(". ")).suffix.lower()
        kind = sniff(body)
        if ext in _DISC_EXT or kind.startswith("disk"):
            out.append(_f("E-posta Eki: Disk Görüntüsü", "high", 30,
                          f"Postada disk görüntüsü ekli: {_short(name)}. İçinden açılan programlarda Windows'un indirilen dosya uyarısı çıkmayabilir; bu yüzden zararlılarda sık kullanılır."))
        elif ext in RUN_EXT or kind in ("Windows programı", "kısayol (.lnk)"):
            out.append(_f("E-posta Eki: Çalıştırılabilir Dosya", "high", 35, f"Postada açılınca çalışan bir dosya ekli: {_short(name)}"))
        elif body[:4] == b"PK\x03\x04" and password and _locked_zip(body):
            out.append(_f("E-posta Eki: Şifreli Arşiv", "high", 30,
                          f"Postada şifreli bir arşiv ekli ({_short(name)}) ve şifresi postanın içinde yazıyor. Zararlılar posta taramasından geçmek için bunu yapar."))
    return out


def _locked_zip(body: bytes) -> bool:
    try:
        with zipfile.ZipFile(io.BytesIO(body)) as zf:
            return any(i.flag_bits & 1 for i in zf.infolist()[:2000])
    except (zipfile.BadZipFile, ValueError, OSError):
        return False


def inspect(mail: Mail) -> Tuple[List[Finding], str]:
    """(findings, the message's text with the addresses behind its links)."""
    return _dedupe(_file_findings(mail) + _sender_findings(mail) + _link_findings(mail)), mail.text[:_MAX_TEXT]
