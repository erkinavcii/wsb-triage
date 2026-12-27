"""What a patched program file changes compared with the original: which bytes, in which functions, and whether code was
added. A crack that only switches off a licence check touches a few bytes; one that also loads something of its own adds
code, imports or sections. Nothing is run; both files are only read.

Finding texts are Turkish like the rest of the backend (English in static/i18n_backend_en.json)."""
from __future__ import annotations

import bisect
import re
import struct
from collections import Counter
from math import log2
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pefile

import dotnet_diff

MAX_BYTES = 200 * 1024 * 1024
_MERGE_GAP = 8                   # differing bytes closer than this belong to one change
_MAX_RANGES = 4000
_SHOWN = 60
_PAD = (0x00, 0x90, 0xCC)
_CODE = 0x20000020               # IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE

_OTHER_VERSION = "Kodun büyük bölümü farklı: büyük olasılıkla başka bir sürüm ya da paketlenmiş dosya, küçük bir yama değil."

LEVEL_SAME, LEVEL_PATCH, LEVEL_ADDED, LEVEL_OTHER = "same", "patch", "added", "other_build"


class _Pe:
    def __init__(self, path: Path):
        self.data = path.read_bytes()
        self.pe = pefile.PE(data=self.data, fast_load=True)
        d = pefile.DIRECTORY_ENTRY
        self.pe.parse_data_directories(directories=[d["IMAGE_DIRECTORY_ENTRY_IMPORT"], d["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                                                    d["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"], d["IMAGE_DIRECTORY_ENTRY_TLS"]])
        self.sections = [{"name": s.Name.rstrip(b"\0").decode("latin-1"), "va": s.VirtualAddress, "raw": s.PointerToRawData,
                          "size": min(s.SizeOfRawData, max(0, len(self.data) - s.PointerToRawData)), "vsize": s.Misc_VirtualSize,
                          "exec": bool(s.Characteristics & _CODE)} for s in self.pe.sections]
        opt = self.pe.OPTIONAL_HEADER
        self.x64 = opt.Magic == 0x20B
        self.entry = opt.AddressOfEntryPoint
        self.dotnet = self._dir(14) is not None
        self.cert = self._dir(4)                    # this directory's "address" is a file offset
        end = max([s["raw"] + s["size"] for s in self.sections] or [0])
        tail = len(self.data) - end
        if self.cert and self.cert[0] >= end:
            tail -= min(self.cert[1], tail)
        self.overlay = max(0, tail)

    def _dir(self, i: int) -> Optional[Tuple[int, int]]:
        dirs = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if i < len(dirs) and dirs[i].VirtualAddress and dirs[i].Size:
            return dirs[i].VirtualAddress, dirs[i].Size
        return None

    def bytes_of(self, s: Dict[str, Any]) -> bytes:
        return self.data[s["raw"]:s["raw"] + s["size"]]

    def imports(self) -> Dict[str, set]:
        out: Dict[str, set] = {}
        for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
            for e in getattr(self.pe, attr, None) or []:
                dll = (e.dll or b"").decode("latin-1").lower()
                out.setdefault(dll, set()).update((i.name or b"#%d" % (i.ordinal or 0)).decode("latin-1") for i in e.imports)
        return out

    def exports(self) -> Dict[int, str]:
        e = getattr(self.pe, "DIRECTORY_ENTRY_EXPORT", None)
        return {x.address: x.name.decode("latin-1") for x in e.symbols if x.name and x.address} if e else {}

    def tls_callbacks(self) -> int:
        t = getattr(self.pe, "DIRECTORY_ENTRY_TLS", None)
        n = 0
        if t and t.struct.AddressOfCallBacks:
            rva, step = t.struct.AddressOfCallBacks - self.pe.OPTIONAL_HEADER.ImageBase, 8 if self.x64 else 4
            try:
                while n < 32 and any(self.pe.get_data(rva + n * step, step)):
                    n += 1
            except pefile.PEFormatError:
                pass
        return n

    def functions(self) -> List[Tuple[int, int]]:
        """(start, end) from the x64 exception table; 32-bit files have no such list."""
        d = self._dir(3)
        if not self.x64 or not d:
            return []
        try:
            raw = self.pe.get_data(d[0], d[1])
        except pefile.PEFormatError:
            return []
        rows = [struct.unpack_from("<III", raw, i) for i in range(0, len(raw) - 11, 12)]
        return sorted((a, b) for a, b, _ in rows if 0 < a < b)

    def section_at(self, rva: int) -> Optional[Dict[str, Any]]:
        return next((s for s in self.sections if s["va"] <= rva < s["va"] + max(s["size"], s["vsize"])), None)


def _ranges(a: bytes, b: bytes) -> List[Tuple[int, int]]:
    """[start, end) of the differing stretches of two equally long byte strings, near ones joined."""
    out: List[Tuple[int, int]] = []
    step = 1 << 16
    for base in range(0, len(a), step):
        x, y = a[base:base + step], b[base:base + step]
        if x == y:
            continue
        diff = (int.from_bytes(x, "little") ^ int.from_bytes(y, "little")).to_bytes(len(x), "little")
        for m in re.finditer(rb"[^\0]+", diff):
            s, e = base + m.start(), base + m.end()
            if out and s - out[-1][1] <= _MERGE_GAP:
                out[-1] = (out[-1][0], e)
            else:
                out.append((s, e))
        if len(out) > _MAX_RANGES * 4:
            break
    return out


def _entropy(b: bytes) -> float:
    n = len(b)
    return -sum(c / n * log2(c / n) for c in Counter(b).values()) if n else 0.0


_RETURN_CONST_RX = re.compile(rb"(?s)^(?:\x48)?(?:(?P<zero>[\x31\x33]\xc0)|\xb0(?P<al>.)|\xb8(?P<eax>.{4})|\xc7\xc0(?P<rax>.{4})|\x6a(?P<push>.)\x58)"
                              rb"(?:\x90)*(?:\xc3|\xc2..)")


def _returns_const(code: bytes) -> Optional[int]:
    m = _RETURN_CONST_RX.match(code)
    if not m:
        return None
    if m.group("zero"):
        return 0
    raw = m.group("al") or m.group("eax") or m.group("rax") or m.group("push")
    return int.from_bytes(raw, "little")


def _is_jcc(code: bytes, i: int) -> int:
    """Length of a conditional jump starting at i, 0 if there is none."""
    if i < 0 or i >= len(code):
        return 0
    if 0x70 <= code[i] <= 0x7F:
        return 2
    return 6 if code[i] == 0x0F and i + 1 < len(code) and 0x80 <= code[i + 1] <= 0x8F else 0


def _describe_code(old: bytes, new: bytes, s: int, e: int, func_start: Optional[int], added: bool, jumps_out: bool) -> Tuple[str, str]:
    """(kind, text) for one changed stretch of code; s/e are offsets in the section."""
    if added:
        return "added", "boş yere yeni kod yazılmış"
    if jumps_out:
        return "hook", "eklenen koda atlıyor"
    starts = [s] if func_start is None else ([func_start] if s - func_start < 16 else [])
    for f in starts:
        val, was = _returns_const(new[f:f + 24]), _returns_const(old[f:f + 24])
        if val is not None and was is None:
            return "return", f"fonksiyon hiçbir şey yapmadan sabit değer döndürüyor ({val})"
    if all(x == 0x90 for x in new[s:e]):
        i = next((k for k in (s, s - 1) if _is_jcc(old, k)), None)
        if i is not None:
            return "nop", "koşullu atlama silinmiş (kontrol sonucu artık önemsenmiyor)"
        return "nop", "çağrı silinmiş" if old[s] in (0xE8, 0xFF) else "kod silinmiş (boş komutla doldurulmuş)"
    short, near = _is_jcc(old, s) == 2, next((k for k in (s, s - 1) if _is_jcc(old, k) == 6), None)
    if short and new[s] == 0xEB or near is not None and (new[near:near + 2] == b"\x90\xe9" or new[near] == 0xE9):
        return "jump", "koşullu atlama her zaman yapılıyor (kontrol atlanıyor)"
    if short and _is_jcc(new, s) == 2 or near is not None and _is_jcc(new, near) == 6 and old[near + 1] != new[near + 1]:
        return "jump", "koşul tersine çevrilmiş"
    return "code", "kod değiştirilmiş"


_STR_RX = re.compile(rb"[\x20-\x7e]{6,}")


def _text_around(b: bytes, s: int, e: int) -> str:
    lo, hi = max(0, s - 64), min(len(b), e + 64)
    win = b[lo:hi]
    for raw in (win, win.replace(b"\0", b"")):                     # ASCII, then UTF-16
        for m in _STR_RX.finditer(raw):
            if raw is not win or (m.start() + lo < e and m.end() + lo > s):
                return m.group(0).decode("ascii")[:120]
    return ""


def _describe_data(name: str, old: bytes, new: bytes, s: int, e: int) -> Tuple[str, str]:
    if name in (".rsrc", ".reloc"):
        return "data", "kaynaklar değişmiş (simge, sürüm bilgisi, pencere)" if name == ".rsrc" else "adres düzeltme tablosu değişmiş"
    if e - s >= 48 and _entropy(old[s:e]) > 5 and _entropy(new[s:e]) > 5:
        return "key", "rastgele görünen veri değişmiş (lisans anahtarı ya da sertifika olabilir)"
    was, now = _text_around(old, s, e), _text_around(new, s, e)
    if was and now and was != now:
        return "text", f"metin değişmiş: '{was}' → '{now}'"
    return "data", "veri değişmiş"


def _same_build(a: _Pe, b: _Pe) -> bool:
    if a.x64 != b.x64 or a.pe.FILE_HEADER.Machine != b.pe.FILE_HEADER.Machine or len(b.sections) < len(a.sections):
        return False
    return bool(a.sections) and all(x["va"] == y["va"] and x["name"] == y["name"] and x["raw"] == y["raw"]
                                    for x, y in zip(a.sections, b.sections))


def compare(original: Path, patched: Path) -> Dict[str, Any]:
    """Raises ValueError with a readable reason when the two cannot be compared."""
    for p in (original, patched):
        if p.stat().st_size > MAX_BYTES:
            raise ValueError("Dosya karşılaştırma için çok büyük (sınır 200 MB).")
    not_pe = "İki dosya da Windows program dosyası (.exe / .dll) olmalı."
    try:
        a, b = _Pe(Path(original)), _Pe(Path(patched))
    except (pefile.PEFormatError, OSError, struct.error) as e:
        raise ValueError(not_pe) from e
    if not a.sections or not b.sections:
        raise ValueError(not_pe)
    out: Dict[str, Any] = {"original": Path(original).name, "patched": Path(patched).name, "dotnet": b.dotnet, "ranges": [], "signs": []}
    if a.data == b.data:
        return {**out, "level": LEVEL_SAME, "summary": "İki dosya aynı."}
    if a.dotnet and b.dotnet:
        res = _compare_dotnet(a, b, out)
        if res:
            return res
    if not _same_build(a, b):
        return {**out, "level": LEVEL_OTHER, "summary": "İki dosya aynı derleme değil (bölüm düzeni farklı); bayt karşılaştırması anlamlı olmaz."}

    ranges: List[Dict[str, Any]] = []
    funcs = a.functions()
    fstarts = [f[0] for f in funcs]
    exports = a.exports()
    changed_funcs = set()
    changed = code_total = added_code = 0
    for x, y in zip(a.sections, b.sections):
        n = min(x["size"], y["size"])
        old, new = a.bytes_of(x)[:n], b.bytes_of(y)[:n]
        code_total += n if x["exec"] else 0
        for s, e in _ranges(old, new):
            changed += sum(1 for i in range(s, e) if old[i] != new[i]) if e - s < 65536 else e - s
            if len(ranges) >= _MAX_RANGES:
                continue
            rva = x["va"] + s
            row: Dict[str, Any] = {"section": x["name"], "rva": rva, "size": e - s, "old": old[s:min(e, s + 16)].hex(" "),
                                   "new": new[s:min(e, s + 16)].hex(" "), "func": ""}
            if x["exec"]:
                i = bisect.bisect_right(fstarts, rva) - 1
                f = funcs[i] if i >= 0 and rva < funcs[i][1] else None
                if f:
                    changed_funcs.add(f[0])
                    row["func"] = exports.get(f[0]) or f"0x{f[0]:X}"
                empty = old[s:e]
                is_added = f is None and e - s >= 8 and sum(1 for c in empty if c in _PAD) >= 0.9 * len(empty)
                if is_added:
                    added_code += e - s
                row["kind"], row["text"] = _describe_code(old, new, s, e, f[0] - x["va"] if f else None, is_added,
                                                          _jumps_to_added(a, b, new, s, e, x["va"]))
            else:
                row["kind"], row["text"] = _describe_data(x["name"], old, new, s, e)
            ranges.append(row)
        if y["size"] > x["size"] and y["exec"] and any(b.bytes_of(y)[n:]):
            added_code += y["size"] - x["size"]

    rewritten = sum(r["size"] for r in ranges if r["kind"] in ("code", "hook", "jump", "nop", "return"))
    if code_total and (rewritten > 0.5 * code_total or rewritten > max(4096, 0.2 * code_total)):
        return {**out, "level": LEVEL_OTHER, "changed_bytes": changed,
                "summary": _OTHER_VERSION}

    signs: List[str] = []
    new_sections = [s["name"] or "?" for s in b.sections[len(a.sections):]]
    if new_sections:
        signs.append(f"yeni bölüm eklenmiş: {', '.join(new_sections[:4])}")
    if a.entry != b.entry:
        signs.append("programın başlangıç noktası değiştirilmiş")
    ia, ib = a.imports(), b.imports()
    new_dlls = sorted(d for d in ib if d not in ia)
    new_funcs = sorted(f"{d}!{f}" for d in ib if d in ia for f in ib[d] - ia[d])
    if new_dlls:
        signs.append(f"yeni DLL yükletiyor: {', '.join(new_dlls[:5])}")
    if new_funcs:
        signs.append(f"yeni Windows işlevleri kullanıyor: {', '.join(new_funcs[:6])}")
    if b.tls_callbacks() > a.tls_callbacks():
        signs.append("programdan önce çalışan kod eklenmiş (TLS)")
    if added_code:
        signs.append(f"boş alana {added_code} bayt kod yazılmış")
    if b.overlay > a.overlay + 1024:
        signs.append(f"dosyanın sonuna {b.overlay - a.overlay} bayt veri eklenmiş")
    out.update({"changed_bytes": changed, "functions": len(changed_funcs), "has_functions": bool(funcs), "added_code": added_code,
                "signs": signs, "structural": bool(new_sections or new_dlls or a.entry != b.entry or b.tls_callbacks() > a.tls_callbacks()),
                "range_count": len(ranges), "signature_removed": bool(a.cert and not b.cert),
                "ranges": sorted(ranges, key=_weight)[:_SHOWN]})
    if signs:
        return {**out, "level": LEVEL_ADDED, "summary": f"Yama yalnızca kontrol kapatmıyor, dosyaya bir şey de eklemiş ({changed} bayt değişmiş)."}
    if not ranges:
        return {**out, "level": LEVEL_SAME, "summary": "Program kodu ve verisi aynı; yalnızca başlık ya da imza farklı."}
    if changed_funcs:
        return {**out, "level": LEVEL_PATCH, "summary": f"Küçük yama: {len(changed_funcs)} fonksiyonda {changed} bayt değişmiş; yeni kod, bölüm ya da DLL eklenmemiş."}
    return {**out, "level": LEVEL_PATCH, "summary": f"Küçük yama: {changed} bayt değişmiş; yeni kod, bölüm ya da DLL eklenmemiş."}


def _compare_dotnet(a: _Pe, b: _Pe, out: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The comparison of two .NET programs, method by method. None when the bytes should be compared instead: the
    metadata cannot be read, or only the precompiled machine code differs."""
    try:
        x, y = dotnet_diff.Assembly(a.data, a.pe), dotnet_diff.Assembly(b.data, b.pe)
        d = dotnet_diff.compare(x, y)
    except dotnet_diff.NotDotnet:
        return None
    changed, signs = d["changed"], d["signs"]
    if b.overlay > a.overlay + 1024:
        signs.append(f"dosyanın sonuna {b.overlay - a.overlay} bayt veri eklenmiş")
    if not changed and not d["removed"] and not signs:
        if y.native and _same_build(a, b):
            return None
        return {**out, "level": LEVEL_SAME, "summary": "Program kodu aynı; yalnızca kaynaklar, başlık ya da imza farklı."}
    if len(changed) + len(d["removed"]) > max(40, 0.3 * d["methods"]):
        return {**out, "level": LEVEL_OTHER, "summary": _OTHER_VERSION}
    rows = changed + [{"section": ".NET", "rva": 0, "size": 0, "old": "", "new": "", "func": k.split("(", 1)[0][-120:], "kind": "code",
                       "text": "fonksiyon kaldırılmış"} for k in d["removed"]]
    out.update({"functions": len(changed), "has_functions": True, "added_code": len(d["added"]), "signs": signs, "structural": d["structural"],
                "range_count": len(rows), "signature_removed": bool(a.cert and not b.cert), "ranges": sorted(rows, key=_weight)[:_SHOWN]})
    if signs:
        return {**out, "level": LEVEL_ADDED, "summary": f"Yama yalnızca kontrol kapatmıyor, dosyaya bir şey de eklemiş ({len(changed)} .NET fonksiyonu değişmiş)."}
    return {**out, "level": LEVEL_PATCH, "summary": f"Küçük yama: {len(rows)} .NET fonksiyonu değişmiş; yeni kod ya da DLL eklenmemiş."}


_WEIGHT = {"added": 0, "hook": 1, "return": 2, "jump": 3, "nop": 4, "key": 5, "text": 6, "code": 7, "data": 8}


def _weight(r: Dict[str, Any]) -> Tuple[int, int]:
    return _WEIGHT.get(r["kind"], 9), r["rva"]


def _jumps_to_added(a: _Pe, b: _Pe, new: bytes, s: int, e: int, va: int) -> bool:
    """A changed jump or call whose target was empty space, or did not exist, in the original."""
    for i in range(max(0, s - 1), min(e, len(new) - 5)):
        if new[i] not in (0xE8, 0xE9):
            continue
        target = va + i + 5 + struct.unpack_from("<i", new, i + 1)[0]
        sec = b.section_at(target)
        if not sec or not sec["exec"]:
            continue
        old_sec = a.section_at(target)
        if old_sec is None:
            return True
        off = target - old_sec["va"]
        was = a.bytes_of(old_sec)[off:off + 12]
        now = b.bytes_of(sec)[target - sec["va"]:target - sec["va"] + 12]
        if len(was) == 12 and was != now and all(c in _PAD for c in was):
            return True
    return False


# ---------------------------------------------------------------- finding the original inside a package
_BACKUP_RX = re.compile(r"(?i)^(?P<name>.+\.(?:exe|dll|sys|ocx|node|aex|8bf))[._ -]?(?:bak|backup|orig|original|old|org|yedek|_o)\d*$")


def find_pairs(files: List[Dict[str, Any]], limit: int = 8) -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
    """(original, patched) pairs inside one package: name.dll next to name.dll.bak, or the same file name in two folders
    where one copy's signature is intact and the other's is not. files: inventory rows (rel, path, sha256, is_pe, sig)."""
    def leaf(r: Dict[str, Any]) -> str:
        return re.split(r"[\\/]", str(r.get("rel") or ""))[-1].lower()

    def status(r: Dict[str, Any]) -> str:
        return str((r.get("sig") or {}).get("status") or "")
    pes = [r for r in files if r.get("is_pe") and r.get("sha256") and not r.get("missing")]
    by_name: Dict[str, List[Dict[str, Any]]] = {}
    for r in pes:
        m = _BACKUP_RX.match(leaf(r))
        by_name.setdefault(m.group("name").lower() if m else leaf(r), []).append(r)
    out: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
    for group in by_name.values():
        originals = [r for r in group if _BACKUP_RX.match(leaf(r))] or [r for r in group if status(r) == "Valid"]
        for p in group:
            if p in originals or status(p) == "Valid":
                continue
            o = next((r for r in originals if r["sha256"] != p["sha256"]), None)
            if o:
                out.append((o, p))
    return out[:limit]
