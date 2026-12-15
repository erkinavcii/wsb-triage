"""English display text for the Turkish strings the backend writes.

The pipeline keeps writing its findings, stage messages, report lines and API errors in Turkish: tests, the verdict
rules and existing case folders depend on those exact strings. This module translates them only when they are shown,
using the catalog in static/i18n_backend_en.json (the panel's i18n.js reads the same file and does the same matching).

Matching, in order:
  1. the whole text is a catalog entry;
  2. the whole text matches a template ("{0} dosya hazır"); the parts that vary are translated in turn;
  3. pieces of the text match entries (for texts built from several parts).
Anything without a match stays as it is, so an untranslated message is Turkish, never lost or garbled.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

CATALOG_PATH = Path(__file__).resolve().parent / "static" / "i18n_backend_en.json"
LANGS = ("tr", "en")
_PH = re.compile(r"(?<!\{)\{(\d+)\}(?!\})")
_MAX_DEPTH = 2
_MIN_FRAGMENT = 6              # single words ("Kurulum") and short entries only match a whole text, never part of a
                               # file name or path


def normalize_lang(lang: Optional[str]) -> str:
    lang = (lang or "").strip().lower()[:2]
    return lang if lang in LANGS else "tr"


def _literal(text: str) -> str:
    return text.replace("{{", "{").replace("}}", "}")


def _bounded(text: str) -> str:
    """A fragment matches only as whole words: no letter may run on at an end that is itself a letter."""
    return ((r"(?<!\w)" if text[:1].isalnum() else "") + re.escape(text)
            + (r"(?!\w)" if text[-1:].isalnum() else ""))


class Catalog:
    def __init__(self, entries: Iterable[Dict[str, str]]):
        self.exact: Dict[str, str] = {}
        self.patterns: List[Tuple[re.Pattern, Optional[re.Pattern], str, List[int]]] = []
        keyed: List[Tuple[int, int, Tuple[re.Pattern, Optional[re.Pattern], str, List[int]]]] = []
        frag_const: List[Tuple[str, str]] = []
        for e in entries:
            tr, en = str(e.get("tr") or ""), str(e.get("en") or "")
            if not tr or not en:
                continue
            parts = _PH.split(tr)
            if len(parts) == 1:
                lit = _literal(tr)
                self.exact.setdefault(lit, _literal(en))
                if len(lit.strip()) >= _MIN_FRAGMENT and " " in lit.strip():
                    frag_const.append((lit.strip(), _literal(en).strip()))
                continue
            literals, order = parts[0::2], [int(x) for x in parts[1::2]]
            fixed = sum(len(_literal(x).strip()) for x in literals)
            if fixed < 3:
                continue
            body = "(.*?)".join(re.escape(_literal(x)) for x in literals)
            full = re.compile("^" + body + r"\Z", re.S)
            # A template can also sit inside a longer text built from several parts. When it starts or ends with a
            # varying part, that part runs to the start or end of the text.
            starts, ends = bool(literals[0]), bool(literals[-1])
            inner: Optional[re.Pattern] = None
            if starts and ends:
                inner = re.compile(body, re.S)
            elif fixed >= 8:
                rx = body if ends else body[:-len("(.*?)")] + r"(.*)\Z"
                inner = re.compile(rx if starts else "^" + rx, re.S)
            keyed.append((-fixed, len(keyed), (full, inner, en, order)))
        # longest fixed text first, then catalog order: static/i18n.js sorts the same way
        self.patterns = [x[2] for x in sorted(keyed, key=lambda k: (k[0], k[1]))]
        frag_const.sort(key=lambda x: -len(x[0]))
        self.fragments = frag_const
        self._frag_re = re.compile("|".join(_bounded(t) for t, _ in frag_const)) if frag_const else None
        self._frag_map = dict(frag_const)

    def _fill(self, en: str, order: List[int], groups: Tuple[str, ...], depth: int) -> str:
        vals = {n: self.translate(g, depth + 1) for n, g in zip(order, groups)}
        out = _PH.sub(lambda m: vals.get(int(m.group(1)), m.group(0)), en)
        return _literal(out)

    def translate(self, text: Any, depth: int = 0, whole_only: bool = False) -> Any:
        if not isinstance(text, str) or not text.strip() or depth > _MAX_DEPTH:
            return text
        hit = self.exact.get(text)
        if hit is not None:
            return hit
        for full, _inner, en, order in self.patterns:
            m = full.match(text)
            if m:
                return self._fill(en, order, m.groups(), depth)
        if whole_only or depth > 1:
            return text
        out = text
        for _full, inner, en, order in self.patterns:
            if inner is not None and inner.search(out):
                out = inner.sub(lambda m, en=en, order=order: self._fill(en, order, m.groups(), depth), out)
        if self._frag_re is not None:
            out = self._frag_re.sub(lambda m: self._frag_map[m.group(0)], out)
        return out


@lru_cache(maxsize=1)
def catalog() -> Catalog:
    try:
        data = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    return Catalog(data.get("entries") or [])


@lru_cache(maxsize=8192)
def _cached(text: str) -> str:
    return catalog().translate(text)


def translate(text: Any, lang: Optional[str] = "en") -> Any:
    """Translates one backend text for display. Turkish (the default) and non-strings come back unchanged."""
    if normalize_lang(lang) != "en" or not isinstance(text, str):
        return text
    return _cached(text) if len(text) <= 4000 else catalog().translate(text)


# Values under these keys come from the sample or the user (file names, paths, hashes, window titles,
# addresses): they are shown as they are, never "translated".
RAW_KEYS = frozenset({
    "sample", "path", "rel", "name", "file", "sha256", "sha1", "md5", "imphash", "url", "host", "domain", "ip",
    "case_dir", "id", "Title", "Name", "Path", "CommandLine", "cmdline", "cmd", "target", "Target",
    "signer", "family", "value", "strings", "process", "processes", "buttons", "c2",
})


def translate_deep(obj: Any, lang: Optional[str] = "en", skip_keys: frozenset = RAW_KEYS) -> Any:
    """A translated copy of a JSON-like value (lists and dicts are copied; keys are kept)."""
    if normalize_lang(lang) != "en":
        return obj
    if isinstance(obj, str):
        return translate(obj, "en")
    if isinstance(obj, list):
        return [translate_deep(x, lang, skip_keys) for x in obj]
    if isinstance(obj, dict):
        return {k: (v if k in skip_keys else translate_deep(v, lang, skip_keys)) for k, v in obj.items()}
    return obj


_MD_PREFIX = re.compile(r"^(\s*(?:[-*]|#{1,6}|\d+\.)\s+)(.*)$", re.S)


# The report's "[örnek]" tag (reporting.py) sits inside lines that are otherwise names, paths and addresses, so it is
# matched by position: outside a code span, followed by ":", ")" or the end of the line.
_SAMPLE_TAG = re.compile(r" \[örnek\](?=[:)]|\s*$)")


def _translate_sample_tag(line: str) -> str:
    parts = line.split("`")
    for i in range(0, len(parts), 2):
        last = i == len(parts) - 1
        parts[i] = _SAMPLE_TAG.sub(lambda m, p=parts[i], last=last: " [sample]" if last or m.end() < len(p) else m.group(0), parts[i])
    return "`".join(parts)


def translate_markdown_line(line: str, lang: Optional[str] = "en") -> str:
    if normalize_lang(lang) != "en" or not line.strip():
        return line
    line = _translate_sample_tag(line)
    out = catalog().translate(line, whole_only=True)
    if out != line:
        return out
    if line.lstrip().startswith("|") and line.rstrip().endswith("|"):
        cells = line.split("|")
        return "|".join(c if not c.strip() else c.replace(c.strip(), translate(c.strip(), "en")) for c in cells)
    m = _MD_PREFIX.match(line)
    if m:
        return m.group(1) + translate(m.group(2), "en")
    return line


def translate_markdown(text: str, lang: Optional[str] = "en") -> str:
    """Line-by-line translation of a SafeBox Markdown report. Code blocks are left alone."""
    if normalize_lang(lang) != "en":
        return text
    out, in_code = [], False
    for line in text.split("\n"):
        if line.lstrip().startswith("```"):
            in_code = not in_code
            out.append(line)
            continue
        out.append(line if in_code else translate_markdown_line(line, "en"))
    return "\n".join(out)
