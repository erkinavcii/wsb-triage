"""Reports and exports: report.md and report.html (Turkish on disk, English on request), IOC collection with CSV
and STIX 2.1 export, and comparing two analyses.

Moved out of pipeline.py unchanged; pipeline re-exports every name here."""
from __future__ import annotations

import csv
import io
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List
from urllib.parse import urlparse

import backend_i18n as bi
import flare_tools
import patch_diff
from addresses import CLASS_ABUSED, CLASS_UNKNOWN, _NOISE_DOMAIN_CLASSES, _clean_ip, domain_class
from verdict import _extract_fakenet_targets, _flare_files, _pid

if TYPE_CHECKING:
    from pipeline import Job


def _pipeline():
    """The job store (inventory, screenshots) lives in pipeline, which imports this module, so it is looked up
    when a report is written."""
    import pipeline
    return pipeline


def _proc_tree_lines(procs: List[Dict[str, Any]], limit: int = 200) -> List[str]:
    """Markdown list of processes nested under the process that started them. A parent must appear before its child
    (PIDs are reused in long runs); each process is printed once."""
    first: Dict[Any, int] = {}
    for i, p in enumerate(procs):
        first.setdefault(_pid(p.get("Pid")), i)
    kids: Dict[Any, List[int]] = {}
    roots: List[int] = []
    for i, p in enumerate(procs):
        pid, ppid = _pid(p.get("Pid")), _pid(p.get("Ppid"))
        pi = first.get(ppid) if ppid is not None else None
        if pi is not None and pi < i and ppid != pid:
            kids.setdefault(ppid, []).append(i)
        else:
            roots.append(i)
    out: List[str] = []
    seen: set = set()

    def walk(i: int, depth: int) -> None:
        if i in seen or len(out) >= limit:
            return
        seen.add(i)
        p = procs[i]
        flag = " **ŞÜPHELİ**" if p.get("Suspicious") else ""
        cmd = str(p.get("CommandLine") or p.get("Path") or "")[:160].replace("`", "'")
        out.append(f"{'  ' * depth}- {p.get('Name')} ({p.get('Pid')}){flag}" + (f": `{_span(cmd)}`" if cmd else ""))
        for k in kids.get(_pid(p.get("Pid")), []):
            walk(k, depth + 1)
    for r in roots:
        walk(r, 0)
    return out


def _span(x: Any) -> str:
    """Text for inside `code` marks: a backtick in a command line would end the mark and leave the rest as Markdown."""
    return str(x if x is not None else "").replace("`", "'")


def _cell(x: Any) -> str:
    return str(x if x is not None else "").replace("|", "¦")


def _one_line_each(lines: List[str]) -> List[str]:
    """Names, command lines and window titles come from the sample. A line break in one of them would start a new report
    line, which the sample could word as if this program had written it. Fenced code keeps its line breaks."""
    out: List[str] = []
    fenced = False
    for x in lines:
        if x.startswith("```"):
            fenced = not fenced
            out.append(x)
        elif fenced:
            out.append(x)
        else:
            out.append(re.sub(r"[ \t]*[\r\n\v\f\x85\u2028\u2029]+[ \t]*", " ⏎ ", x))
    return out


def write_report(job: Job) -> None:
    s = job.state
    v = s["verdict"]
    L: List[str] = [f"# SafeBox analiz raporu", "", f"- **Örnek:** {s['sample']}", f"- **Tarih:** {s['created']}",
                    f"- **Sonuç seviyesi:** {v['level']}"]
    if v.get("score"):
        L.append(f"- **Puan:** {v['score']}/10 — {v.get('label', '')}" + (" (eksik analiz: " + ", ".join(v.get("not_run") or []) + ")" if v.get("incomplete") else ""))
    L.append("")
    L += ["## Bulgular", ""]
    L += [f"- **KIRMIZI:** {x}" for x in v["red"]] + [f"- CRACK/LİSANS: {x}" for x in v.get("crack") or []] + [f"- NOT: {x}" for x in v["notes"]]
    if v.get("known_good"):
        L.append(f"- BİLGİ (CIRCL NSRL bilinen temiz): {', '.join(v['known_good'][:10])}")
    if not v["red"] and not v["notes"] and not v.get("crack"):
        L.append("- Otomatik kontroller kırmızı bayrak bulmadı. Bu dosyanın temiz olduğunu **kanıtlamaz**.")
    if s.get("mode") == "url":
        uv = s.get("url_vt") or {}
        L += ["", "## Bağlantı analizi", "", f"- **Bağlantı:** {s['sample']}"]
        if uv.get("gui_url"):
            L.append(f"- **VirusTotal:** {uv.get('malicious', 0)} zararlı / {uv.get('suspicious', 0)} şüpheli — {uv['gui_url']}")
        elif uv.get("not_found"):
            L.append("- **VirusTotal:** daha önce taranmamış")
        for d in s.get("downloads") or []:
            L.append(f"- **İndirilen:** {d.get('name')} ({d.get('size', 0)} bayt)" + (" — ana bilgisayarda kayboldu" if d.get("missing") else f" sha256 {d.get('sha256', '')}"))
    if s.get("dropped_files"):
        L += ["", "## Örneğin bıraktığı dosyalar (dışarı alınıp incelendi)", ""]
        L += [f"- {d.get('name')} ({d.get('size', 0)} bayt)" + (" — ana bilgisayarda kayboldu" if d.get("missing") else f" sha256 {d.get('sha256', '')}")
              for d in s["dropped_files"]]
    for d in [x for x in s.get("patch_diffs") or [] if isinstance(x, dict)]:
        L += ["", f"## Yama karşılaştırması: {d.get('rel')}", "", f"- Orijinal: `{_span(d.get('original_rel'))}`", f"- {d.get('summary')}"]
        L += [f"- {x}" for x in d.get("signs") or []]
        L += [f"  - {r.get('section')} +0x{int(r.get('rva') or 0):X}" + (f" ({r['func']})" if r.get("func") else "")
              + f": {r.get('text')} — `{_span(r.get('old'))}` → `{_span(r.get('new'))}`" for r in (d.get("ranges") or [])[:25]]
    if s.get("scriptblocks"):
        L += ["", "## Çalıştırılan PowerShell betikleri (4104, çözülmüş)", ""]
        for i, sb in enumerate(s["scriptblocks"][:30], 1):
            prev = str(sb.get("preview") or "").replace("```", "'" * 3)
            L += [f"### #{i} — pid {sb.get('pid')}, {sb.get('chars')} karakter", "", "```powershell", prev, "```", ""]
    if v.get("families"):
        L += ["", "## Zararlı ailesi ve ayar (CAPE ayıklayıcıları)", ""]
        L += [f"- **{f['family']}** — {f['label']} ({f['source']})" + (f": {', '.join(f['c2'])}" if f.get("c2") else "")
              for f in v["families"]]
    if v.get("composite"):
        L += ["", "## Birleşik kurallar (farklı türde kanıtların birlikte görüldüğü)", ""]
        L += [f"- **{c['title']}** ({'kırmızı' if c['level'] == 'red' else 'not'}): " + "; ".join(c.get("evidence") or [])
              for c in v["composite"]]
    if v.get("attack"):
        L += ["", "## MITRE ATT&CK teknikleri", ""]
        L += [f"- [{t['id']}]({t['url']}) {t['name']} ({t['tactic']}) — {t['evidence']}" for t in v["attack"]]
    flare_files = _flare_files(s)
    too_big = (s.get("flare") or {}).get("too_big") or []
    if flare_files or too_big:
        L += ["", f"## Yetenekler ve gizlenmiş metinler (capa {flare_tools.CAPA_VERSION} / FLOSS {flare_tools.FLOSS_VERSION})", ""]
        if too_big:
            L += [f"- {len(too_big)} imzasız program {flare_tools.CAPA_MAX_BYTES // (1024 * 1024)} MB'tan büyük olduğu için incelenmedi "
                  f"(bu araçlar büyük dosyalarda saatler sürebilir): " + ", ".join(too_big[:8]), ""]
        for f in flare_files:
            capa, floss = f.get("capa") or {}, f.get("floss") or {}
            L.append(f"### {f.get('label')}")
            if capa.get("status") == "done":
                groups = capa.get("groups") or {}
                L.append(f"- capa: {len(capa.get('capabilities') or [])} yetenek"
                         + (". Karara giren gruplar: " + "; ".join(f"{flare_tools.GROUP_LABELS.get(k, k)} ({', '.join(v_[:3])})"
                                                                   for k, v_ in groups.items()) if groups else ""))
            elif capa.get("status"):
                L.append(f"- capa: {capa.get('status')} {capa.get('error') or ''}".rstrip())
            if floss.get("status") == "done":
                L.append(f"- FLOSS: {floss.get('total', 0)} gizlenmiş metin"
                         + (f"; adresler: {', '.join(floss.get('urls')[:10])}" if floss.get("urls") else "")
                         + ("; kural eşleşmeleri: " + ", ".join(str(x.get("category")) for x in floss.get("findings") or [])
                            if floss.get("findings") else ""))
            elif floss.get("status"):
                L.append(f"- FLOSS: {floss.get('status')} {floss.get('error') or ''}".rstrip())
            L.append("")
    inv = s.get("inventory") or {}
    L += ["", "## Envanter", "", f"{inv.get('files', 0)} dosya, {inv.get('pe', 0)} çalıştırılabilir, {inv.get('unsigned', 0)} imzasız, "
          f"{inv.get('hash_mismatch', 0)} imzası bozuk, {inv.get('missing', 0)} kayıp.", ""]
    L += ["## VirusTotal", "", "| Dosya | Durum | Zararlı | Etiket | Link |", "|---|---|---|---|---|"]
    for e in s.get("vt") or []:
        r = e.get("result") or {}
        mal = f"{r['stats']['malicious']}/{r['stats']['total']}" if r else "-"
        intel = e.get("intel") or {}
        lbl = (r.get("suggested_threat_label", "") if r else "") or intel.get("summary", "") or ("CIRCL NSRL (bilinen temiz)" if intel.get("known_good") else "")
        L.append(f"| {_cell(e['rel'])} | {_cell(e['status'])} | {mal} | {_cell(lbl)} | [VT]({e['gui_url']}) |")
    L += ["", "## Statik analiz (en riskli 15)", ""]
    yara_rows: List[str] = []
    for st in (s.get("static") or [])[:15]:
        L.append(f"- **{st['rel']}** — risk {st['risk_score']}/100, imza: {(st.get('signature') or {}).get('status')}; " + "; ".join(st.get("risk_reasons", [])[:4]))
        pe = st.get("pe_info") or {}
        if pe.get("is_pe"):
            pe_bits = [x for x in (
                pe.get("architecture"),
                f"derleme: {pe['compile_time']}" if pe.get("compile_time") else "",
                f"import: {pe.get('total_imports', 0)}",
                f"imphash: `{pe['imphash']}`" if pe.get("imphash") else "",
                ".NET (CLR)" if pe.get("is_dotnet") else "",
                f"Overlay: {round(pe['overlay']['size'] / 1048576, 2)} MB" if pe.get("overlay") else "",
            ) if x]
            if pe_bits:
                L.append(f"  - PE: {' | '.join(pe_bits)}")
        if st.get("interesting_ips"):
            L.append(f"  - Dizge içi IP'ler: `{_span(', '.join(st['interesting_ips'][:10]))}`")
        if st.get("deobfuscated_snippets"):
            L.append(f"  - Çözülen gizli komut ({len(st['deobfuscated_snippets'])}): `{_span(st['deobfuscated_snippets'][0].get('decoded', '')[:140])}`")
        for ym in st.get("yara_matches") or []:
            yara_rows.append(f"- **{st['rel']}** → `{ym.get('rule')}` ({ym.get('severity')}): {ym.get('description', '')}")
    if yara_rows:
        L += ["", "### YARA eşleşmeleri", ""] + yara_rows
    b = s.get("behavior")
    if b:
        L += ["", "## Sandbox davranışı", "", f"- Çalıştırılan: `{_span(b.get('Target'))}` ({b.get('RunMode')})",
              f"- İzleme: {b.get('Started')} → {b.get('Ended')}", f"- Ağ kaydı: {b.get('CaptureStatus')}",
              f"- Yerel ağ engeli: {(b.get('LanBlock') or {}).get('Status')}" + (" — **KALDIRILMAYA ÇALIŞILDI**" if (b.get('LanBlock') or {}).get('Tampered') else ""), ""]
        sections = [("Yem dosya (honeyfile) uyarıları", b.get("HoneyfileAlerts")),
                    ("Defender değişiklikleri", (b.get("Defender") or {}).get("Added")), ("Defender tespitleri", (b.get("Defender") or {}).get("ThreatsDetected")),
                    ("Yeni servisler", (b.get("Persistence") or {}).get("Services")), ("Yeni sürücüler", (b.get("Persistence") or {}).get("Drivers")),
                    ("Çöken programlar (Windows hata kayıtları)", b.get("Crashes")),
                    ("Çözülmüş HTTPS istekleri", [f"{f.get('method')} {f.get('url')} → {f.get('status')} (gönderilen {f.get('req_bytes')} bayt)"
                                                  for f in ((b.get("Https") or {}).get("flows") or [])[:100] if isinstance(f, dict)]),
                    ("Bellek dökümü YARA eşleşmeleri", [f"{h.get('rule')} — {h.get('proc')} (pid {h.get('pid')})"
                                                      + (" — temiz Windows Gezgini'nde de var" if h.get("in_baseline") else "")
                                                      for h in b.get("MemoryYara") or [] if isinstance(h, dict)]),
                    ("Yeni zamanlanmış görevler", (b.get("Persistence") or {}).get("Tasks")), ("Otomatik başlatma kayıtları", (b.get("Persistence") or {}).get("RunKeys")),
                    ("Başlangıç klasörü", (b.get("Persistence") or {}).get("Startup")),
                    ("WMI kalıcılık abonelikleri", (b.get("Persistence") or {}).get("WmiSubscriptions")),
                    ("COM hijacking kayıtları", (b.get("Persistence") or {}).get("ComHijacks")),
                    ("AppInit / LogonScript", (b.get("Persistence") or {}).get("AppInitDlls")),
                    ("BITS görevleri", (b.get("Persistence") or {}).get("BitsJobs")),
                    ("Ayarı değişen mevcut servisler", (b.get("Persistence") or {}).get("ServicesChanged")),
                    ("PowerShell profilleri", (b.get("Persistence") or {}).get("PsProfiles")),
                    ("Active Setup kayıtları", (b.get("Persistence") or {}).get("ActiveSetup")),
                    ("Diğer sistem değişiklikleri (az bilinen başlatma noktaları, sertifikalar, kullanıcılar, güvenlik ayarları)",
                     (b.get("Persistence") or {}).get("Hidden")),
                    ("Otomatik başlayan yeni programların imzası",
                     [f"{x.get('Name')} — {x.get('Path') or '?'} — {x.get('SigStatus')} {x.get('Signer') or ''}".strip()
                      for x in b.get("AutostartFiles") or [] if isinstance(x, dict)]),
                    ("hosts eklenen satırlar", (b.get("Hosts") or {}).get("Added")),
                    ("hosts silinen satırlar", (b.get("Hosts") or {}).get("Removed")),
                    ("Güvenlik duvarı kuralları", (b.get("Firewall") or {}).get("Added")),
                    ("Yeni dinleyici portlar (TCP)", (b.get("Network") or {}).get("NewListening")),
                    ("Bellek taraması bulguları (MemoryFindings)", b.get("MemoryFindings")),
                    ("FakeNet yakalanan istekler", b.get("FakeNetRequests")),
                    ("Otomatik kurulum tıklamaları (AutoClicks)", b.get("AutoClicks")),
                    ("Süre sonunda açık kalan pencereler", [f"{w.get('Process')} '{w.get('Title')}' — düğmeler: {', '.join(w.get('Buttons') or []) or 'yok'}"
                                                            for w in b.get("PendingWindows") or [] if isinstance(w, dict)]),
                    ("Yeni çalıştırılabilir dosyalar", (b.get("Files") or {}).get("NewExecutables")),
                    ("Değiştirilen çalıştırılabilir dosyalar", (b.get("Files") or {}).get("ModifiedExecutables"))]
        if b.get("Partial"):
            L += ["- **Eksik izleme:** sandbox izlemesi yarıda kaldı; aşağıda yalnızca o ana kadar kaydedilenler var, son kontroller yapılamadı.", ""]
        for title, items in sections:
            items = items or []
            if b.get("Partial") and not items:
                continue                     # not checked: an empty list would read as "nothing found"
            L.append(f"### {title} ({len(items)})")
            L += [f"- `{_span(x)}`" for x in items[:60]] + [""]
        tree_lines = _proc_tree_lines([p for p in b.get("Processes") or [] if isinstance(p, dict) and p.get("InTree") is True])
        if tree_lines:
            L += ["### Örneğin süreç ağacı", ""] + tree_lines + [""]
        L.append("### İşlemler")
        for p in (b.get("Processes") or [])[:150]:
            flag = (" **ŞÜPHELİ**" if p.get("Suspicious") else "") + (" [örnek]" if p.get("InTree") else "")
            L.append(f"- {p.get('FirstSeen')} {p.get('Name')} ({p.get('Pid')}){flag}: `{_span((p.get('CommandLine') or '')[:220])}`")
        L += ["", "### TCP bağlantıları"]
        for c in ((b.get("Network") or {}).get("Connections") or [])[:150]:
            L.append(f"- {c.get('FirstSeen')} {c.get('Process')} → {c.get('Remote')}:{c.get('Port')}" + (" [örnek]" if c.get("FromSample") else ""))
    shots = _pipeline().list_screenshots(job)
    if shots:
        L += ["", f"### Sandbox ekran görüntüleri ({len(shots)})", ""] + [f"- `output/screenshots/{name}`" for name in shots]
    net = s.get("network")
    if net:
        def _ptag(row):
            ps = row.get("processes") or []
            if not ps:
                return ""
            return f" (`{_span(', '.join(ps[:3]))}`" + (" [örnek]" if row.get("from_sample") else "") + ")"
        L += ["", "## Ağ özeti (tshark)", "", "### DNS"] + [f"- {d['name']} ×{d['count']}{_ptag(d)} — {d['class']}" for d in net["dns"][:100]]
        L += ["", "### TLS / QUIC SNI"] + [f"- {d['name']} ×{d['count']}{_ptag(d)} — {d['class']}" for d in net["sni"][:100]]
        L += ["", "### HTTP"] + [f"- {h['method']} http://{h['host']}{h['uri']}{_ptag(h)} — {h['class']}" for h in net["http"][:100]]
        if net.get("tls_clients"):
            L += ["", "### TLS istemci parmak izleri (JA4 / JA3)"]
            L += [f"- `{_span(c.get('ja4') or '-')}` / `{_span(c.get('ja3') or '-')}` ×{c.get('count')}{_ptag(c)} — {', '.join(c.get('servers') or [])[:200]}"
                  + (f" — **{c['known']}**" if c.get("known") else "") for c in net["tls_clients"][:30]]
        if net.get("udp_targets"):
            L += ["", "### UDP hedefleri"] + [f"- {u['target']} ×{u['count']}{_ptag(u)}" for u in net["udp_targets"][:60]]
        if net.get("doh_domains"):
            L += ["", "### Tespit edilen DoH sunucuları"] + [f"- `{d}`" for d in net["doh_domains"]]
    addr = s.get("addresses") or {}
    if addr.get("dormant") or addr.get("runtime_only"):
        L += ["", "## Kod ↔ trafik karşılaştırması", "",
              f"Dosyalarda {addr.get('in_code', 0)} adres geçiyor, {addr.get('matched', 0)} tanesine sandbox'ta bağlanıldı "
              "(Microsoft / Adobe / telemetri adresleri hariç). Bu listeler tek başına bulgu değildir.", ""]
        if addr.get("dormant"):
            L += ["### Kodda geçen ama hiç bağlanılmayan adresler",
                  "Yedek komuta sunucusu ya da yalnızca belli koşulda (tarih, ülke, sandbox dışı) çalışan bağlantı olabilir.", ""]
            L += [f"- `{d['host']}` — {d['class']} — {'; '.join(d.get('sources') or [])}" for d in addr["dormant"][:80]]
        if addr.get("runtime_only"):
            L += ["", "### Örneğin bağlandığı ama hiçbir dosyada geçmeyen adresler",
                  "Adres çalışırken çözülmüş ya da başka bir yerden (Pastebin, Telegram...) alınmış olabilir.", ""]
            L += [f"- `{d['host']}` — {d['class']}" + (f" ← {', '.join(d['processes'])}" if d.get("processes") else "")
                  for d in addr["runtime_only"][:80]]
    L += ["", "## Sınırlar", "", "- Zararlılar sandbox'ı fark edip sessiz kalabilir veya izleme süresinden uzun bekleyebilir.",
          "- Windows arka plan trafiği kayda karışır; 'gürültü' sınıflandırması tahmindir.", "- Temiz sonuç riski azaltır, güvenli olduğunu kanıtlamaz."]
    L = _one_line_each(L)
    (job.case_dir / "report.md").write_text("\n".join(L), encoding="utf-8")
    write_html_report(job, L)


def _render_plain_bold(text: str) -> str:
    """Escapes HTML everywhere while converting **bold** spans safely."""
    out: List[str] = []
    pos = 0
    for m in re.finditer(r"\*\*([^*]+)\*\*", text):
        out.append(escape_html(text[pos:m.start()]))
        out.append(f"<strong>{escape_html(m.group(1))}</strong>")
        pos = m.end()
    out.append(escape_html(text[pos:]))
    return "".join(out)


def _render_inline_md(text: str) -> str:
    """Safely converts `code` and **bold** spans while HTML-escaping all text segments."""
    out: List[str] = []
    pos = 0
    for m in re.finditer(r"`([^`]+)`", text):
        out.append(_render_plain_bold(text[pos:m.start()]))
        out.append(f"<code>{escape_html(m.group(1))}</code>")
        pos = m.end()
    out.append(_render_plain_bold(text[pos:]))
    return "".join(out)


def write_html_report(job: Job, md_lines: List[str]) -> None:
    """Generates a standalone, self-contained HTML report with all dynamic content escaped."""
    (job.case_dir / "report.html").write_text(render_html_report(job, md_lines), encoding="utf-8")


_HTML_REPORT_WORDS = {
    "tr": {"title": "SafeBox Analiz Raporu", "result": "SONUÇ", "red": "KIRMIZI", "note": "NOT"},
    "en": {"title": "SafeBox Analysis Report", "result": "RESULT", "red": "RED", "note": "NOTE"},
}


def render_html_report(job: Job, md_lines: List[str], lang: str = "tr") -> str:
    """The HTML report for the Turkish Markdown lines of report.md. lang="en" translates each line for display;
    the Markdown file itself stays Turkish."""
    lang = bi.normalize_lang(lang)
    words = _HTML_REPORT_WORDS[lang]
    s = job.state
    v = s.get("verdict", {})
    lvl = v.get("level", "pending")
    badge_color = {"red": "#ef4444", "yellow": "#f59e0b", "green": "#10b981", "pending": "#64748b"}.get(lvl, "#64748b")

    html_parts: List[str] = []
    in_table = False
    in_list = False

    def close_blocks(keep_table: bool = False, keep_list: bool = False) -> None:
        nonlocal in_table, in_list
        if in_table and not keep_table:
            in_table = False
            html_parts.append("</tbody></table></div>")
        if in_list and not keep_list:
            in_list = False
            html_parts.append("</ul>")

    def render_cell(c: str) -> str:
        m = re.fullmatch(r"\[([^\]]+)\]\(([^)]+)\)", c.strip())
        if m and re.fullmatch(r"https?://[^\s<>\"]+", m.group(2), re.I):
            return f'<a href="{escape_html(m.group(2))}" target="_blank" rel="noopener noreferrer">{escape_html(m.group(1))}</a>'
        return escape_html(c)

    for raw_line in md_lines:
        raw_s = raw_line.strip()
        if raw_s.startswith("- **KIRMIZI:**") or raw_s.startswith("- NOT:"):
            close_blocks()
            red = raw_s.startswith("- **KIRMIZI:**")
            text = bi.translate(raw_s[14:].strip() if red else raw_s[6:].strip(), lang)
            if red:
                html_parts.append(f'<div class="item-red"><b>🚨 {words["red"]}:</b> {escape_html(text)}</div>')
            else:
                html_parts.append(f'<div class="item-note"><b>ℹ️ {words["note"]}:</b> {escape_html(text)}</div>')
            continue
        line = bi.translate_markdown_line(raw_line, lang)
        line_s = line.strip()
        if line_s.startswith("|") and line_s.endswith("|"):
            cells = [c.strip() for c in line_s.strip("|").split("|")]
            if all(set(c) <= set("-: ") for c in cells):
                continue
            close_blocks(keep_table=True)
            if not in_table:
                in_table = True
                html_parts.append('<div class="table-wrap"><table>')
                row_html = "".join(f"<th>{escape_html(c)}</th>" for c in cells)
                html_parts.append(f"<thead><tr>{row_html}</tr></thead><tbody>")
            else:
                row_html = "".join(f"<td>{render_cell(c)}</td>" for c in cells)
                html_parts.append(f"<tr>{row_html}</tr>")
            continue

        is_bullet = line_s.startswith("- ")
        if is_bullet:
            close_blocks(keep_list=True)
            if not in_list:
                in_list = True
                html_parts.append("<ul>")
            depth = min(6, (len(line) - len(line.lstrip(" "))) // 2)
            html_parts.append(f"<li class=\"d{depth}\">{_render_inline_md(line_s[2:])}</li>" if depth else f"<li>{_render_inline_md(line_s[2:])}</li>")
            continue

        close_blocks()
        if line_s.startswith("# "):
            html_parts.append(f"<h1>{escape_html(line_s[2:])}</h1>")
        elif line_s.startswith("## "):
            html_parts.append(f"<h2>{escape_html(line_s[3:])}</h2>")
        elif line_s.startswith("### "):
            html_parts.append(f"<h3>{escape_html(line_s[4:])}</h3>")
        elif line_s:
            html_parts.append(f"<p>{_render_inline_md(line_s)}</p>")

    close_blocks()

    body_html = "\n".join(html_parts)
    html = f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
  <meta charset="UTF-8">
  <title>{words["title"]} - {escape_html(Path(s.get('sample', 'sample')).name)}</title>
  <style>
    body {{ background: #0b0f19; color: #e2e8f0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; padding: 2rem; max-width: 1000px; margin: 0 auto; line-height: 1.5; }}
    h1 {{ color: #38bdf8; border-bottom: 1px solid #1e293b; padding-bottom: 0.5rem; }}
    h2 {{ color: #94a3b8; margin-top: 1.5rem; border-bottom: 1px solid #1e293b; padding-bottom: 0.3rem; }}
    h3 {{ color: #cbd5e1; margin-top: 1rem; }}
    .badge {{ display: inline-block; padding: 0.25rem 0.75rem; border-radius: 9999px; font-weight: bold; background: {badge_color}22; color: {badge_color}; border: 1px solid {badge_color}66; margin-bottom: 1rem; }}
    .item-red {{ background: rgba(239, 68, 68, 0.15); border: 1px solid rgba(239, 68, 68, 0.4); color: #fca5a5; padding: 0.5rem 0.75rem; border-radius: 8px; margin: 0.3rem 0; font-size: 0.9rem; }}
    .item-note {{ background: rgba(245, 158, 11, 0.15); border: 1px solid rgba(245, 158, 11, 0.4); color: #fde68a; padding: 0.5rem 0.75rem; border-radius: 8px; margin: 0.3rem 0; font-size: 0.9rem; }}
    code {{ background: #1e293b; color: #38bdf8; padding: 0.15rem 0.3rem; border-radius: 4px; font-family: Consolas, monospace; font-size: 0.85em; }}
    ul {{ padding-left: 1.25rem; margin: 0.4rem 0; }}
    li {{ margin: 0.25rem 0; }}
    li.d1 {{ margin-left: 1.2rem; }} li.d2 {{ margin-left: 2.4rem; }} li.d3 {{ margin-left: 3.6rem; }} li.d4 {{ margin-left: 4.8rem; }} li.d5, li.d6 {{ margin-left: 6rem; }}
    .table-wrap {{ overflow-x: auto; margin: 1rem 0; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.85rem; }}
    th, td {{ padding: 0.5rem; text-align: left; border: 1px solid #1e293b; }}
    th {{ background: #111827; color: #94a3b8; }}
    a {{ color: #38bdf8; text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
  </style>
</head>
<body>
  <div class="badge">{words["result"]}: {escape_html(lvl.upper())}</div>
  {body_html}
</body>
</html>"""
    return html


def escape_html(s: Any) -> str:
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#39;")


_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _csv_safe(val: Any) -> str:
    s = str(val or "")
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _stix_escape(val: Any) -> str:
    return str(val or "").replace("\\", "\\\\").replace("'", "\\'")


def collect_iocs(job: Job, include_noise: bool = False) -> List[Dict[str, Any]]:
    """Extracts deduplicated file hashes, domains, IPs, and URLs from job state & inventory."""
    s = job.snapshot()
    found: Dict[tuple, Dict[str, Any]] = {}

    def add(ioc_type: str, value: str, source: str, classification: str = "",
            context: str = "", malicious: bool = False) -> None:
        v = str(value or "").strip()
        if not v:
            return
        norm = v.lower() if ioc_type in ("sha256", "domain", "ipv4", "ipv6") else v
        key = (ioc_type, norm)
        cur = found.get(key)
        if cur is None:
            found[key] = {
                "type": ioc_type,
                "value": norm if ioc_type in ("sha256", "domain", "ipv4", "ipv6") else v,
                "source": source,
                "classification": classification,
                "context": context[:300],
                "malicious": bool(malicious),
            }
            return
        if malicious:
            cur["malicious"] = True
        if source and source not in cur["source"].split(", "):
            cur["source"] = f"{cur['source']}, {source}"
        if classification and classification not in cur["classification"]:
            cur["classification"] = f"{cur['classification']}; {classification}" if cur["classification"] else classification
        if context and context not in cur["context"] and len(cur["context"]) < 240:
            cur["context"] = f"{cur['context']} | {context}"[:300] if cur["context"] else context[:300]

    # 0. C2 addresses from extracted malware configs (CAPE parsers): always malicious
    for f in (s.get("verdict") or {}).get("families") or []:
        for c in f.get("c2") or []:
            ctx = f"{f.get('family')} ayarı — {f.get('label')}"
            if str(c).lower().startswith(("http://", "https://")):
                add("url", c, "config", "zararlı ailesi C2", ctx, malicious=True)
                continue
            host = str(c).rsplit(":", 1)[0] if re.search(r":\d{1,5}$", str(c)) else str(c)
            add("ipv4" if _clean_ip(host) else "domain", host, "config", "zararlı ailesi C2", ctx, malicious=True)

    # 1. File hashes (inventory + static + VT + sandbox dropped hashes)
    orig_sha = (s.get("inventory") or {}).get("original_sha256")
    if orig_sha and _SHA256_RE.fullmatch(orig_sha.lower()):
        add("sha256", orig_sha.lower(), "sample", "Orijinal örnek", Path(s.get("sample", "")).name)

    inv = _pipeline()._load_inventory(job)
    for rec in inv.get("files") or []:
        sha = (rec.get("sha256") or "").strip().lower()
        if _SHA256_RE.fullmatch(sha):
            sig_st = ((rec.get("sig") or {}).get("status")) or ""
            add("sha256", sha, "sample", f"İmza: {sig_st}" if sig_st else "Envanter",
                rec.get("rel", ""), malicious=(sig_st == "HashMismatch"))

    for st in s.get("static") or []:
        sha = (st.get("sha256") or (st.get("hashes") or {}).get("sha256") or "").strip().lower()
        if _SHA256_RE.fullmatch(sha):
            score = int(st.get("risk_score") or 0)
            yara = [m.get("rule") for m in (st.get("yara_matches") or []) if m.get("rule")]
            cls = f"Risk {score}/100" + (f" [YARA: {', '.join(yara[:3])}]" if yara else "")
            add("sha256", sha, "static", cls, st.get("rel", ""),
                malicious=(score >= 50 or bool(yara)))
        for ip_raw in st.get("interesting_ips") or []:
            ip_part = str(ip_raw).strip().rsplit(":", 1)[0] if ":" in str(ip_raw) else str(ip_raw).strip()
            ip_obj = _clean_ip(ip_part)
            if ip_obj and not (ip_obj.is_unspecified or ip_obj.is_loopback or ip_obj.is_multicast):
                itype = "ipv6" if ip_obj.version == 6 else "ipv4"
                add(itype, str(ip_obj), "static", "Statik dizge içi IP", f"{st.get('rel', '')} ({ip_raw})")
        for u in st.get("interesting_urls") or []:
            u = str(u).strip()
            if u.startswith(("http://", "https://")):
                host = (urlparse(u).hostname or "").lower().rstrip(".")
                dcls = domain_class(host) if host else CLASS_UNKNOWN
                if host and (include_noise or dcls not in _NOISE_DOMAIN_CLASSES):
                    add("domain", host, "static", dcls, f"URL içinde: {st.get('rel', '')}",
                        malicious=(dcls == CLASS_ABUSED))
                if include_noise or not host or dcls not in _NOISE_DOMAIN_CLASSES:
                    add("url", u, "static", dcls, st.get("rel", ""), malicious=(dcls == CLASS_ABUSED))

    for e in s.get("vt") or []:
        sha = (e.get("sha256") or "").strip().lower()
        if _SHA256_RE.fullmatch(sha):
            r = e.get("result") or {}
            mal = int((r.get("stats") or {}).get("malicious") or 0) if r else 0
            tot = int((r.get("stats") or {}).get("total") or 0) if r else 0
            intel = e.get("intel") or {}
            intel_mal = bool(intel.get("malicious") or (intel.get("threatfox") or {}).get("found"))
            lbl = (r.get("suggested_threat_label") if r else "") or intel.get("summary") or e.get("status") or ""
            cls = f"VT {mal}/{tot} ({lbl})" if tot else f"VT/İstihbarat: {lbl}"
            add("sha256", sha, "vt", cls, e.get("rel", ""), malicious=(mal > 0 or intel_mal))

    b = s.get("behavior") or {}
    for d in (b.get("Files") or {}).get("DroppedHashes") or []:
        if not isinstance(d, dict):
            continue
        sha = str(d.get("SHA256") or "").strip().lower()
        if _SHA256_RE.fullmatch(sha):
            add("sha256", sha, "dropped", "Sandbox'ta yeni oluşturulan dosya", str(d.get("Path") or ""))

    # 2. Domains & URLs from network summary + sandbox DNS cache
    net = s.get("network") or {}
    for entry in (net.get("dns") or []) + (net.get("sni") or []):
        dom = str(entry.get("name") or "").strip().lower().rstrip(".")
        if not dom or _clean_ip(dom):
            continue
        dcls = entry.get("class") or domain_class(dom)
        if include_noise or dcls not in _NOISE_DOMAIN_CLASSES:
            add("domain", dom, "network", dcls, f"×{entry.get('count', 1)}",
                malicious=(dcls == CLASS_ABUSED))

    for row in net.get("http") or []:
        host = str(row.get("host") or "").strip().lower().rstrip(".")
        uri = str(row.get("uri") or "")
        method = str(row.get("method") or "GET")
        dcls = row.get("class") or (domain_class(host) if host else CLASS_UNKNOWN)
        if host and not _clean_ip(host) and (include_noise or dcls not in _NOISE_DOMAIN_CLASSES):
            add("domain", host, "network", dcls, f"HTTP {method}", malicious=(dcls == CLASS_ABUSED))
        if host and (include_noise or dcls not in _NOISE_DOMAIN_CLASSES):
            add("url", f"http://{host}{uri}", "network", dcls, f"HTTP {method}",
                malicious=(dcls == CLASS_ABUSED))

    for dns_row in (b.get("Network") or {}).get("DnsCache") or []:
        if not isinstance(dns_row, dict):
            continue
        dom = str(dns_row.get("Name") or "").strip().lower().rstrip(".")
        if not dom or _clean_ip(dom):
            continue
        dcls = domain_class(dom)
        if include_noise or dcls not in _NOISE_DOMAIN_CLASSES:
            add("domain", dom, "behavior", dcls, f"DnsCache -> {dns_row.get('Data') or ''}",
                malicious=(dcls == CLASS_ABUSED))

    fn_domains, fn_urls = _extract_fakenet_targets(b.get("FakeNetRequests") or [])
    for dom in fn_domains:
        dcls = domain_class(dom)
        if include_noise or dcls not in _NOISE_DOMAIN_CLASSES:
            add("domain", dom, "fakenet", dcls, "FakeNet tuzağı", malicious=(dcls == CLASS_ABUSED))
    for u in fn_urls:
        host = (urlparse(u).hostname or "").lower().rstrip(".")
        dcls = domain_class(host) if host else CLASS_UNKNOWN
        if include_noise or not host or dcls not in _NOISE_DOMAIN_CLASSES:
            add("url", u, "fakenet", dcls, "FakeNet tuzağı", malicious=(dcls == CLASS_ABUSED))

    # 3. IP addresses from sandbox connections + tshark SYN targets
    for conn in (b.get("Network") or {}).get("Connections") or []:
        if not isinstance(conn, dict):
            continue
        ip_obj = _clean_ip(conn.get("Remote"))
        if not ip_obj or ip_obj.is_unspecified or ip_obj.is_loopback or ip_obj.is_multicast:
            continue
        from_sample = bool(conn.get("FromSample"))
        if (ip_obj.is_private or ip_obj.is_link_local) and not (include_noise or from_sample):
            continue
        itype = "ipv6" if ip_obj.version == 6 else "ipv4"
        proc = str(conn.get("Process") or "")
        port = conn.get("Port") or ""
        cls = "Yerel/LAN (örnek)" if (ip_obj.is_private or ip_obj.is_link_local) else ("Örnek bağlantısı" if from_sample else "Dış IP")
        add(itype, str(ip_obj), "behavior", cls, f"{proc}:{port}".strip(":"), malicious=from_sample)

    for tgt in net.get("tcp_targets") or []:
        raw_t = str(tgt.get("target") or "")
        ip_part = raw_t.rsplit(":", 1)[0] if ":" in raw_t else raw_t
        ip_obj = _clean_ip(ip_part)
        if not ip_obj or ip_obj.is_unspecified or ip_obj.is_loopback or ip_obj.is_multicast:
            continue
        if (ip_obj.is_private or ip_obj.is_link_local) and not include_noise:
            continue
        itype = "ipv6" if ip_obj.version == 6 else "ipv4"
        add(itype, str(ip_obj), "network", "Dış IP (SYN)", f"{raw_t} ×{tgt.get('count', 1)}")

    order = {"sha256": 0, "domain": 1, "ipv4": 2, "ipv6": 3, "url": 4}
    return sorted(found.values(), key=lambda x: (not x["malicious"], order.get(x["type"], 9), x["value"]))


def _ioc_text(text: Any, lang: str) -> str:
    """IOC source / classification / context for display: each comma-separated part translated on its own."""
    text = str(text or "")
    if bi.normalize_lang(lang) != "en" or not text:
        return text
    return ", ".join(bi.translate(part, "en") for part in text.split(", "))


def export_iocs_csv(job: Job, include_noise: bool = False, lang: str = "tr") -> str:
    """Exports extracted job IOCs as formula-safe CSV text."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["type", "value", "malicious", "source", "classification", "context"])
    for item in collect_iocs(job, include_noise=include_noise):
        val = item["value"] if item["type"] in ("sha256", "domain", "ipv4", "ipv6") else _csv_safe(item["value"])
        w.writerow([
            item["type"],
            val,
            "true" if item["malicious"] else "false",
            _csv_safe(_ioc_text(item["source"], lang)),
            _csv_safe(_ioc_text(item["classification"], lang)),
            _csv_safe(_ioc_text(item["context"], lang)),
        ])
    return buf.getvalue()


def export_iocs_stix(job: Job, include_noise: bool = False, lang: str = "tr") -> Dict[str, Any]:
    """Exports extracted job IOCs as a STIX 2.1 Bundle dictionary."""
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    identity_id = f"identity--{uuid.uuid5(uuid.NAMESPACE_URL, 'safebox-analyzer:identity')}"
    objects: List[Dict[str, Any]] = [{
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": ts,
        "modified": ts,
        "name": "SafeBox Analyzer",
        "identity_class": "system",
    }]
    for item in collect_iocs(job, include_noise=include_noise):
        t, v = item["type"], item["value"]
        esc_v = _stix_escape(v)
        if t == "sha256":
            pattern = f"[file:hashes.'SHA-256' = '{esc_v}']"
        elif t == "domain":
            pattern = f"[domain-name:value = '{esc_v}']"
        elif t == "ipv4":
            pattern = f"[ipv4-addr:value = '{esc_v}']"
        elif t == "ipv6":
            pattern = f"[ipv6-addr:value = '{esc_v}']"
        elif t == "url":
            pattern = f"[url:value = '{esc_v}']"
        else:
            continue
        ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'{job.id}:{t}:{v}')}"
        labels = [_ioc_text(x, lang) for x in (item["source"], item["classification"]) if x]
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": ts,
            "modified": ts,
            "valid_from": ts,
            "created_by_ref": identity_id,
            "name": f"{t}: {v[:120]}",
            "description": _ioc_text(item["context"] or item["classification"], lang),
            "pattern": pattern,
            "pattern_type": "stix",
            "pattern_version": "2.1",
            "indicator_types": ["malicious-activity"] if item["malicious"] else ["anomalous-activity"],
            "confidence": 85 if item["malicious"] else 40,
            "labels": labels[:6],
        })
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(uuid.NAMESPACE_URL, f'safebox-bundle:{job.id}')}",
        "objects": objects,
    }


_PATCH_PAIRS_MAX = 12
_PATCH_PAIRS_SEC = 45


def _patch_pairs(b_files: Dict[str, Dict[str, Any]], t_files: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Program files that differ between the two analyses, compared byte by byte. A crack's folder rarely has the same
    layout as the installed program, so a file is also matched by its name when only one original has that name."""
    def leaf(rel: Any) -> str:
        return re.split(r"[\\/]", str(rel or ""))[-1].lower()
    names: Dict[str, List[Dict[str, Any]]] = {}
    for r in b_files.values():
        names.setdefault(leaf(r.get("rel")), []).append(r)
    known = {r.get("sha256") for r in b_files.values()}
    out: List[Dict[str, Any]] = []
    end = time.time() + _PATCH_PAIRS_SEC
    for k, tr in sorted(t_files.items()):
        if not tr.get("is_pe") or tr.get("sha256") in known:
            continue
        same_name = names.get(leaf(tr.get("rel"))) or []
        br = b_files.get(k) or (same_name[0] if len(same_name) == 1 else None)
        if not br or not br.get("is_pe"):
            continue
        if len(out) >= _PATCH_PAIRS_MAX or time.time() > end:
            break
        try:
            res = patch_diff.compare(Path(str(br.get("path"))), Path(str(tr.get("path"))))
        except (ValueError, OSError):
            continue                          # deleted since, or not a readable program file
        out.append({"rel": tr.get("rel", ""), "original_rel": br.get("rel", ""), **res})
    return out


def compare_jobs(base_job: Job, target_job: Job) -> Dict[str, Any]:
    """Computes static, signature, YARA, behavioral, and network deltas from base (official) to target (patched/crack)."""
    b_st = base_job.snapshot()
    t_st = target_job.snapshot()

    def _inv_map(job: Job) -> Dict[str, Dict[str, Any]]:
        inv = _pipeline()._load_inventory(job)
        out_map: Dict[str, Dict[str, Any]] = {}
        for rec in inv.get("files") or []:
            rel = str(rec.get("rel") or "").strip()
            if rel:
                out_map[rel.lower()] = rec
        return out_map

    b_files = _inv_map(base_job)
    t_files = _inv_map(target_job)
    added_files: List[Dict[str, Any]] = []
    removed_files: List[str] = []
    modified_files: List[Dict[str, Any]] = []

    for k, tr in sorted(t_files.items()):
        br = b_files.get(k)
        t_sig = ((tr.get("sig") or {}).get("status")) or "Unknown"
        if br is None:
            added_files.append({"rel": tr.get("rel", ""), "size": tr.get("size", 0), "sha256": tr.get("sha256", ""), "sig": t_sig})
        else:
            b_sha = (br.get("sha256") or "").lower()
            t_sha = (tr.get("sha256") or "").lower()
            b_sig = ((br.get("sig") or {}).get("status")) or "Unknown"
            if b_sha and t_sha and b_sha != t_sha:
                modified_files.append({
                    "rel": tr.get("rel", ""),
                    "base_sha256": b_sha,
                    "target_sha256": t_sha,
                    "base_sig": b_sig,
                    "target_sig": t_sig,
                    "sig_broken": (b_sig == "Valid" and t_sig != "Valid") or t_sig == "HashMismatch",
                })
    for k, br in sorted(b_files.items()):
        if k not in t_files:
            removed_files.append(str(br.get("rel") or ""))
    patch_diffs = _patch_pairs(b_files, t_files)

    b_static = {str(x.get("rel") or "").lower(): x for x in (b_st.get("static") or [])}
    t_static = {str(x.get("rel") or "").lower(): x for x in (t_st.get("static") or [])}
    static_deltas: List[Dict[str, Any]] = []
    for k, ts in sorted(t_static.items()):
        bs = b_static.get(k) or {}
        b_score = int(bs.get("risk_score") or 0)
        t_score = int(ts.get("risk_score") or 0)
        b_yara = {m.get("rule") for m in (bs.get("yara_matches") or []) if m.get("rule")}
        t_yara = [m.get("rule") for m in (ts.get("yara_matches") or []) if m.get("rule") and m.get("rule") not in b_yara]
        b_reasons = set(bs.get("risk_reasons") or [])
        new_reasons = [r for r in (ts.get("risk_reasons") or []) if r not in b_reasons]
        if (not bs and t_score >= 20) or (t_score > b_score) or t_yara:
            static_deltas.append({
                "rel": ts.get("rel", ""),
                "base_score": b_score if bs else None,
                "target_score": t_score,
                "score_delta": t_score - b_score,
                "new_yara": t_yara,
                "new_reasons": new_reasons[:5],
            })
    static_deltas.sort(key=lambda x: (-len(x["new_yara"]), -x["score_delta"], -x["target_score"]))

    b_beh = b_st.get("behavior") or {}
    t_beh = t_st.get("behavior") or {}

    def _diff_list(b_items, t_items) -> List[str]:
        bset = {str(x) for x in (b_items or [])}
        seen = set()
        res = []
        for x in (t_items or []):
            s_val = str(x)
            if s_val not in bset and s_val not in seen:
                seen.add(s_val)
                res.append(s_val)
        return res

    b_per, t_per = b_beh.get("Persistence") or {}, t_beh.get("Persistence") or {}
    behavior_diff = {
        "has_behavior_both": bool(b_beh and t_beh),
        "services": _diff_list(b_per.get("Services"), t_per.get("Services")),
        "drivers": _diff_list(b_per.get("Drivers"), t_per.get("Drivers")),
        "tasks": _diff_list(b_per.get("Tasks"), t_per.get("Tasks")),
        "runkeys": _diff_list((b_per.get("RunKeys") or []) + (b_per.get("Startup") or []), (t_per.get("RunKeys") or []) + (t_per.get("Startup") or [])),
        "wmi_subscriptions": _diff_list(b_per.get("WmiSubscriptions"), t_per.get("WmiSubscriptions")),
        "com_hijacks": _diff_list(b_per.get("ComHijacks"), t_per.get("ComHijacks")),
        "appinit_dlls": _diff_list(b_per.get("AppInitDlls"), t_per.get("AppInitDlls")),
        "bits_jobs": _diff_list(b_per.get("BitsJobs"), t_per.get("BitsJobs")),
        "hidden_changes": _diff_list(b_per.get("Hidden"), t_per.get("Hidden")),
        "ps_profiles": _diff_list(b_per.get("PsProfiles"), t_per.get("PsProfiles")),
        "defender": _diff_list((b_beh.get("Defender") or {}).get("Added") or [], (t_beh.get("Defender") or {}).get("Added") or []),
        "hosts": _diff_list((b_beh.get("Hosts") or {}).get("Added"), (t_beh.get("Hosts") or {}).get("Added")),
        "hosts_removed": _diff_list((b_beh.get("Hosts") or {}).get("Removed"), (t_beh.get("Hosts") or {}).get("Removed")),
        "firewall": _diff_list((b_beh.get("Firewall") or {}).get("Added"), (t_beh.get("Firewall") or {}).get("Added")),
        "dropped_executables": _diff_list((b_beh.get("Files") or {}).get("NewExecutables"), (t_beh.get("Files") or {}).get("NewExecutables")),
        "modified_executables": _diff_list((b_beh.get("Files") or {}).get("ModifiedExecutables"), (t_beh.get("Files") or {}).get("ModifiedExecutables")),
        "new_listening": _diff_list((b_beh.get("Network") or {}).get("NewListening"), (t_beh.get("Network") or {}).get("NewListening")),
        "honeyfile_alerts": _diff_list(b_beh.get("HoneyfileAlerts"), t_beh.get("HoneyfileAlerts")),
        "memory_findings": _diff_list(b_beh.get("MemoryFindings"), t_beh.get("MemoryFindings")),
        "fakenet_requests": _diff_list(b_beh.get("FakeNetRequests"), t_beh.get("FakeNetRequests")),
        "suspicious_processes": _diff_list(
            [f"{p.get('Name')}: {p.get('CommandLine') or ''}" for p in (b_beh.get("Processes") or []) if isinstance(p, dict) and p.get("Suspicious")],
            [f"{p.get('Name')}: {p.get('CommandLine') or ''}" for p in (t_beh.get("Processes") or []) if isinstance(p, dict) and p.get("Suspicious")],
        ),
    }

    b_iocs = collect_iocs(base_job)
    t_iocs = collect_iocs(target_job)
    b_net_vals = {(x["type"], x["value"]) for x in b_iocs if x["type"] in ("domain", "ipv4", "ipv6")}
    extra_domains = [x for x in t_iocs if x["type"] == "domain" and ("domain", x["value"]) not in b_net_vals]
    extra_ips = [x for x in t_iocs if x["type"] in ("ipv4", "ipv6") and (x["type"], x["value"]) not in b_net_vals]

    highlights: List[str] = []
    if modified_files:
        broken = sum(1 for m in modified_files if m["sig_broken"])
        highlights.append(f"{len(modified_files)} dosya resmi sürümden farklı hash'e sahip" + (f" ({broken} imzası bozulmuş/HashMismatch)" if broken else "") + ".")
    if added_files:
        highlights.append(f"Hedef pakette resmi sürüme ek {len(added_files)} yeni dosya var.")
    for d in [x for x in patch_diffs if x["level"] in ("added", "patch")][:6]:
        highlights.append(f"Yamalı dosya '{d['rel']}' orijinaliyle karşılaştırıldı: {d['summary']}")
        highlights += [f"Yamalı dosya '{d['rel']}': {x}" for x in d["signs"][:6]]
    if static_deltas:
        yara_hits = sum(len(d["new_yara"]) for d in static_deltas)
        highlights.append(f"{len(static_deltas)} dosyada statik risk artışı" + (f" ve {yara_hits} yeni YARA eşleşmesi" if yara_hits else "") + ".")
    pers_cnt = sum(len(behavior_diff[k]) for k in (
        "services", "drivers", "tasks", "runkeys", "wmi_subscriptions", "com_hijacks", "appinit_dlls", "bits_jobs", "ps_profiles", "hidden_changes",
        "defender", "firewall", "modified_executables", "new_listening", "honeyfile_alerts", "memory_findings", "fakenet_requests",
    ))
    if pers_cnt:
        highlights.append(f"Hedef sandbox'ta fazladan {pers_cnt} kalıcılık/güvenlik/davranış farkı bıraktı.")
    if extra_domains or extra_ips:
        highlights.append(f"Hedef fazladan {len(extra_domains)} alan adı ve {len(extra_ips)} IP ile iletişim kurdu.")

    return {
        "base": {"id": base_job.id, "sample": b_st.get("sample", ""), "verdict": (b_st.get("verdict") or {}).get("level", "pending")},
        "target": {"id": target_job.id, "sample": t_st.get("sample", ""), "verdict": (t_st.get("verdict") or {}).get("level", "pending")},
        "highlights": highlights,
        "files": {
            "modified": modified_files[:100],
            "added": added_files[:100],
            "removed": removed_files[:100],
        },
        "patch_diffs": patch_diffs,
        "static_deltas": static_deltas[:40],
        "behavior_diff": behavior_diff,
        "network_diff": {
            "extra_domains": extra_domains[:100],
            "extra_ips": extra_ips[:100],
        },
    }
