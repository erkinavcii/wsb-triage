"""Verdict engine: turns what a job collected into red flags, notes, crack signs, a 1-10 score, ATT&CK techniques
and combined rules.

Moved out of pipeline.py unchanged; pipeline re-exports every name here, so pipeline.compute_verdict and the other
names keep working."""
from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import behavior_checks
import flare_tools
from addresses import CLASS_ABUSED, CLASS_CLOUD, CLASS_UNKNOWN, _NOISE_DOMAIN_CLASSES, _clean_ip, _config_c2, domain_class
from jsonfiles import read_untrusted_json

if TYPE_CHECKING:
    from pipeline import Job


_INSTALLER_NAME_RX = re.compile(r"^(set-?up|install)", re.I)


# Disc menus (autoplay/autorun) only show an "Install" button, often custom-drawn so it cannot be auto-clicked;
# the real installer they would start is picked first when there is one.
_LAUNCHER_NAME_RX = re.compile(r"^(autorun|autoplay|start)", re.I)


# mitmproxy's local capture mode loads the WinDivert packet driver from its own unpacked bundle. Only that exact
# location is ignored (and only when HTTPS decryption was on): malware ships WinDivert too, from elsewhere.
_MITM_DRIVER_RX = re.compile(r"^WinDivert\s*\|\s*(\\\?\?\\)?[A-Z]:\\Users\\[^\\]+\\AppData\\Local\\Temp\\_MEI[0-9a-z]+\\"
                             r"mitmproxy_windows\\WinDivert64\.sys$", re.I)


# File types the monitor opens in Edge ($EdgeExts in Inside-Sandbox.ps1).
_EDGE_TARGET_RX = re.compile(r"\.(html?|xhtml|shtml|svg|pdf|mht|mhtml)$", re.I)


_BASELINE_NOTE = ("aynı metinler örnek başlamadan önce alınan temiz Windows Gezgini'nin belleğinde de var; "
                  "Windows ortamından geliyor, tek başına kanıt değil")


# Browser / embedded-browser engines keep credential-store paths and similar strings in memory by design.
_BROWSER_ENGINE_RX = re.compile(r"^(msedge|chrome|firefox|brave|opera|msedgewebview2|cefsharp\.browsersubprocess|"
                                r"cephtmlengine|cef.*|.*helper|electron|code)$", re.I)


# Script engines hold these patterns in their own memory: a clean, idle powershell.exe matched 6 of our rules
# (LSASS dump, AMSI bypass, hidden download, Defender exclusion, .NET loader, patch artifacts) when dumped.
# Memory hits inside them are notes; what the script itself does is judged from the script and its command lines.
_SCRIPT_ENGINE_RX = re.compile(r"^(powershell|pwsh|powershell_ise|cmd|wscript|cscript|mshta|python|pythonw|node|java|javaw)$",
                               re.I)


_ENGINE_NOTE = "betik motorunun kendi belleğinde bu kalıplar normalde de bulunur; tek başına kanıt değil"


SEVERE_RX = re.compile(r"trojan|stealer|backdoor|\brat\b|miner|coinmin|xmrig|redline|lumma|vidar|raccoon|stealc|agenttesla|remcos|njrat|asyncrat|dropper|downloader|ransom|spyware|banker|infostealer", re.I)


TOOL_RX = re.compile(r"hacktool|riskware|crack|keygen|patch|pua|pup|activator|kms", re.I)


_FAKENET_FILE_EXT_SKIP = (
    ".exe", ".dll", ".sys", ".ps1", ".bat", ".cmd", ".vbs", ".js",
    ".txt", ".log", ".json", ".xml", ".html", ".php", ".asp", ".aspx", ".zip", ".msi", ".arpa",
)


_URL_RX = re.compile(r"https?://[^\s\"'<>]+", re.I)


_HOST_HDR_RX = re.compile(r"\bHost:\s*([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)", re.I)


_DOM_TOK_RX = re.compile(r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b", re.I)


# "HTTP GET /gate.php HTTP/1.1 | Host=evil.example" as the monitor's FakeNet writes it
_FAKENET_WEB_RX = re.compile(r"^(?P<kind>HTTPS?) [A-Z]+ (?P<path>/\S*)(?: HTTP/[\d.]+)? \| Host=(?P<host>[A-Za-z0-9_.:-]*)$")


def _extract_fakenet_targets(items: List[str]) -> tuple[List[str], List[str]]:
    """Extracts deduplicated domains and URLs from FakeNetRequests log lines."""
    domains: List[str] = []
    urls: List[str] = []
    seen_d: set = set()
    seen_u: set = set()

    def _add_dom(raw_d: str) -> None:
        dom = raw_d.strip().lower().rstrip(".")
        if not dom or dom in seen_d or _clean_ip(dom):
            return
        seen_d.add(dom)
        domains.append(dom)

    for raw in items or []:
        # what the sample sent (body, browser name) is not an address: "Mozilla/5.0" used to end up in the IOC list
        s = re.split(r"\s\|\s(?:UA|Body\(\d+\))=", str(raw or "").strip(), maxsplit=1)[0]
        if not s:
            continue
        web = _FAKENET_WEB_RX.match(s)
        if web:
            host = web.group("host").lower().rstrip(".")
            if host:
                _add_dom(re.sub(r":\d+$", "", host))
                u = f"{web.group('kind').lower()}://{host}{web.group('path')}"
                if u not in seen_u:
                    seen_u.add(u)
                    urls.append(u)
            continue
        for u in _URL_RX.findall(s):
            if u not in seen_u:
                seen_u.add(u)
                urls.append(u)
            host = (urlparse(u).hostname or "").lower().rstrip(".")
            if host:
                _add_dom(host)
        for hm in _HOST_HDR_RX.findall(s):
            _add_dom(hm)
        for tok in _DOM_TOK_RX.findall(s):
            tl = tok.lower()
            if _clean_ip(tl) or tl.endswith(_FAKENET_FILE_EXT_SKIP) or tl.rsplit(".", 1)[-1].isdigit():
                continue
            _add_dom(tl)
    return domains, urls


_WSB_NOISE_SERVICE_RX = re.compile(
    r"^IsolationSession(?:_[0-9a-f]+)?\s*\|\s*(?:Manual|Auto|Disabled)\s*\|\s*"
    r"C:\\Windows\\system32\\svchost\.exe\s+-k\s+IsolationSession\s+-p$",
    re.I,
)


_WSB_NOISE_DROPPED_RX = re.compile(
    r"\\AppData\\Local\\Packages\\MicrosoftWindows\.Client\.CBS_cw5n1h2txyewy\\LocalState\\EBWebView\\",
    re.I,
)


def _is_wsb_noise_service(svc: str) -> bool:
    return bool(_WSB_NOISE_SERVICE_RX.match(str(svc or "").strip()))


# Start-mode flips Windows Sandbox itself makes on every run (seen on Win11 25H2): BITS Manual -> Auto.
# Matched on the exact service name AND the exact Windows command line; a changed binary path is never noise.
_WSB_NOISE_MODE_CHANGE_RX = re.compile(
    r"^BITS\s*\|\s*\w+\s*\|\s*C:\\Windows\\System32\\svchost\.exe\s+-k\s+netsvcs\s+-p$", re.I)


def _is_wsb_noise_mode_change(change: str) -> bool:
    """BITS or Windows Sandbox's own IsolationSession service changing only its start mode. Both sides must be the
    same service with the exact Windows command line, so a swapped binary is never noise."""
    old_l, _, new_l = str(change or "").partition(" -> ")
    old_l, new_l = old_l.strip(), new_l.strip()
    if old_l.split("|", 1)[0].strip().lower() != new_l.split("|", 1)[0].strip().lower():
        return False
    return any(rx.match(old_l) and rx.match(new_l) for rx in (_WSB_NOISE_MODE_CHANGE_RX, _WSB_NOISE_SERVICE_RX))


# Defender moves its services to the folder of its new version when it updates itself (seen live). Same service, same
# program and arguments, only the version folder differs. A note, not noise: a program with admin rights can write there.
_DEFENDER_UPDATE_RX = re.compile(
    r'^(?P<name>\w+)\s*\|\s*\w+\s*\|\s*(?P<head>"?[A-Z]:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\)\d[\d.]*(-\d+)?'
    r'(?P<rest>\\\w+\.exe"?(\s[^\\]*)?)$', re.I)
_DEFENDER_DRIVER_RX = re.compile(r"^[A-Z]:\\Windows\\System32\\drivers\\wd\\\w+\.sys$", re.I)


def _is_defender_update(change: str) -> bool:
    old_l, _, new_l = str(change or "").partition(" -> ")
    old, new = _DEFENDER_UPDATE_RX.match(old_l.strip()), _DEFENDER_UPDATE_RX.match(new_l.strip())
    return bool(old and new) and all(old[k].lower() == new[k].lower() for k in ("name", "head", "rest"))


# Windows 11's own tip/notification tasks ("SoftLanding"): created per user, with no action. A task with an action
# under the same folder is not noise.
_WSB_NOISE_TASK_RX = re.compile(r"^\\SoftLanding\\S-1-5-21-[\d-]+\\SoftLanding\w*Task[\w{}-]*\s*\|?\s*$", re.I)


def _is_wsb_noise_task(task: str) -> bool:
    return bool(_WSB_NOISE_TASK_RX.match(str(task or "").strip()))


def _is_windows_bits_job(job_line: str) -> bool:
    """BITS jobs Windows starts by itself (e.g. 'Font Download' from fs.microsoft.com). Every URL of the job must be
    a Microsoft-only host; anything else stays a red flag."""
    urls = [u.strip() for u in str(job_line or "").split(" | ")[-1].split(",") if u.strip()]
    if not urls:
        return False
    for u in urls:
        host = (urlparse(u).hostname or "").lower()
        if not host or domain_class(host) != "Windows/Microsoft (gürültü)":
            return False
    return True


def _is_wsb_noise_dropped_file(path: str) -> bool:
    return bool(_WSB_NOISE_DROPPED_RX.search(str(path or "")))


# Crack / license tampering: expected for cracked software, so it gets its own (orange) list instead of red.
# A finding only lands there when the same file shows no real-malware signal; otherwise it stays red, so malware
# cannot hide by also looking like a crack.
CRACK_YARA_RULES = {"SafeBox_License_Service_Tamper", "SafeBox_Patch_Keygen_Artifacts"}


CRACK_FORMAT_CATEGORIES = {"Kurulum / Lisans Müdahale Betiği"}


CRACK_SPOOF_TYPES = {"vendor_impersonation"}


def _file_has_malware_signals(st: Dict[str, Any]) -> bool:
    """True if a statically analysed file shows something beyond crack/license tampering."""
    for ym in st.get("yara_matches") or []:
        if ym.get("rule") not in CRACK_YARA_RULES and str(ym.get("severity") or "").lower() in ("critical", "high"):
            return True
    if any(f.get("severity") == "critical" for f in st.get("string_findings") or []):
        return True
    for ff in st.get("format_findings") or []:
        if ff.get("category") not in CRACK_FORMAT_CATEGORIES and str(ff.get("severity") or "").lower() in ("critical", "high"):
            return True
    for sf in st.get("spoof_flags") or []:
        if sf.get("type") not in CRACK_SPOOF_TYPES and str(sf.get("severity") or "").lower() in ("critical", "high"):
            return True
    return False


def _crack_points(st: Dict[str, Any]) -> int:
    """Static score points that come only from crack/license-tampering findings of this file."""
    pts = 0
    for sf in st.get("spoof_flags") or []:
        if sf.get("type") in CRACK_SPOOF_TYPES:
            pts += int(sf.get("points") or 0)
    for ff in st.get("format_findings") or []:
        if ff.get("category") in CRACK_FORMAT_CATEGORIES:
            pts += int(ff.get("points") or 0)
    crack_yara = sum(int(ym.get("score") or 15) for ym in st.get("yara_matches") or [] if ym.get("rule") in CRACK_YARA_RULES)
    pts += min(45, crack_yara)
    sig_status = (st.get("signature") or {}).get("status")
    is_pe = bool((st.get("pe_info") or {}).get("is_pe")) or st.get("extension") == ".msi"
    if pts and is_pe and sig_status not in ("Valid", "HashMismatch", None):
        pts += 20          # "unsigned" is part of the same repack story when the file is crack-flagged
    return pts


_MEM_URL_RX = re.compile(r"https?://([A-Za-z0-9][A-Za-z0-9.-]*)", re.I)


_EDGE_SHORTCUT_RX = re.compile(r"\\Microsoft Edge( Beta| Dev| Canary)?\.lnk$", re.I)


_MEM_SKIP_CLASSES = {"Windows/Microsoft (gürültü)", "Yerel (gürültü)", "Adobe", "Hata raporlama / telemetri"}


def _split_memory_findings(items: List[Any]) -> Tuple[List[str], List[str], List[str]]:
    """Memory scan hits -> (red, url notes, script-engine notes). Indicator strings (Telegram bot API, Discord webhook,
    mimikatz, AMSI ...) and URLs on abused services are red. Windows/Adobe URLs are dropped: Windows 11 keeps
    Spotlight/Bing wallpaper links in every console process, so cmd.exe running a harmless .bat 'had' bing.com in
    memory. Other URLs are only a note. Indicator strings inside script engines (powershell.exe, cmd.exe ...) are
    notes: the engines contain names like AmsiScanBuffer / NtUnmapViewOfSection themselves."""
    red_items: List[str] = []
    url_items: List[str] = []
    engine_items: List[str] = []
    for x in items:
        text = str(x)
        tag = re.match(r"^\[([^:\]]+)", text)
        body = re.sub(r"^\[[^\]]*\]\s*", "", text)
        m = _MEM_URL_RX.match(body)
        if not m:
            base = tag.group(1).rsplit(".", 1)[0] if tag else ""
            if tag and (_SCRIPT_ENGINE_RX.match(base) or _BROWSER_ENGINE_RX.match(base)):
                engine_items.append(text)
            else:
                red_items.append(text)
            continue
        cls = domain_class(m.group(1))
        if cls in _MEM_SKIP_CLASSES:
            continue
        if tag and _BROWSER_ENGINE_RX.match(tag.group(1).rsplit(".", 1)[0]) and cls != CLASS_ABUSED:
            continue                     # a browser's memory is full of web addresses (docs, ads, CDNs)
        (red_items if cls == CLASS_ABUSED else url_items).append(text)
    return red_items, url_items, engine_items


# Windows exception codes and fast-fail codes (0xc0000409 + P9) seen in crash records, in plain words.
_CRASH_CODES = {
    "c0000005": "geçersiz bellek erişimi",
    "c0000409": "Windows'un güvenlik kontrolü programı durdurdu",
    "c0000374": "bellek (heap) bozulması",
    "c00000fd": "yığın taşması",
    "c000001d": "geçersiz işlemci komutu",
    "e0434352": ".NET istisnası",
    "80000003": "kesme noktası",
}


_FAST_FAIL = {
    2: "yığın taşması koruması (stack cookie) tetiklendi",
    5: "geçersiz parametre",
    7: "program kendini acil kapattı",
    10: "Control Flow Guard ihlali: izin verilmeyen bir adrese dolaylı çağrı",
}


_CRASH_RX = re.compile(r"^(?P<app>\S+)\s.*?\| module (?P<mod>[^|]+?) \| code 0x(?P<code>[0-9a-f]+)"
                       r"(?: \| fastfail (?P<ff>\d+))?.*?\| x(?P<n>\d+)", re.I)


def _crash_note(crashes: List[Any], has_crack: bool) -> str:
    """Programs that crashed during the run (Windows crash records). Not a malware sign by itself: shown so a
    "it closed when I opened an image" run explains itself in the report."""
    parts, cfg = [], False
    total = 0
    for x in crashes:
        m = _CRASH_RX.match(str(x))
        if not m:
            parts.append(str(x)[:160])
            total += 1
            continue
        n = int(m.group("n"))
        total += n
        code = m.group("code").lower()
        why = _CRASH_CODES.get(code, "")
        if m.group("ff"):
            ff = int(m.group("ff"))
            why = _FAST_FAIL.get(ff, f"fast-fail kodu {ff}")
            cfg = cfg or ff == 10
        parts.append(f"{m.group('app')} {n} kez ({m.group('mod').strip()}, 0x{code}" + (f": {why}" if why else "") + ")")
    if not parts:
        return ""
    text = f"Çalışma sırasında programlar çöktü ({total} çökme): " + "; ".join(parts[:5]) + "."
    if cfg:
        text += (" Control Flow Guard ihlali genelde bellekte ya da dosyada yamalanmış/kancalanmış kodda görülür"
                 + ("; bu pakette crack bulguları da var, yama bu sürümle uyumsuz olabilir." if has_crack else "."))
    return text


# Verdict message -> MITRE ATT&CK technique. Matched on the finding texts this module writes (Turkish) and on
# YARA rule names. Order matters only for the evidence shown (first matching finding).
_ATTACK_MAP: List[Tuple[str, str, str, str]] = [
    (r"Defender|AMSI_ETW|Defender_Exclusion", "T1562.001", "Impair Defenses: Disable or Modify Tools", "Defense Evasion"),
    (r"güvenlik duvarı kuralı|Yerel ağ engeli sandbox içinde kaldırıldı", "T1562.004", "Impair Defenses: Disable or Modify System Firewall", "Defense Evasion"),
    (r"Uzantı/Biçim kandırmacası|Sahte üretici", "T1036", "Masquerading", "Defense Evasion"),
    (r"HashMismatch|imzası bozuk|çalıştırılabilir dosya değiştirildi", "T1554", "Compromise Host Software Binary", "Persistence"),
    (r"yeni servis|servis ele geçirme|yeni sürücü", "T1543.003", "Create or Modify System Process: Windows Service", "Persistence"),
    (r"zamanlanmış görev", "T1053.005", "Scheduled Task/Job: Scheduled Task", "Persistence"),
    (r"otomatik başlatma kaydı|Başlangıç klasörüne", "T1547.001", "Boot or Logon Autostart: Registry Run Keys / Startup Folder", "Persistence"),
    (r"sonuç dosyasını izleyici yazmamış", "T1565.001", "Data Manipulation: Stored Data Manipulation", "Impact"),
    (r"Yama yalnızca kontrol kapatmıyor", "T1554", "Compromise Host Software Binary", "Persistence"),
    (r"kök sertifika", "T1553.004", "Subvert Trust Controls: Install Root Certificate", "Defense Evasion"),
    (r"az bilinen bir başlatma noktası", "T1547", "Boot or Logon Autostart Execution", "Persistence"),
    (r"\(UAC\) atlatmakta", "T1548.002", "Abuse Elevation Control: Bypass User Account Control", "Privilege Escalation"),
    (r"Windows korumaları gevşetildi", "T1562.001", "Impair Defenses: Disable or Modify Tools", "Defense Evasion"),
    (r"Uzak masaüstü \(RDP\)", "T1021.001", "Remote Services: Remote Desktop Protocol", "Lateral Movement"),
    (r"\(portproxy\)", "T1090.001", "Proxy: Internal Proxy", "Command and Control"),
    (r"kullanıcı hesabı oluşturuldu", "T1136.001", "Create Account: Local Account", "Persistence"),
    (r"kaldırılamayan uzantı", "T1176", "Browser Extensions", "Persistence"),
    (r"uzaktan erişim programı", "T1219", "Remote Access Software", "Command and Control"),
    (r"Active Setup", "T1547.014", "Boot or Logon Autostart: Active Setup", "Persistence"),
    (r"WMI olay aboneliği|Persistence_WMI", "T1546.003", "Event Triggered Execution: WMI Event Subscription", "Persistence"),
    (r"AppInit_DLLs", "T1546.010", "Event Triggered Execution: AppInit DLLs", "Persistence"),
    (r"PowerShell profil", "T1546.013", "Event Triggered Execution: PowerShell Profile", "Persistence"),
    (r"COM sınıfı", "T1546.015", "Event Triggered Execution: Component Object Model Hijacking", "Persistence"),
    (r"BITS arka plan", "T1197", "BITS Jobs", "Defense Evasion"),
    (r"UAC_Bypass", "T1548.002", "Abuse Elevation Control: Bypass User Account Control", "Privilege Escalation"),
    (r"Process_Hollowing", "T1055.012", "Process Injection: Process Hollowing", "Defense Evasion"),
    (r"DotNet_Memory_Loader", "T1620", "Reflective Code Loading", "Defense Evasion"),
    (r"şüpheli komut satırı|PowerShell_Hidden_Download|Reverse_Shell", "T1059.001", "Command and Scripting Interpreter: PowerShell", "Execution"),
    (r"Yem dosya|honeyfile|Credential_Stealer|hassas sistem/kimlik", "T1555.003", "Credentials from Password Stores: Web Browsers", "Credential Access"),
    (r"LSASS", "T1003.001", "OS Credential Dumping: LSASS Memory", "Credential Access"),
    (r"Clipboard_Hijacker", "T1115", "Clipboard Data", "Collection"),
    (r"sohbet API|Chat_Webhook|kötüye kullanılan servise", "T1102", "Web Service", "Command and Control"),
    (r"DNS-over-HTTPS", "T1572", "Protocol Tunneling", "Command and Control"),
    (r"Ransomware_Shadow", "T1490", "Inhibit System Recovery", "Impact"),
    (r"Crypto_Miner", "T1496", "Resource Hijacking", "Impact"),
    (r"License_Service_Tamper|Lisans Müdahale", "T1489", "Service Stop", "Impact"),
    # capa capability groups (notes) and combined rules
    (r"Süreç enjeksiyonu|enjeksiyon deseni", "T1055", "Process Injection", "Defense Evasion"),
    (r"parola ya da kart verisi|Bilgi çalma zinciri", "T1555", "Credentials from Password Stores", "Credential Access"),
    (r"Tuş kaydı", "T1056.001", "Input Capture: Keylogging", "Collection"),
    (r"Sanal makine / antivirüs tespiti|sandbox'ı fark", "T1497", "Virtualization/Sandbox Evasion", "Defense Evasion"),
    (r"Kurtarmayı engelleme|Fidye yazılımı deseni", "T1486", "Data Encrypted for Impact", "Impact"),
    (r"Bilgi çalma zinciri", "T1041", "Exfiltration Over C2 Channel", "Exfiltration"),
    (r"İndirip çalıştırma", "T1105", "Ingress Tool Transfer", "Command and Control"),
    (r"bıraktığı programı otomatik başlatmaya", "T1547.001", "Boot or Logon Autostart: Registry Run Keys / Startup Folder", "Persistence"),
    (r"FLOSS:|gizlediği adrese", "T1027", "Obfuscated Files or Information", "Defense Evasion"),
    # documents and small files (doc_inspect.py)
    (r"Office Makro|Excel 4\.0 Makrosu", "T1059.005", "Command and Scripting Interpreter: Visual Basic", "Execution"),
    (r"Office Harici Şablon", "T1221", "Template Injection", "Defense Evasion"),
    (r"Belge İçi Komut \(DDE\)", "T1559.002", "Inter-Process Communication: Dynamic Data Exchange", "Execution"),
    (r"Denklem Düzenleyici", "T1203", "Exploitation for Client Execution", "Execution"),
    (r"HTML İçinde Saklı|HTML içinde saklı dosya", "T1027.006", "Obfuscated Files or Information: HTML Smuggling", "Defense Evasion"),
    (r"ClickFix", "T1204.004", "User Execution: Malicious Copy and Paste", "Execution"),
    (r"Kısayol Komutu|Gömülü Çalıştırılabilir", "T1204.002", "User Execution: Malicious File", "Execution"),
    (r"Parola İsteyen Yerel Sayfa|E-posta Eki", "T1566.001", "Phishing: Spearphishing Attachment", "Initial Access"),
    (r"Uzak Dosyayı Açan|Uzak Paylaşıma", "T1187", "Forced Authentication", "Credential Access"),
    (r"iç arşiv şifreli", "T1027.013", "Obfuscated Files or Information: Encrypted/Encoded File", "Defense Evasion"),
]


# Honeyfile reads by a program the user opened by hand inside the sandbox (seen live while analysing a Photoshop
# installer: the user opened Edge from the desktop, and Edge read Chrome's "Local State" decoy). The monitor tags each
# read with the reader's pid; such a reader is outside the sample's process tree and was started from the desktop.
_HONEY_READER_RX = re.compile(r"\bread by ([^\s()]+) pid=(\d+)\)", re.I)
# Programs that run scripts or start other programs: a read by one of these always stays red, wherever it came from
# (a sample can start them outside its own tree, through WMI, a scheduled task or the shell).
_NEVER_USER_READERS = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
    "msiexec.exe", "wmic.exe", "certutil.exe", "bitsadmin.exe", "schtasks.exe", "python.exe", "pythonw.exe", "node.exe",
    "java.exe", "javaw.exe", "explorer.exe", "dllhost.exe", "svchost.exe", "conhost.exe", "taskhostw.exe",
    "wmiprvse.exe", "runtimebroker.exe", "sihost.exe", "installutil.exe", "msbuild.exe", "regasm.exe", "regsvcs.exe",
    "forfiles.exe", "pcalua.exe", "hh.exe", "cmstp.exe", "odbcconf.exe", "esentutl.exe", "unknown",
}
# Browser switches that hand the browser to another program or hide it. Nobody opens a browser from the desktop with
# these; malware does (through explorer.exe, so the browser looks user-opened) to read cookies and saved logins.
# Chromium on Windows accepts "--x", "-x" and "/x". --user-data-dir is left out: Edge's own child processes carry it.
_AUTOMATED_BROWSER_RX = re.compile(
    r"(?:^|[\s\"'])(?:--?|/)(?:remote-debugging-(?:port|pipe|address|targets)|remote-allow-origins|load-extension|"
    r"disable-extensions-except|headless|enable-automation|disable-web-security|ssl-key-log-file|"
    r"marionette|start-debugger-server)(?![\w-])", re.I)
# Programs that were already on the sandbox's disk, not files the sample brought or wrote
_PREINSTALLED_DIR_RX = re.compile(r"^[a-z]:\\(program files( \(x86\))?|windows)\\", re.I)


def _proc_pid(p: Dict[str, Any]) -> Optional[int]:
    v = p.get("Pid")
    return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else None


def _user_opened_honey_reads(b: Optional[Dict[str, Any]]) -> List[str]:
    """Honeyfile alerts whose reader the user opened by hand inside the sandbox, not the sample. All of these must hold:
    the reader's pid matches exactly one process record, of the same name; it is marked as outside the sample's tree;
    its program was already installed (Program Files / Windows) and is not a new or changed executable; it is not a
    script host or a program starter; its parents, all outside the tree, lead back to explorer.exe (the desktop,
    taskbar or Start menu); no command line on that path has a remote-control or headless browser switch, and the one
    explorer.exe started is known. Anything else stays red."""
    b = b or {}
    alerts = [str(a) for a in b.get("HoneyfileAlerts") or []]
    if not alerts:
        return []
    procs = [p for p in b.get("Processes") or [] if isinstance(p, dict)]
    by_pid: Dict[int, List[Dict[str, Any]]] = {}
    for p in procs:
        pid = _proc_pid(p)
        if pid is not None:
            by_pid.setdefault(pid, []).append(p)
    fb = b.get("Files") or {}
    changed_exec = {str(x).lower() for x in (fb.get("NewExecutables") or []) + (fb.get("ModifiedExecutables") or [])}

    def leaf(p: Dict[str, Any]) -> str:
        name = str(p.get("Name") or "") or str(p.get("Path") or "").replace("/", "\\").rsplit("\\", 1)[-1]
        return name.lower()

    def program_record(rec: Dict[str, Any]) -> Dict[str, Any]:
        """Edge's child processes are recorded without a path or command line (seen live): the copy of the same program
        that started them has both."""
        cur = rec
        for _ in range(16):
            if cur.get("Path") or cur.get("CommandLine"):
                break
            ppid = cur.get("Ppid")
            parents = by_pid.get(ppid) if isinstance(ppid, int) and not isinstance(ppid, bool) else None
            if not parents or len(parents) != 1 or leaf(parents[0]) != leaf(cur):
                break
            cur = parents[0]
        return cur

    def started_from_desktop(rec: Dict[str, Any]) -> bool:
        cur = rec
        for _ in range(16):
            if cur.get("InTree") is not False or cur.get("FromDownload") is True:
                return False
            cmd = str(cur.get("CommandLine") or "").strip()
            if _AUTOMATED_BROWSER_RX.search(cmd):
                return False
            parent_name = str(cur.get("ParentName") or "").lower()
            if parent_name.removesuffix(".exe") == "explorer":
                return bool(cmd)             # only child processes may lack one (see program_record)
            ppid = cur.get("Ppid")
            parents = by_pid.get(ppid) if isinstance(ppid, int) and not isinstance(ppid, bool) else None
            if not parents or len(parents) != 1:
                return False
            cur = parents[0]
        return False

    out: List[str] = []
    for a in alerts:
        m = _HONEY_READER_RX.search(a)
        if not m or "DELETED" in a or "MODIFIED" in a or "(Modified)" in a:
            continue
        name, pid = m.group(1).lower(), int(m.group(2))
        recs = by_pid.get(pid) or []
        if len(recs) != 1:
            continue                         # unknown process, or the pid was reused: cannot tell who read it
        rec = recs[0]
        path = str(program_record(rec).get("Path") or "")
        if leaf(rec) != name or name in _NEVER_USER_READERS:
            continue
        if not _PREINSTALLED_DIR_RX.match(path) or path.lower() in changed_exec:
            continue
        if started_from_desktop(rec):
            out.append(a)
    return out


_KNOWN_BAD_RX = re.compile(r"^(MalwareBazaar|ThreatFox|Triage):|zararlı yazılım ailesi|^CIRCL Hashlookup: .* zararlı|"
                           r"^Bellek dökümünde YARA|^Zararlı ailesi tespit edildi")


def _attack_techniques(red: List[str], crack: List[str], notes: List[str]) -> List[Dict[str, str]]:
    """MITRE ATT&CK techniques behind the findings, each with the first finding that shows it."""
    out: List[Dict[str, str]] = []
    for rx, tid, name, tactic in _ATTACK_MAP:
        if any(o["id"] == tid for o in out):
            continue
        for level, items in (("red", red), ("crack", crack), ("note", notes)):
            hit = next((x for x in items if re.search(rx, x)), None)
            if hit:
                out.append({"id": tid, "name": name, "tactic": tactic, "level": level, "evidence": hit[:200],
                            "url": "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"})
                break
    return out


def _score(red: List[str], crack: List[str], notes: List[str], missing: List[str], finished: bool) -> Dict[str, Any]:
    """1-10 like public sandboxes (10 known malware ... 1 nothing malicious) on top of the red/yellow/green level.
    10: a malware database / family / memory-dump rule says so; 8-9: red findings; 5-7: crack/license tampering;
    2-4: only notes; 1: nothing found. 'incomplete' when a check did not run (the score may be too low)."""
    if not finished:
        return {"score": None, "label": "Analiz sürüyor", "incomplete": True}
    if any(_KNOWN_BAD_RX.search(x) for x in red):
        sc, label = 10, "Bilinen zararlı"
    elif red:
        sc, label = (9 if len(red) >= 3 else 8), "Büyük olasılıkla zararlı"
    elif crack:
        sc, label = (6 if notes else 5), "Şüpheli (crack / lisans müdahalesi)"
    elif notes:
        sc, label = (4 if len(notes) >= 4 else 3), "Büyük olasılıkla zararsız, notlara bakın"
    else:
        sc, label = 1, "Zararlı davranış görülmedi"
    return {"score": sc, "label": label, "incomplete": bool(missing)}


# Edge's own footprint when a link is opened in it (link analysis): not findings in that mode.
_EDGE_PATH_RX = re.compile(r"\\Microsoft\\(Edge|EdgeWebView|EdgeUpdate|EdgeCore)\\|\\SandboxWork\\edge-profile\\", re.I)


_BROWSER_SERVICE_HOST_RX = re.compile(r"(^|\.)(googleapis\.com|gvt1\.com|gstatic\.com|clients\d*\.google\.com)$", re.I)


_EDGE_PROC_NAMES = {"msedge.exe", "msedgewebview2.exe", "identity_helper.exe", "cookie_exporter.exe", "notification_helper.exe",
                    "elevation_service.exe", "pwahelper.exe", "msedge_proxy.exe", "ie_to_edge_stub.exe",
                    "microsoftedgeupdate.exe", "msedge_pwa_launcher.exe", "setup.exe"}


def _edge_noise(item: str) -> bool:
    s = str(item or "")
    return bool(_EDGE_PATH_RX.search(s) or re.search(r"MicrosoftEdge(AutoLaunch|UpdateTask)|\\Quick Launch\\.*Edge.*\.lnk$"
                                                     r"|^edgeupdatem?\b|^MicrosoftEdgeElevationService\b", s, re.I))


def _browser_started(b: Dict[str, Any], red: List[str]) -> None:
    # Programs in the tree that the browser started itself. The downloaded file SafeBox ran on request ("run the
    # download") and its children are marked FromDownload: their behaviour is judged like any sample's instead.
    odd = [p for p in b.get("Processes") or [] if isinstance(p, dict) and p.get("InTree") and p.get("FromDownload") is not True
           and str(p.get("Name") or "").lower() not in _EDGE_PROC_NAMES and not _EDGE_PATH_RX.search(str(p.get("Path") or ""))]
    if odd:
        red.append("Tarayıcı beklenmeyen bir program başlattı (açık istismarı ya da indirilenin çalışması olabilir): "
                   + "; ".join(f"{p.get('Name')} {str(p.get('CommandLine') or '')[:100]}".strip() for p in odd[:4]))


def _page_findings(s: Dict[str, Any], b: Dict[str, Any], red: List[str]) -> None:
    """The sample is a web page or PDF file, opened in Edge. Such a file has no business saving programs or archives."""
    _browser_started(b, red)
    downloads = [str(d.get("name") or "?") for d in s.get("downloads") or []]
    if downloads:
        red.append(f"Açılan sayfa bilgisayara dosya indirdi (HTML içinde saklı dosya tekniği): {', '.join(downloads[:6])}")


def _url_findings(s: Dict[str, Any], b: Dict[str, Any], red: List[str], notes: List[str]) -> None:
    """Link analysis: VirusTotal's view of the link, what Edge started, redirects, downloads."""
    vt = s.get("url_vt") or {}
    if vt.get("malicious", 0) >= 3:
        red.append(f"VirusTotal: bağlantı {vt['malicious']} motor tarafından zararlı/oltalama olarak işaretli"
                   + (f" ({', '.join(sorted({f['result'] for f in vt.get('flagged') or [] if f.get('result')})[:4])})" if vt.get("flagged") else "") + ".")
    elif vt.get("malicious", 0) + vt.get("suspicious", 0) > 0:
        notes.append(f"VirusTotal: bağlantıyı {vt.get('malicious', 0)} motor zararlı, {vt.get('suspicious', 0)} motor şüpheli işaretledi.")
    if not b:
        return
    _browser_started(b, red)
    dl_run = b.get("DownloadRun") if isinstance(b.get("DownloadRun"), dict) else None
    if dl_run and dl_run.get("Pid"):
        n_dl = sum(1 for p in b.get("Processes") or [] if isinstance(p, dict) and p.get("FromDownload") is True)
        notes.append(f"İndirilen dosya sandbox'ta çalıştırıldı: '{dl_run.get('Name')}' ({dl_run.get('Started')}); "
                     f"{n_dl} işlem başlattı. Davranışı bu analizin davranış bulgularında.")
    elif dl_run:
        notes.append(f"İndirilen dosya çalıştırılamadı: '{dl_run.get('Name')}' ({dl_run.get('Error')}).")
    elif (s.get("options") or {}).get("run_download"):
        skipped = b.get("DownloadSkipped") or []
        notes.append("'İndirileni çalıştır' seçiliydi ama çalıştırılacak bir indirme olmadı"
                     + (f" (çalıştırılamayan türde indirildi: {', '.join(str(x) for x in skipped[:4])})." if skipped
                        else " (bağlantı çalıştırılabilir bir dosya indirmedi ya da indirme süre içinde bitmedi)."))
    flows = [f for f in (b.get("Https") or {}).get("flows") or [] if isinstance(f, dict)]
    hops: List[str] = []
    for f in flows:
        if f.get("status") in (301, 302, 303, 307, 308):
            h = str(f.get("host") or "")
            if h and (not hops or hops[-1] != h):
                hops.append(h)
    if len(hops) >= 2 or (hops and hops[0] != (urlparse(str(s.get("sample") or "")).hostname or "")):
        notes.append("Bağlantı yönlendirdi: " + " → ".join(hops[:8]))
    downloads = s.get("downloads") or []
    if downloads:
        ran = f"'{dl_run.get('Name')}' sandbox'ta çalıştırıldı, hepsi" if dl_run and dl_run.get("Pid") else "çalıştırılmadı,"
        notes.append(f"Bağlantı {len(downloads)} dosya indirdi ({ran} ana bilgisayarda statik olarak incelendi): "
                     + ", ".join(d.get("name", "?") for d in downloads[:6]))
    gone = [d["name"] for d in downloads if d.get("missing")]
    if gone:
        red.append(f"İndirilen dosya ana bilgisayarda açılırken kayboldu (antivirüs zararlı bulup silmiş olabilir): {', '.join(gone[:4])}")


def _installer_never_started(b: Dict[str, Any]) -> str:
    """An installer or disc menu that ran alone the whole time: no child process, nothing clicked, no new program
    file. Typical for a custom-drawn "Install" button the auto-clicker cannot see. The run then says nothing about
    what the installation does, so it must not read as a clean result. Returns the note text, or ""."""
    if not isinstance(b, dict):
        return ""
    target = str(b.get("Target") or "").strip()
    if not target:
        return ""
    name = re.split(r"[\\/]", target)[-1]
    if not (_INSTALLER_NAME_RX.search(name) or _LAUNCHER_NAME_RX.search(name)):
        return ""
    tree = [x for x in b.get("Processes") or [] if isinstance(x, dict) and x.get("InTree")]
    if len(tree) > 1 or b.get("AutoClicks"):
        return ""
    files = b.get("Files") or {}
    if [f for f in files.get("NewExecutables") or [] if not _is_wsb_noise_dropped_file(str(f))]:
        return ""
    return (f"Kurulum başlamamış görünüyor: '{name}' çalıştı ama hiçbir alt işlem başlatmadı, otomatik tıklayıcı "
            "hiçbir butona basamadı ve yeni bir program dosyası oluşmadı. Büyük olasılıkla bir butona (ör. 'Install') "
            "basılmasını bekledi; kurulumun ne yaptığı incelenmedi. Ekran görüntülerine bakın. 'Sandbox'ta tekrar "
            "çalıştır' ile asıl kurulum dosyasını seçin ya da canlı ekranda sandbox penceresini öne getirip butona "
            "kendiniz basın.")


# Buttons on a sample window still open when the observation ended. A finished setup shows Finish / Close; a setup page
# waiting for an answer shows Next / Install / I agree / OK; a setup still copying shows only Cancel.
_SETUP_DONE_BTN_RX = re.compile(r"^\W*(finish|bitir|close|kapat|done|exit|çık|restart|reboot|yeniden\s+başlat)", re.I)


_SETUP_PROMPT_BTN_RX = re.compile(r"^\W*(next|ileri|install|yükle|kur\b|i\s*agree|agree|accept|kabul|devam|continue|browse|"
                                  r"gözat|yes|evet|no\b|hayır|skip|atla|retry|yeniden\s+dene|customi[sz]e|özelleştir|"
                                  r"upgrade|güncelle|repair|onar|ok\b|tamam)", re.I)


_SETUP_CANCEL_BTN_RX = re.compile(r"^\W*(cancel|iptal|abort|durdur|stop)\b", re.I)


def _install_pending(b: Dict[str, Any]) -> Dict[str, Any]:
    """The sample's setup was still open when the observation ended: waiting for an answer ("waiting") or still busy
    with only Cancel on it ("running"). Then the run saw only the start of the installation and must not read as a
    clean result. Returns {"state", "process", "title", "buttons", "note"}, or {}."""
    if not isinstance(b, dict):
        return {}
    found: Dict[str, Any] = {}
    for w in b.get("PendingWindows") or []:
        if not isinstance(w, dict):
            continue
        btns = [str(x) for x in w.get("Buttons") or []]
        # A page that still asks (Next / Install) is not finished even if "Close" is listed too: the title bar's X is
        # reported as a "Close" button by older monitors.
        if any(_SETUP_PROMPT_BTN_RX.search(x) for x in btns):
            state = "waiting"
        elif any(_SETUP_DONE_BTN_RX.search(x) for x in btns):
            continue
        elif btns and all(_SETUP_CANCEL_BTN_RX.search(x) or re.match(r"^\W*(<\s*)?(back|geri)\b", x, re.I) for x in btns):
            state = "running"
        else:
            continue                                # a program's own window, not a setup page
        if not found or (state == "waiting" and found["state"] == "running"):
            found = {"state": state, "process": str(w.get("Process") or "?"), "title": str(w.get("Title") or ""),
                     "buttons": btns[:8]}
    if not found:
        return {}
    who = f"'{found['title']}' penceresi ({found['process']})" if found["title"] else f"{found['process']} penceresi"
    manual = bool(b.get("ManualInstall"))
    if found["state"] == "waiting":
        found["note"] = (f"Kurulum bitmedi: süre dolduğunda {who} hâlâ açıktı ve bir seçim bekliyordu (düğmeler: "
                         + ", ".join(found["buttons"]) + "). Bu sonuç yalnızca kurulumun başını kapsıyor; kurulumun ne yaptığı "
                         "tam görülmedi. " + ("Kurulum ekranları sonuna kadar (Finish / Kapat) ilerletilmeden izleme bitti; "
                                              "tekrar çalıştırıp kurulumu tamamladıktan sonra 'Kurulumu bitirdim'e basın."
                                              if manual else "'Sandbox'ta tekrar çalıştır'da 'Kurulumu ben ilerleteceğim'i "
                                              "seçip kurulumu kendiniz tamamlayın."))
    else:
        found["note"] = (f"Kurulum bitmedi: süre dolduğunda {who} hâlâ çalışıyordu (yalnızca İptal düğmesi vardı). "
                         "Bu sonuç kurulumun yalnızca bir kısmını kapsıyor; izleme süresini uzatıp tekrar çalıştırın.")
    return found


def _flare_files(s: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [f for f in ((s.get("flare") or {}).get("files") or []) if isinstance(f, dict)]


def _flare_findings(s: Dict[str, Any], red: List[str], notes: List[str]) -> None:
    """capa / FLOSS results. capa capabilities are notes (ordinary programs have many); a capa malware-family rule
    and a critical string rule on strings the program hid (FLOSS) are red. A tool that timed out or a file too large
    for it is coverage, not suspicion: that is shown in the panel and the report, not added to the notes (it would
    raise the score)."""
    for f in _flare_files(s):
        label = str(f.get("label") or "?")
        capa = f.get("capa") or {}
        if capa.get("status") == "done":
            groups = capa.get("groups") or {}
            if groups.get("family"):
                red.append(f"capa zararlı ailesi kuralı: '{label}' — {', '.join(str(x) for x in groups['family'][:3])}")
            other = [k for k in groups if k != "family" and k in flare_tools.GROUP_LABELS]
            if other:
                notes.append(f"capa yetenekleri: '{label}' (imzasız) — "
                             + "; ".join(f"{flare_tools.GROUP_LABELS[k]} ({', '.join(str(x) for x in groups[k][:2])})" for k in other)
                             + ". Tek başına zararlı anlamına gelmez; davranışla birlikte değerlendirilir.")
        floss = f.get("floss") or {}
        if floss.get("status") == "done":
            for fd in floss.get("findings") or []:
                msg = (f"FLOSS: '{label}' dosyasının gizleyip çalışırken oluşturduğu metinlerde {fd.get('category')}: "
                       + ", ".join(str(x) for x in (fd.get("matches") or [])[:4]))
                (red if fd.get("severity") == "critical" else notes).append(msg)
            hosts = sorted({h for h in (flare_tools.url_host(u) for u in floss.get("urls") or [])
                            if h and domain_class(h) not in _NOISE_DOMAIN_CLASSES})
            if hosts:
                notes.append(f"FLOSS: '{label}' dosyasında gizlenmiş adresler var: {', '.join(hosts[:8])}")


# Combined rules: several weak signals that together are strong. Each one needs evidence of different kinds (what the
# file can do, what it did in the sandbox, what went over the network), so none of them fires on one signal alone.
_USER_DIR_RX = re.compile(r"\\AppData\\|\\Temp\\|\\ProgramData\\|\\Users\\Public\\", re.I)


_TEMP_AUTOSTART_RX = re.compile(r"\\(Temp|Users\\Public)\\[^|]*?\.(exe|dll|scr|bat|cmd|ps1|vbs|js|hta)\b", re.I)


# .NET framework tools stealers start and inject into (AgentTesla, RedLine, ...). Installers run some of them too, but
# with arguments (RegAsm x.dll /codebase); a bare start followed by network traffic is the malware pattern.
_INJECT_HOSTS = {"regasm.exe", "regsvcs.exe", "msbuild.exe", "installutil.exe", "applaunch.exe", "vbc.exe", "jsc.exe",
                 "aspnet_compiler.exe", "cvtres.exe", "addinprocess.exe", "addinprocess32.exe", "caspol.exe", "ilasm.exe"}


_RANSOM_CMD_RX = re.compile(r"vssadmin[^\r\n]{0,40}delete|wbadmin[^\r\n]{0,40}delete|bcdedit[^\r\n]{0,60}recoveryenabled|"
                            r"shadowcopy[^\r\n]{0,20}delete", re.I)


def _pid(v: Any) -> Optional[int]:
    """Process ids come from inside the sandbox: anything but a plain int is ignored."""
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _proc_args(p: Dict[str, Any]) -> str:
    cmd = str(p.get("CommandLine") or "").strip()
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        return cmd[end + 1:].strip() if end > 0 else ""
    return cmd.split(" ", 1)[1].strip() if " " in cmd else ""


def _composite_rules(s: Dict[str, Any], b: Optional[Dict[str, Any]], url_mode: bool, pm_events: int) -> List[Dict[str, Any]]:
    b = b or {}
    out: List[Dict[str, Any]] = []

    def add(cid: str, level: str, title: str, evidence: List[str]) -> None:
        out.append({"id": cid, "level": level, "title": title, "evidence": evidence[:6],
                    "text": f"Birleşik kural — {title}: " + " + ".join(evidence[:5])})

    files = _flare_files(s)

    def capa_has(key: str) -> List[str]:
        return [str(f.get("label")) for f in files if ((f.get("capa") or {}).get("groups") or {}).get(key)]

    unsigned_static = [st for st in s.get("static") or [] if (st.get("signature") or {}).get("status") != "Valid"]
    procs = [p for p in b.get("Processes") or [] if isinstance(p, dict)]
    tree = [p for p in procs if p.get("InTree") is True]
    conns = [c for c in (b.get("Network") or {}).get("Connections") or [] if isinstance(c, dict)]
    sample_conns = [c for c in conns if c.get("FromSample") is True]
    fb = b.get("Files") or {}
    dropped_sig = {str(d.get("Path") or "").lower(): str(d.get("SigStatus") or "")
                   for d in fb.get("DroppedHashes") or [] if isinstance(d, dict)}
    new_exec = [str(x) for x in fb.get("NewExecutables") or []
                if _USER_DIR_RX.search(str(x)) and not _is_wsb_noise_dropped_file(str(x))
                and not re.search(r"\\_MEI[0-9a-z]+\\mitmproxy_windows\\", str(x), re.I)
                and not (url_mode and _edge_noise(str(x)))]
    hs = b.get("Https") if isinstance(b.get("Https"), dict) else {}
    flows = [f for f in hs.get("flows") or [] if isinstance(f, dict)]
    net = s.get("network") or {}
    names = [d for d in (net.get("dns") or []) + (net.get("sni") or []) if isinstance(d, dict)]
    names += [{"name": h.get("host"), "class": h.get("class")} for h in net.get("http") or [] if isinstance(h, dict)]
    fakenet_domains, _ = _extract_fakenet_targets(b.get("FakeNetRequests") or []) if b.get("FakeNetRequests") else ([], [])
    by_user_honey = set(_user_opened_honey_reads(b))
    honey = [str(a) for a in b.get("HoneyfileAlerts") or []
             if not (url_mode and re.search(r" by (msedge|msedgewebview2)\.exe\b", str(a), re.I))
             and str(a) not in by_user_honey]

    # 1. credential theft: access to credentials + data going out
    cred_beh: List[str] = []
    if honey:
        cred_beh.append(f"yem dosyalara erişim ({len(honey)})")
    if pm_events:
        cred_beh.append(f"hassas kimlik dosyalarına erişim ({pm_events} olay)")
    cred_static = [f"capa: '{x}' kimlik verisi toplama yeteneği" for x in capa_has("credentials")]
    for st in unsigned_static:
        for sf in st.get("string_findings") or []:
            if str(sf.get("category", "")).startswith("Infostealer") and sf.get("severity") == "critical":
                cred_static.append(f"'{st.get('rel')}' tarayıcı/cüzdan yolları içeriyor ({sf.get('distinct')} farklı)")
    for f in files:
        for fd in (f.get("floss") or {}).get("findings") or []:
            if str(fd.get("category", "")).startswith("Infostealer"):
                cred_static.append(f"FLOSS: '{f.get('label')}' tarayıcı/cüzdan yollarını gizliyor")
    noise = set(_NOISE_DOMAIN_CLASSES) | {"Adobe"}
    exfil_strong: List[str] = []
    abused = sorted({str(d.get("name")) for d in names if d.get("class") == CLASS_ABUSED and d.get("name")}
                    | {f"{f.get('host')}" for f in flows if domain_class(str(f.get("host") or "")) == CLASS_ABUSED}
                    | {d for d in fakenet_domains if domain_class(d) == CLASS_ABUSED})
    if abused:
        exfil_strong.append(f"kötüye kullanılan servisle iletişim ({', '.join(abused[:3])})")
    sent = [f for f in flows if f.get("method") in ("POST", "PUT") and (f.get("req_bytes") or 0) > 0
            and domain_class(str(f.get("host") or "")) not in noise
            and not (url_mode and _BROWSER_SERVICE_HOST_RX.search(str(f.get("host") or "")))]
    if sent:
        exfil_strong.append(f"HTTPS ile veri gönderme ({', '.join(sorted({str(f.get('host')) for f in sent})[:3])})")
    unknown = sorted({str(d.get("name")) for d in names if d.get("class") == CLASS_UNKNOWN and d.get("from_sample") and d.get("name")})
    exfil_weak = [f"örneğin süreçleri bilinmeyen adrese bağlandı ({', '.join(unknown[:3])})"] if unknown else []
    # Static credential evidence (strings, capabilities) needs strong evidence of sending; observed access to
    # credential files is enough with any connection of the sample to an unknown address.
    if (cred_beh and (exfil_strong or exfil_weak)) or (cred_static and exfil_strong):
        add("credential_theft", "red", "Bilgi çalma zinciri (kimlik verisine erişim + dışarı veri gönderme)",
            cred_beh[:2] + cred_static[:2] + exfil_strong[:2] + (exfil_weak[:1] if not exfil_strong else []))

    # 2. download / unpack and run: an unsigned program the sample wrote to a user folder was started
    new_lower = {x.lower() for x in new_exec}
    started = []
    for p in tree:
        path = str(p.get("Path") or "").lower()
        if path and path in new_lower and dropped_sig.get(path) != "Valid":
            started.append(str(p.get("Name") or Path(path).name))
    started = sorted(set(started))
    if started:
        if sample_conns:
            add("dropper", "red", "İndirip çalıştırma (dropper)",
                [f"örneğin süreçleri {len(sample_conns)} ağ bağlantısı kurdu",
                 f"kullanıcı klasörüne bıraktığı imzasız programı çalıştırdı ({', '.join(started[:3])})"])
        else:
            add("dropped_exec", "note", "Bıraktığı imzasız programı çalıştırdı",
                [f"kullanıcı klasörüne yazılan program başlatıldı ({', '.join(started[:3])})", "ağ bağlantısı görülmedi"])

    # 3. autostart pointing at a program the sample dropped (or at anything in Temp / Users\Public)
    P = b.get("Persistence") or {}
    autos = [str(x) for k in ("RunKeys", "Tasks", "Services", "Hidden") for x in P.get(k) or []
             if not _is_wsb_noise_task(str(x)) and not _is_wsb_noise_service(str(x)) and not (url_mode and _edge_noise(str(x)))]
    persisted = []
    for a in autos:
        al = a.lower()
        if any(x in al for x in new_lower if dropped_sig.get(x) != "Valid") or _TEMP_AUTOSTART_RX.search(a):
            persisted.append(a[:160])
    if persisted:
        add("dropped_persistence", "red", "Örnek bıraktığı programı otomatik başlatmaya ekledi",
            [f"otomatik başlatma kaydı: {persisted[0]}"] + ([f"+{len(persisted) - 1} kayıt daha"] if len(persisted) > 1 else []))

    # 4. a bare .NET framework tool started by the sample and then talking to the network / injection evidence
    hosts_started = [p for p in tree if str(p.get("Name") or "").lower() in _INJECT_HOSTS
                     and not re.search(r"\.dll\b|/codebase|/u(nregister)?\b|\.csproj|\.sln|\.proj\b", _proc_args(p), re.I)]
    if hosts_started:
        pids = {_pid(p.get("Pid")) for p in hosts_started} - {None}
        ev = []
        host_conns = [c for c in conns if _pid(c.get("Pid")) in pids]
        if host_conns:
            ev.append(f"{host_conns[0].get('Process')} ağ bağlantısı kurdu ({host_conns[0].get('Remote')}:{host_conns[0].get('Port')})")
        ev += [f"capa: '{x}' enjeksiyon yeteneği" for x in capa_has("inject")][:2]
        mem = [h for h in b.get("MemoryYara") or [] if isinstance(h, dict) and not h.get("in_baseline")
               and re.search(r"Hollow|Inject", str(h.get("rule")), re.I)]
        if mem:
            ev.append(f"bellekte {mem[0].get('rule')}")
        if ev:
            add("dotnet_injection", "red", "Meşru .NET aracı içine kod enjeksiyonu deseni",
                [f"örnek {', '.join(sorted({str(p.get('Name')) for p in hosts_started}))} başlattı (argümansız)"] + ev)

    # 5. evasion ability + almost nothing happened in the sandbox
    if b.get("Target") and not url_mode:
        evasion = [f"capa: '{x}' sanal makine / antivirüs tespiti" for x in capa_has("evasion")]
        for st in unsigned_static:
            for sf in st.get("string_findings") or []:
                if str(sf.get("category", "")).startswith("Anti-VM") and sf.get("severity") in ("high", "critical"):
                    evasion.append(f"'{st.get('rel')}' sanal makine adlarını arıyor ({sf.get('distinct')} farklı)")
        quiet = len(tree) <= 1 and not sample_conns and int(fb.get("NewCount") or 0) < 3
        if evasion and quiet:
            add("sandbox_evasion", "note", "Örnek sandbox'ı fark edip sessiz kalmış olabilir",
                evasion[:2] + ["sandbox'ta neredeyse hiç davranış görülmedi (VirtualBox ya da standart kullanıcı seçeneğiyle yeniden deneyin)"])

    # 6. an address the program hid (FLOSS) was actually contacted
    contacted = {str(d.get("name") or "").lower() for d in names} | {str(f.get("host") or "").lower() for f in flows} \
        | {d.lower() for d in fakenet_domains}
    contacted.discard("")
    for f in files:
        hosts = {flare_tools.url_host(u) for u in (f.get("floss") or {}).get("urls") or []}
        hit = sorted(h for h in hosts if h in contacted and domain_class(h) not in noise)
        if hit:
            add("hidden_address", "red", "Dosyanın gizlediği adrese bağlanıldı",
                [f"FLOSS: '{f.get('label')}' bu adresleri gizliyor", f"sandbox'ta bağlanıldı: {', '.join(hit[:4])}"])

    # 7. ransomware: decoy files changed + recovery being disabled
    changed = [a for a in honey if re.search(r"DELETED|MODIFIED|\(Modified\)", a)]
    ransom_ev = [f"capa: '{x}' kurtarmayı engelleme yeteneği" for x in capa_has("impact")]
    ransom_ev += [f"komut: {str(p.get('CommandLine'))[:100]}" for p in procs if _RANSOM_CMD_RX.search(str(p.get("CommandLine") or ""))][:2]
    for st in s.get("static") or []:
        ransom_ev += [f"YARA {ym.get('rule')} ('{st.get('rel')}')" for ym in st.get("yara_matches") or [] if "Ransom" in str(ym.get("rule"))][:1]
    if len(changed) >= 2 and ransom_ev:
        add("ransomware", "red", "Fidye yazılımı deseni", [f"{len(changed)} yem dosya değiştirildi/silindi"] + ransom_ev[:3])
    return out


# ---------------------------------------------------------------- addresses in the code vs. addresses contacted
_ADDR_SKIP_CLASSES = {"Windows/Microsoft (gürültü)", "Yerel (gürültü)", "Hata raporlama / telemetri", "Adobe"}


def _norm_host(raw: Any) -> str:
    h = str(raw or "").strip().lower()
    if "://" in h:
        h = flare_tools.url_host(h)
    h = h.split("/", 1)[0]
    if h.startswith("[") and "]" in h:
        return h[1:h.index("]")]
    if h.count(":") == 1:
        h = h.split(":", 1)[0]
    return h.rstrip(".")


def _host_matches(code_host: str, contacted: set) -> bool:
    if code_host in contacted:
        return True
    if _clean_ip(code_host):
        return False
    return any(c.endswith("." + code_host) or code_host.endswith("." + c) for c in contacted if not _clean_ip(c))


def _address_crosscheck(s: Dict[str, Any], families_out: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Addresses written in the sample's files (plain strings, strings FLOSS rebuilt, C2 from a family config) against
    the addresses seen on the network in the sandbox. "dormant": in the code, never contacted (a backup C2, or code that
    only runs on some date / outside a sandbox). "runtime_only": contacted by the sample but in none of its files
    (decoded at run time or fetched from elsewhere). Information for the analyst, not a finding: ordinary programs carry
    many addresses they never use. Only meaningful after a sandbox run."""
    b = s.get("behavior") if isinstance(s.get("behavior"), dict) else None
    net = s.get("network") if isinstance(s.get("network"), dict) else None
    if not b and not net:
        return None
    code: Dict[str, List[str]] = {}

    def add_code(host: str, source: str) -> None:
        h = _norm_host(host)
        if not h or ("." not in h and not _clean_ip(h)) or domain_class(h) in _ADDR_SKIP_CLASSES:
            return
        src = code.setdefault(h, [])
        if source not in src and len(src) < 4:
            src.append(source)

    for st in s.get("static") or []:
        label = str(st.get("rel") or st.get("file_name") or "?")
        for u in st.get("interesting_urls") or []:
            add_code(u, f"metin: {label}")
        # Bare IPs in plain strings are mostly version numbers ("6.10.0.2", seen in the Photoshop package); only the
        # ones inside a URL (above), rebuilt by FLOSS or taken from a family config count.
    for f in _flare_files(s):
        for u in (f.get("floss") or {}).get("urls") or []:
            add_code(u, f"gizli metin (FLOSS): {f.get('label')}")
    for fam in families_out:
        for c in fam.get("c2") or []:
            add_code(c, f"{fam.get('family')} ayarı (C2): {fam.get('label')}")

    contacted: set = set()
    by_sample: Dict[str, List[str]] = {}
    net = net or {}
    for row in (net.get("dns") or []) + (net.get("sni") or []) + (net.get("http") or []):
        if not isinstance(row, dict):
            continue
        h = _norm_host(row.get("name") or row.get("host"))
        if h:
            contacted.add(h)
            if row.get("from_sample"):
                by_sample.setdefault(h, [str(p) for p in (row.get("processes") or [])][:3])
    for row in (net.get("tcp_targets") or []) + (net.get("udp_targets") or []):
        if isinstance(row, dict):
            h = _norm_host(str(row.get("target") or "").rpartition(":")[0] or row.get("target"))
            if h:
                contacted.add(h)
                if row.get("from_sample"):
                    by_sample.setdefault(h, [str(p) for p in (row.get("processes") or [])][:3])
    if b:
        for c in (b.get("Network") or {}).get("Connections") or []:
            if isinstance(c, dict):
                h = _norm_host(c.get("Remote"))
                if h:
                    contacted.add(h)
                    if c.get("FromSample") is True:
                        by_sample.setdefault(h, [str(c.get("Process") or "")])
        hs = b.get("Https") if isinstance(b.get("Https"), dict) else {}
        contacted |= {_norm_host(f.get("host")) for f in hs.get("flows") or [] if isinstance(f, dict)}
        if b.get("FakeNetRequests"):
            contacted |= {_norm_host(d) for d in _extract_fakenet_targets(b.get("FakeNetRequests") or [])[0]}
    contacted.discard("")
    resolved = {str(x) for x in net.get("resolved_ips") or []}
    for row in ((b or {}).get("Network") or {}).get("DnsCache") or []:
        if isinstance(row, dict):
            resolved |= {t.strip().lower() for t in re.split(r"[,;\s]+", str(row.get("Data") or "")) if _clean_ip(t.strip())}
    for ip in [h for h in by_sample if _clean_ip(h) and h in resolved]:
        del by_sample[ip]                     # a DNS answer: the name it belongs to is listed already

    dormant = [{"host": h, "class": domain_class(h), "sources": src} for h, src in sorted(code.items())
               if not _host_matches(h, contacted)]
    code_hosts = set(code)
    runtime_only = [{"host": h, "class": domain_class(h), "processes": procs} for h, procs in sorted(by_sample.items())
                    if domain_class(h) not in _ADDR_SKIP_CLASSES and not _host_matches(h, code_hosts)]
    return {"dormant": dormant[:200], "runtime_only": runtime_only[:200],
            "in_code": len(code), "matched": sum(1 for h in code if _host_matches(h, contacted))}


def compute_verdict(job: Job) -> None:
    with job.lock:
        _compute_verdict(job)


def _compute_verdict(job: Job) -> None:
    s = job.state
    red: List[str] = []
    notes: List[str] = []
    crack: List[str] = []
    known_good: List[str] = []
    for e in s.get("vt") or []:
        intel = e.get("intel") or {}
        mb = intel.get("malwarebazaar") or {}
        ha = intel.get("hybrid_analysis") or {}
        tf = intel.get("threatfox") or {}
        circl = intel.get("circl") or {}
        if mb.get("found"):
            red.append(f"MalwareBazaar: '{e['rel']}' bilinen zararlı örnektir ({mb.get('family') or 'kayıtlı'}).")
        if ha.get("found"):
            v_ha = (ha.get("verdict") or "").lower()
            if v_ha == "malicious" or (ha.get("threat_score") or 0) >= 70:
                red.append(f"Hybrid Analysis: '{e['rel']}' zararlı olarak sınıflandırılmış ({ha.get('family') or v_ha}).")
            elif v_ha == "suspicious":
                notes.append(f"Hybrid Analysis: '{e['rel']}' şüpheli işaretlenmiş ({ha.get('family') or v_ha}).")
        triage = intel.get("triage") or {}
        if triage.get("found"):
            detail = f"{triage.get('score')}/10" + (f", {triage['family']}" if triage.get("family") else "")
            if triage.get("verdict") == "malicious":
                red.append(f"Triage: '{e['rel']}' başka bir sandbox analizinde zararlı bulunmuş ({detail}).")
            elif triage.get("verdict") == "suspicious":
                notes.append(f"Triage: '{e['rel']}' başka bir sandbox analizinde şüpheli bulunmuş ({detail}).")
        if tf.get("found"):
            red.append(f"ThreatFox: '{e['rel']}' bilinen zararlı IOC'sidir ({tf.get('family') or tf.get('threat_type') or 'kayıtlı'}).")
        if circl.get("found") and circl.get("verdict") == "malicious":
            red.append(f"CIRCL Hashlookup: '{e['rel']}' zararlı olarak işaretli ({circl.get('known_malicious') or 'KnownMalicious'}).")
        elif intel.get("known_good") or (circl.get("found") and circl.get("verdict") == "known_good" and not intel.get("malicious")):
            prod = circl.get("product_name") or circl.get("file_name") or ""
            known_good.append(f"{e['rel']}" + (f" ({prod})" if prod else ""))
        r = e.get("result")
        if not r:
            continue
        mal = r["stats"]["malicious"]
        txt = r.get("suggested_threat_label", "") + " " + " ".join(x["result"] for x in r.get("flagged_engines", []))
        if mal >= 3 and SEVERE_RX.search(txt):        # one engine's "trojan" on the official 7-Zip installer was red
            red.append(f"VirusTotal: '{e['rel']}' zararlı yazılım ailesi olarak tespit edildi ({mal} motor): {r.get('suggested_threat_label')}")
        elif mal >= 3 and TOOL_RX.search(txt):
            crack.append(f"VirusTotal: '{e['rel']}' {mal} motor tarafından HackTool/Crack olarak işaretlendi (değiştirilmiş dosya).")
        elif mal >= 3:
            red.append(f"VirusTotal: '{e['rel']}' {mal} motor tarafından zararlı işaretlendi.")
        elif mal > 0:
            notes.append(f"VirusTotal: '{e['rel']}' {mal} motor tarafından işaretlendi (düşük, motor adlarına bakın).")
    inv = s.get("inventory") or {}
    if inv.get("missing"):
        red.append(f"{inv['missing']} dosya açıldıktan sonra kayboldu — büyük ihtimalle Windows Defender karantinaya aldı.")
    if inv.get("hash_mismatch"):
        crack.append(f"{inv['hash_mismatch']} dosyanın imzası bozuk (HashMismatch) — orijinal dosya sonradan değiştirilmiş (yama).")
    for d in [x for x in s.get("patch_diffs") or [] if isinstance(x, dict)]:
        if d.get("level") == "added":
            where = red if d.get("structural") else crack
            where.append(f"Yamalı dosya '{d.get('rel')}' orijinaliyle karşılaştırıldı: {d.get('summary')}")
            where += [f"Yamalı dosya '{d.get('rel')}': {x}" for x in (d.get("signs") or [])[:6]]
        elif d.get("level") == "patch":
            crack.append(f"Yamalı dosya '{d.get('rel')}' orijinaliyle karşılaştırıldı: {d.get('summary')}")
    if inv.get("sig_errors"):
        notes.append(f"{inv['sig_errors']} dosyanın dijital imzası kontrol edilemedi, bu yüzden imzasız sayıldı "
                     f"(imza sonuçları güvenilir değil): {inv.get('sig_error_msg', '')}")
    closed = [x for x in s.get("not_unpacked") or [] if isinstance(x, dict)]
    locked = [str(x.get("name")) for x in closed if x.get("why") == "locked"]
    if locked:
        notes.append(f"{len(locked)} iç arşiv şifreli olduğu için açılamadı, içindekiler incelenmedi: {', '.join(locked[:4])}. "
                     "Zararlılar taranmamak için sık sık şifreli arşivle dağıtılır; şifreyi biliyorsanız o arşivi ayrıca inceleyin.")
    too_big = [str(x.get("name")) for x in closed if x.get("why") == "too_big"]
    if too_big:
        notes.append(f"{len(too_big)} iç paket açılınca çok büyüdüğü için açılmadı, içindekiler incelenmedi: {', '.join(too_big[:4])}.")
    left_out = (s.get("static_left_out") or {}).get("programs") or 0
    if left_out:
        notes.append(f"Statik inceleme en şüpheli dosyalarla sınırlı kaldı: {left_out} imzasız program dosyası incelenmedi.")
    url_mode = s.get("mode") == "url"
    # A web page or PDF file is opened in Edge like a link, so the traces Edge itself leaves are not the sample's.
    in_browser = url_mode or bool(_EDGE_TARGET_RX.search(str((s.get("behavior") or {}).get("Target") or "")))
    if url_mode and not s.get("behavior"):
        _url_findings(s, {}, red, notes)
    families_out: List[Dict[str, Any]] = []
    fam_sources = [("statik", h) for h in ((s.get("families") or {}).get("static") or [])]
    fam_sources += [("bellek dökümü", h) for h in ((s.get("behavior") or {}).get("MemoryFamilies") or [])]
    for src, h in fam_sources:
        if not isinstance(h, dict):
            continue
        configs = h.get("configs") or {}
        for fam in h.get("families") or []:
            c2 = _config_c2(configs.get(fam) or next((v for k, v in configs.items() if k.lower() == str(fam).lower()), None))
            families_out.append({"family": fam, "source": src, "label": h.get("label"), "c2": c2,
                                 "config": bool(configs)})
            red.append(f"Zararlı ailesi tespit edildi: {fam} — '{h.get('label')}' ({src})"
                       + (f". Ayardan çıkan adresler (C2): {', '.join(c2[:6])}" if c2 else
                          (". Ayar çıkarıldı." if configs else ". Ayar çıkarılamadı (imza eşleşti).")))
        for g in h.get("generic") or []:
            notes.append(f"Analiz/koruma aracı imzası: {g} — '{h.get('label')}' ({src}); tek başına zararlı değil.")
    if (s.get("families") or {}).get("status") == "error":
        notes.append(f"Zararlı ailesi / ayar taraması yapılamadı: {(s.get('families') or {}).get('error', '')}")
    for st in s.get("static") or []:
        sig = st.get("signature") or {}
        sig_status = sig.get("status")
        malware_signals = _file_has_malware_signals(st)
        for sf in st.get("spoof_flags") or []:
            msg_sf = f"Uzantı/Biçim kandırmacası '{st.get('rel', '')}': {sf.get('reason', '')}"
            if sf.get("type") in CRACK_SPOOF_TYPES and not malware_signals:
                crack.append(msg_sf)
            elif str(sf.get("severity") or "").lower() in ("critical", "high"):
                red.append(msg_sf)
        for ym in st.get("yara_matches") or []:
            sev = str(ym.get("severity") or "medium").lower()
            desc = ym.get("description") or ym.get("rule")
            msg_ym = f"YARA [{ym.get('rule')}]: '{st.get('rel', '')}' ({desc})"
            if ym.get("rule") in CRACK_YARA_RULES and not malware_signals:
                crack.append(msg_ym)
            elif sev in ("critical", "high"):
                red.append(msg_ym)
            else:
                notes.append(msg_ym)
        for ff in st.get("format_findings") or []:
            sev = str(ff.get("severity") or "medium").lower()
            msg_ff = f"{ff.get('category')}: '{st.get('rel', '')}' — {ff.get('description', '')}"
            if ff.get("category") in CRACK_FORMAT_CATEGORIES and not malware_signals:
                crack.append(msg_ff)
            elif sev in ("critical", "high"):
                red.append(msg_ff)
            else:
                notes.append(msg_ff)
        score = int(st.get("risk_score") or 0)
        if not malware_signals:
            # points from crack/license findings are already reported in the crack list; don't count them twice
            # as a "high static risk" (a repacked Set-up.exe: unsigned 20 + "Adobe Inc." metadata 30 = 50 already)
            score -= _crack_points(st)
        if sig_status != "Valid" and score >= 75:
            red.append(f"Statik analiz: '{st.get('rel', '')}' çok yüksek risk puanı aldı ({score}/100).")
        elif score >= 65:
            notes.append(f"Statik analiz: '{st.get('rel', '')}' yüksek risk puanı aldı ({score}/100).")

        crit = [f["category"] for f in st.get("string_findings", []) if f.get("severity") == "critical"]
        if not crit:
            continue
        if sig_status == "Valid":
            signer = (sig.get("signer") or "").split(",")[0].replace("CN=", "")
            notes.append(f"Statik: '{st['rel']}' imzalı ({signer}) ama şu izleri içeriyor: {', '.join(crit)} — "
                         "gömülü tarayıcı motorlarında normal olabilir; imzalı zararlılar da olur, VT ve sandbox sonucuyla birlikte değerlendirin.")
        else:
            notes.append(f"Statik: '{st['rel']}' imzasız ve şu izleri içeriyor: {', '.join(crit)}")

    b = s.get("behavior")
    live = (s.get("sandbox") or {}).get("live") or {}
    sbx = s.get("sandbox") or {}
    if sbx.get("monitor_lost"):
        ml = sbx["monitor_lost"]
        red.append(f"Sandbox izleyicisi örnek çalıştırıldıktan ~{ml.get('after_sec')} sn sonra yanıt vermeyi bıraktı "
                   f"({ml.get('silent_sec')} sn sessizlik) — örnek analiz aracını durdurmuş olabilir (anti-analiz davranışı).")
    elif sbx.get("monitor_max_gap"):
        notes.append(f"Sandbox izleyicisi bir ara {sbx['monitor_max_gap']} sn yanıt vermedi (sistem çok yoğun olabilir).")
    flood = sbx.get("output_flood") or {}
    if flood.get("reason") == "size":
        red.append(f"Örnek, ana bilgisayarla paylaşılan analiz klasörünü doldurmaya başladı ({flood.get('files')} dosya); "
                   "diskin dolmaması için sandbox erken kapatıldı.")
    elif flood:
        notes.append("Diskte boş yer kalmadığı için sandbox erken kapatıldı; davranış kaydı eksik. Yer açıp tekrar çalıştırın.")
    if sbx.get("result_seal") == "bad":
        red.append("Sandbox'tan gelen sonuç dosyasını izleyici yazmamış ya da dosya sonradan değiştirilmiş: örnek kendi sonucunu "
                   "uydurmuş olabilir. Aşağıdaki davranış listesine güvenmeyin.")
    if sbx.get("quarantined"):
        red.append(f"Sandbox içinden analiz klasörüne beklenmeyen {len(sbx['quarantined'])} dosya yazıldı (karantinaya alındı): "
                   + ", ".join(sbx["quarantined"][:5]))
    lan = (b or {}).get("LanBlock") or live.get("LanBlock") or {}
    if lan.get("Tampered"):
        red.append("Yerel ağ engeli sandbox içinde kaldırıldı/kapatıldı — örnek ağ korumasını devre dışı bırakmaya çalıştı: "
                   + ", ".join(lan.get("Details") or []))
    elif lan.get("Requested") and not lan.get("Applied") and (b or live):
        notes.append(f"Yerel ağ engeli uygulanamadı ({lan.get('Status')}); sandbox ev ağınıza erişebilirdi.")
    if b:
        P = b.get("Persistence") or {}
        D = b.get("Defender") or {}
        if D.get("ThreatsDetected"):
            red.append(f"Sandbox içindeki Defender tehdit buldu: {'; '.join(D['ThreatsDetected'][:5])}")
        if D.get("Added"):
            red.append(f"Defender ayarları değiştirildi (istisna eklendi / koruma kapatıldı): {'; '.join(D['Added'][:5])}")
        if b.get("HoneyfileAlerts"):
            confirmed_honey = [
                a for a in b["HoneyfileAlerts"]
                if any(tok in str(a) for tok in ("DELETED", "MODIFIED", "(Modified)", " read by "))
            ]
            unverified_honey = [a for a in b["HoneyfileAlerts"] if a not in confirmed_honey]
            if in_browser:
                # Edge reads other browsers' "Local State" to detect them (seen live, even with import disabled);
                # a web page cannot read files from the browser sandbox. Any other reader stays red.
                by_browser = [a for a in confirmed_honey if re.search(r" by (msedge|msedgewebview2)\.exe\b", str(a), re.I)]
                if by_browser:
                    notes.append(f"Tarayıcının kendisi yem dosya okudu (Edge diğer tarayıcıları tanımak için okur; web sayfaları "
                                 f"diske erişemez): {'; '.join(by_browser[:3])}")
                confirmed_honey = [a for a in confirmed_honey if a not in by_browser]
            # A program the user opened by hand (outside the sample's process tree, started from the desktop) read a
            # decoy: a note, not red. The rules for who counts as such a program are in _user_opened_honey_reads.
            user_reads = set(_user_opened_honey_reads(b))
            by_user = [a for a in confirmed_honey if a in user_reads]
            if by_user:
                notes.append("Sandbox içinde elle açılan bir program yem dosya okudu (örnek dosyanın başlattığı "
                             f"işlemlerden değil, masaüstünden açılmış): {'; '.join(by_user[:3])}")
                confirmed_honey = [a for a in confirmed_honey if a not in by_user]
            if confirmed_honey:
                red.append(f"Yem dosyalara (honeyfile) erişildi/değiştirildi: {'; '.join(confirmed_honey[:4])}")
            if unverified_honey:
                notes.append(f"Yem dosya erişim izi (işlem doğrulanamadı, arka plan taraması olabilir): {'; '.join(unverified_honey[:3])}")
        real_services = [s for s in (P.get("Services") or []) if not _is_wsb_noise_service(s) and not (in_browser and _edge_noise(s))]
        def _take(found: behavior_checks.Findings) -> None:
            red.extend(found[0])
            notes.extend(found[1])

        _take(behavior_checks.service_findings(b, real_services))
        https_on = bool((b.get("Https") or {}).get("Requested"))
        real_drivers = [d for d in P.get("Drivers") or [] if not (https_on and _MITM_DRIVER_RX.match(str(d)))]
        if real_drivers:
            red.append(f"{len(real_drivers)} yeni sürücü kuruldu: {'; '.join(str(d) for d in real_drivers[:3])}")
        _take(behavior_checks.startup_findings(b, P.get("Startup") or []))
        _take(behavior_checks.hidden_change_findings(b))
        _take(behavior_checks.remote_tools(b, [st.get("rel") for st in s.get("static") or []] + [b.get("Target"), Path(str(s.get("sample") or "")).name]))
        if P.get("WmiSubscriptions"):
            red.append(f"WMI olay aboneliği kalıcılığı eklendi ({len(P['WmiSubscriptions'])} kayıt).")
        if P.get("AppInitDlls"):
            red.append(f"AppInit_DLLs / LogonScript kalıcılığı eklendi: {'; '.join(P['AppInitDlls'][:3])}")
        real_bits = [j for j in (P.get("BitsJobs") or []) if not _is_windows_bits_job(j)]
        if real_bits:
            red.append(f"BITS arka plan aktarım görevi oluşturuldu ({len(real_bits)} görev): {'; '.join(real_bits[:3])}")
        hijacked, mode_only, defender = [], [], []
        for ch in [c for c in (P.get("ServicesChanged") or []) if not _is_wsb_noise_mode_change(c)]:
            if _is_defender_update(ch):
                defender.append(str(ch))
                continue
            old_l, _, new_l = str(ch).partition(" -> ")
            old_path = old_l.split("|", 2)[-1].strip().lower() if old_l.count("|") >= 2 else ""
            new_path = new_l.split("|", 2)[-1].strip().lower() if new_l.count("|") >= 2 else ""
            (hijacked if old_path != new_path else mode_only).append(str(ch))
        if hijacked:
            red.append(f"Mevcut servisin çalıştırdığı dosya değiştirildi (servis ele geçirme): {'; '.join(hijacked[:3])}")
        if defender:
            notes.append("Windows Defender izleme sırasında kendini yeni sürüme güncelledi: "
                         + "; ".join(c.split(" | ")[0] for c in defender[:4]))
        if mode_only:
            notes.append(f"{len(mode_only)} mevcut servisin başlatma türü değişti (Windows da yapabilir): "
                         + "; ".join(c.split(" | ")[0] for c in mode_only[:5]))
        if P.get("PsProfiles"):
            red.append(f"PowerShell profil dosyası oluşturuldu/değiştirildi ({len(P['PsProfiles'])}).")
        if P.get("ComHijacks"):
            notes.append(f"HKCU COM sınıfı kaydı eklendi ({len(P['ComHijacks'])}) — COM hijacking ihtimali.")
        if P.get("ActiveSetup"):
            notes.append(f"Active Setup kalıcılık kaydı eklendi ({len(P['ActiveSetup'])}).")
        real_tasks = [x for x in (P.get("Tasks") or []) if not _is_wsb_noise_task(x) and not (in_browser and _edge_noise(x))]
        if real_tasks:
            notes.append(f"{len(real_tasks)} yeni zamanlanmış görev — ürüne mi ait kontrol edin.")
        run_keys = [x for x in P.get("RunKeys") or [] if not (in_browser and _edge_noise(x))]
        if run_keys:
            notes.append(f"{len(run_keys)} otomatik başlatma kaydı eklendi/değişti.")
        if (b.get("Hosts") or {}).get("Added"):
            crack.append(f"hosts dosyası değişti ({len(b['Hosts']['Added'])} satır) — lisans sunucularını engelleme.")
        if (b.get("Hosts") or {}).get("Removed"):
            notes.append(f"hosts dosyasından {len(b['Hosts']['Removed'])} satır silindi.")
        if (b.get("Firewall") or {}).get("Added"):
            crack.append(f"{len(b['Firewall']['Added'])} güvenlik duvarı kuralı eklendi — ürünün internet erişimini kesme.")
        new_listen = [x for x in (b.get("Network") or {}).get("NewListening") or []
                      if not (((b.get("Https") or {}).get("Requested"))
                              and re.search(r"\|\s*(mitmdump|windows-redirector)\s*$", str(x), re.I))]
        _take(behavior_checks.listener_findings(new_listen))
        sus = [p for p in b.get("Processes") or [] if p.get("Suspicious")]
        if sus:
            red.append(f"{len(sus)} işlem şüpheli komut satırıyla çalıştı (gizli/şifreli PowerShell, indirme, Defender müdahalesi...).")
        mod_exec = (b.get("Files") or {}).get("ModifiedExecutables") or []
        # Edge rewrites its own shortcuts the first time it starts (seen live: Quick Launch\Microsoft Edge.lnk). Malware
        # also edits browser shortcuts (to add --load-extension ...), and the shortcut's new target is not recorded, so
        # this stays a note instead of disappearing.
        edge_lnk = [str(x) for x in mod_exec if _EDGE_SHORTCUT_RX.search(str(x))]
        mod_exec = [x for x in mod_exec if str(x) not in edge_lnk and not (defender and _DEFENDER_DRIVER_RX.match(str(x)))]
        if mod_exec:
            red.append(f"Mevcut {len(mod_exec)} çalıştırılabilir dosya değiştirildi: {', '.join(mod_exec[:4])}")
        if edge_lnk:
            notes.append(f"Edge kısayolu değişti ({len(edge_lnk)}): Edge ilk açılışta kendi kısayollarını günceller; zararlılar da "
                         f"tarayıcı kısayoluna argüman ekleyebilir. {', '.join(edge_lnk[:2])}")
        for dh in (b.get("Files") or {}).get("DroppedHashes") or []:
            if not isinstance(dh, dict):
                continue
            d_flags = dh.get("Flags") or []
            if isinstance(d_flags, list) and d_flags:
                red.append(f"Bırakılan dosya '{Path(str(dh.get('Path') or 'dosya')).name}' şüpheli dizgeler içeriyor: {', '.join(str(x) for x in d_flags[:4])}")
            elif dh.get("SigStatus") not in ("Valid", None, "") and float(dh.get("Entropy") or 0) > 7.2:
                notes.append(f"Bırakılan imzasız dosya '{Path(str(dh.get('Path') or 'dosya')).name}' yüksek entropili ({dh.get('Entropy')}/8).")
        new_exec = [str(f) for f in (b.get("Files") or {}).get("NewExecutables") or []]
        # mitmdump (HTTPS decryption) unpacks itself into %TEMP%\_MEI<hex>; skip only the _MEI folder holding
        # its "mitmproxy_windows" part (malware built with PyInstaller unpacks into _MEI folders too).
        mitm_mei = set()
        if (b.get("Https") or {}).get("Requested"):
            for f in new_exec:
                m = re.search(r"^(.*\\_MEI[0-9a-z]+\\)mitmproxy_windows\\", f, re.I)
                if m:
                    mitm_mei.add(m.group(1).lower())
        dropped = [
            f for f in new_exec
            if re.search(r"\\AppData\\|\\Temp\\|\\ProgramData\\|\\Users\\Public\\", f, re.I)
            and not _is_wsb_noise_dropped_file(f)
            and not any(f.lower().startswith(d) for d in mitm_mei)
            and not (in_browser and _edge_noise(f))
        ]
        if dropped:
            notes.append(f"AppData/Temp/ProgramData içine {len(dropped)} yeni çalıştırılabilir dosya bırakıldı.")
        conns = [c for c in (b.get("Network") or {}).get("Connections") or [] if c.get("FromSample")]
        if conns:
            notes.append(f"Örneğin başlattığı işlemler {len(conns)} ağ bağlantısı açtı.")
        mem_note_groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for h in b.get("MemoryYara") or []:
            if not isinstance(h, dict):
                continue
            proc = str(h.get("proc") or "?")
            msg_m = f"Bellek dökümünde YARA [{h.get('rule')}]: {proc} (pid {h.get('pid')}) — {h.get('description')}"
            sev = str(h.get("severity") or "medium").lower()
            base = proc.rsplit(".", 1)[0]
            if _BROWSER_ENGINE_RX.match(base) and sev != "critical":
                continue                 # Chromium's own memory matches medium/high rules; only critical ones are worth a note
            engine = _SCRIPT_ENGINE_RX.match(base) or _BROWSER_ENGINE_RX.match(base)
            if engine or h.get("in_baseline"):   # first: engines and the Windows environment match crack rules too
                why = (_ENGINE_NOTE if _SCRIPT_ENGINE_RX.match(base) else
                       "tarayıcı motorunun kendi belleğinde bu kalıplar normalde de bulunur; tek başına kanıt değil"
                       if engine else _BASELINE_NOTE)
                g = mem_note_groups.setdefault((proc.lower(), str(h.get("rule"))), {"proc": proc, "rule": h.get("rule"),
                                               "desc": h.get("description"), "pids": [], "why": why})
                g["pids"].append(str(h.get("pid")))
            elif h.get("rule") in CRACK_YARA_RULES:
                crack.append(msg_m)
            elif sev == "critical":
                red.append(msg_m)
            else:
                notes.append(msg_m + " (bellekte görüldü; tek başına kesin kanıt değil)")
        for g in mem_note_groups.values():
            who = f"pid {g['pids'][0]}" if len(g["pids"]) == 1 else f"{len(g['pids'])} süreç"
            notes.append(f"Bellek dökümünde YARA [{g['rule']}]: {g['proc']} ({who}) — {g['desc']} ({g['why']})")
        hs = b.get("Https") if isinstance(b.get("Https"), dict) else {}
        if hs.get("Requested"):
            if str(hs.get("Status")) not in ("done", "running"):
                notes.append(f"HTTPS çözme çalışmadı ({hs.get('Status')}); şifreli trafiğin içeriği görülemedi.")
            flows = [f for f in hs.get("flows") or [] if isinstance(f, dict)]
            abused_f = [f for f in flows if domain_class(str(f.get("host") or "")) == CLASS_ABUSED]
            if abused_f:
                red.append("HTTPS içinde kötüye kullanılan servise istek: "
                           + "; ".join(f"{f.get('method')} {str(f.get('url'))[:120]}" for f in abused_f[:4]))
            sent = [f for f in flows if f.get("method") in ("POST", "PUT") and (f.get("req_bytes") or 0) > 0
                    and domain_class(str(f.get("host") or "")) not in ("Windows/Microsoft (gürültü)", "Yerel (gürültü)", "Adobe", CLASS_ABUSED)
                    and not (in_browser and _BROWSER_SERVICE_HOST_RX.search(str(f.get("host") or "")))]
            if sent:
                notes.append(f"HTTPS ile {len(sent)} istekte veri gönderildi (Microsoft/Adobe dışı): "
                             + "; ".join(f"{f.get('method')} {str(f.get('url'))[:100]} ({f.get('req_bytes')} bayt)" for f in sent[:4]))
            seen_hosts = {str(f.get("host") or "").lower() for f in flows}
            tls_failed = [h for h in hs.get("tls_failed") or [] if str(h).lower() not in seen_hosts]
            if tls_failed:
                notes.append(f"{len(tls_failed)} adresin HTTPS trafiği çözülemedi (program kendi sertifikasını bekliyor / "
                             "sertifika sabitleme): " + ", ".join(tls_failed[:6]))
        if url_mode:
            _url_findings(s, b, red, notes)
        elif in_browser:
            _page_findings(s, b, red)
        dropped_files = s.get("dropped_files") or []
        if dropped_files:
            notes.append(f"Örneğin bıraktığı {len(dropped_files)} dosya dışarı alınıp çalıştırılmadan incelendi: "
                         + ", ".join(d.get("name", "?") for d in dropped_files[:6]))
            gone = [d["name"] for d in dropped_files if d.get("missing")]
            if gone:
                red.append(f"Örneğin bıraktığı dosya ana bilgisayarda açılırken kayboldu (antivirüs zararlı bulup silmiş olabilir): {', '.join(gone[:4])}")
        if s.get("scriptblocks"):
            notes.append(f"Örneğin PowerShell süreçleri {len(s['scriptblocks'])} betik çalıştırdı; Windows'un kaydettiği çözülmüş "
                         "hâlleri ([PowerShell betiği]) statik olarak incelendi.")
        crash_note = _crash_note(b.get("Crashes") or [], bool(crack))
        if crash_note:
            notes.append(crash_note)
        mem_red, mem_urls, mem_engine = _split_memory_findings(b.get("MemoryFindings") or [])
        if mem_engine:
            notes.append(f"Betik/tarayıcı motoru belleğinde {len(mem_engine)} gösterge ({_ENGINE_NOTE}): " + "; ".join(mem_engine[:5]))
        if mem_red:
            red.append(f"Canlı işlem belleğinde zararlı/şüpheli izler tespit edildi ({len(mem_red)}): "
                       + "; ".join(mem_red[:5]))
        if mem_urls:
            notes.append(f"Örneğin belleğinde {len(mem_urls)} adres görüldü (bağlantı kurulduğu anlamına gelmez): "
                         + "; ".join(mem_urls[:5]))
        fakenet_reqs = b.get("FakeNetRequests") or []
        if fakenet_reqs:
            fn_domains, _ = _extract_fakenet_targets(fakenet_reqs)
            abused_fn = [d for d in fn_domains if domain_class(d) == CLASS_ABUSED]
            if abused_fn:
                red.append(f"FakeNet tuzağı kötüye kullanılan servise istek yakaladı: {', '.join(abused_fn[:8])}")
            notes.append(f"FakeNet tuzağı {len(fakenet_reqs)} ağ isteği yakaladı: {'; '.join(str(x) for x in fakenet_reqs[:4])}")
        run_mode = b.get("RunMode") or ""
        if isinstance(run_mode, str) and "in-place" in run_mode:
            notes.append("Kurulum boyutu büyük olduğu için salt okunur paylaşılan klasörden yerinde çalıştırıldı. Kurulum kendi klasörüne dosya yazmaya çalıştıysa hata vermiş olabilir.")
    elif live:
        q = live.get("Quick") or {}
        if q.get("Defender"):
            red.append("Canlı: Defender ayarları değişti.")
        if q.get("Services"):
            red.append(f"Canlı: {len(q['Services'])} yeni servis.")
        if live.get("SuspiciousCount"):
            red.append(f"Canlı: {live['SuspiciousCount']} şüpheli komut satırı.")
    pm_sum = read_untrusted_json(job.output_dir / "procmon_summary.json", 8 * 1024 * 1024)
    if isinstance(pm_sum, dict) and isinstance(pm_sum.get("SensitiveEvents"), list) and pm_sum["SensitiveEvents"]:
        red.append(f"Procmon: hassas sistem/kimlik dosyalarına erişim tespit edildi ({len(pm_sum['SensitiveEvents'])} olay).")
    net = s.get("network")
    if net:
        names = (net.get("dns") or []) + (net.get("sni") or []) + [{"name": h["host"], "class": h["class"]} for h in net.get("http") or []]
        by_class = lambda c: sorted({d["name"] for d in names if d.get("class") == c and d.get("name")})  # noqa: E731
        abused, cloud, unk = by_class(CLASS_ABUSED), by_class(CLASS_CLOUD), by_class(CLASS_UNKNOWN)
        if abused:
            red.append(f"Zararlıların sık kullandığı servislerle iletişim (sohbet API'si, paste sitesi, tünel, IP sorgulama...): {', '.join(abused[:10])}")
        if unk:
            notes.append(f"{len(unk)} bilinmeyen (Microsoft/Adobe dışı) alan adıyla iletişim: {', '.join(unk[:10])}")
        if cloud:
            notes.append(f"{len(cloud)} paylaşımlı bulut/CDN adresi (Windows'un kendi trafiği de olabilir, zararlılar da kullanır): {', '.join(cloud[:8])}")
        for c in [x for x in net.get("tls_clients") or [] if isinstance(x, dict) and x.get("known")][:5]:
            notes.append(f"TLS parmak izi bilinen bir zararlınınkiyle aynı: {c.get('known')} ({c.get('ja4') or c.get('ja3')}, "
                         f"{', '.join((c.get('processes') or c.get('servers') or ['?'])[:3])}). Normal programlarla çakışabilir, tek başına kanıt değil.")
        if net.get("doh_domains"):
            notes.append(f"DNS-over-HTTPS (DoH) sunucusu tespit edildi: {', '.join(str(x) for x in net['doh_domains'][:5])} — şifreli DNS sorguları normal DNS listesinde görünmeyebilir.")
        if net.get("partial"):
            notes.append(f"Ağ özeti kısmi: {', '.join(net['partial'])} sorgusu zaman aşımına uğradı (kayıt çok büyük). Tamamı için kaydı Wireshark'ta açın.")
    _flare_findings(s, red, notes)
    pm_events = len(pm_sum["SensitiveEvents"]) if isinstance(pm_sum, dict) and isinstance(pm_sum.get("SensitiveEvents"), list) else 0
    composite = _composite_rules(s, b, in_browser, pm_events)
    for c in composite:
        (red if c["level"] == "red" else notes).append(c["text"])
    # Coverage: "no red flags" must not look like a clean bill of health when checks did not actually run.
    stg = s["stages"]
    finished = s.get("status") not in ("running",)
    missing = []
    pending: Dict[str, Any] = {}
    if finished:
        if stg["vt"]["status"] != "done":
            missing.append("VirusTotal")
            notes.append(f"VirusTotal kontrolü yapılmadı ({stg['vt'].get('msg') or stg['vt']['status']}).")
        if stg["sandbox"]["status"] != "done":
            missing.append("Sandbox")
            if b and b.get("Partial"):
                notes.append("Sandbox izlemesi yarıda kaldı: o ana kadar kaydedilen işlemler, bağlantılar ve kalıcılık değişiklikleri "
                             "sonuca eklendi; son kontroller (yem dosyalar, yeni dosyalar, sürücüler, ağ kaydı) yapılamadı. "
                             "Kesin sonuç için sandbox'ta tekrar çalıştırın.")
            elif sbx.get("early_end") == "no_monitor":
                notes.append("Sandbox açıldı ama içindeki izleyici başlamadı: örnek çalıştırılmadı, davranışı incelenmedi; "
                             "bu sonuç sadece statik kontrollere dayanıyor. Sandbox'ta tekrar çalıştırın.")
            else:
                notes.append("Sandbox adımı çalışmadı: dosyanın davranışı (işlemler, ağ, kalıcılık) incelenmedi; "
                             "bu sonuç sadece statik kontrollere dayanıyor.")
        elif b is not None and not str(b.get("Target") or "").strip() and not url_mode:
            # the sandbox ran, but there was nothing to execute (e.g. only checksum files, or an image that could not be mounted)
            missing.append("Sandbox")
            notes.append("Sandbox açıldı ama çalıştırılacak dosya bulunamadı (.exe/.msi/script yok, ISO bağlanamadı); "
                         "dosyanın davranışı incelenmedi — bu sonuç temiz olduğu anlamına gelmez. "
                         + " ".join(x for x in (str((s.get("sandbox") or {}).get("image_note") or ""),
                                                 str(b.get("TargetNote") or "")) if x))
        else:
            stalled = "" if in_browser else _installer_never_started(b)
            if stalled:
                missing.append("Kurulum")
                notes.append(stalled)
            pending = _install_pending(b)
            if pending and not stalled:
                missing.append("Kurulum")
                notes.append(pending["note"])
    level ="red" if red else ("yellow" if (notes or crack) else ("green" if finished else "pending"))
    verdict_obj: Dict[str, Any] = {"level": level, "red": red, "notes": notes, "crack": crack, "not_run": missing}
    verdict_obj.update(_score(red, crack, notes, missing, finished))
    verdict_obj["attack"] = _attack_techniques(red, crack, notes)
    if composite:
        verdict_obj["composite"] = [{k: c[k] for k in ("id", "level", "title", "evidence")} for c in composite]
    if families_out:
        verdict_obj["families"] = families_out
    if "Kurulum" in missing and not pending:
        verdict_obj["install_not_started"] = True
    if pending:
        verdict_obj["install_pending"] = {k: pending[k] for k in ("state", "process", "title", "buttons")}
    if known_good:
        verdict_obj["known_good"] = known_good
    s["verdict"] = verdict_obj
    s["addresses"] = _address_crosscheck(s, families_out)
