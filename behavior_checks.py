"""What the changes a sample left behind in the sandbox mean: new services, listeners, less known autostart places,
loosened Windows settings, added certificates, users and remote-access programs.

Every value comes from the sandbox (sanitized in pipeline.sanitize_sandbox_json); this module only reads it and
returns finding texts, so it can be tested without a sandbox."""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

# (red findings, notes)
Findings = Tuple[List[str], List[str]]

_PROGRAM_FILES_RX = re.compile(r"^[a-z]:\\Program Files( \(x86\))?\\", re.I)
# Signed programs that run whatever they are given: their signature says nothing about the service behind them.
_INTERPRETER_RX = re.compile(
    r"(^|\\)(python\w*|py|node|deno|bun|java|javaw|php|ruby|perl|lua\w*|autoit\w*|autohotkey\w*|powershell|pwsh|cmd|"
    r"wscript|cscript|mshta|rundll32|regsvr32|msbuild|nssm|srvany\w*|winsw\w*|electron)(\.exe)?$", re.I)


def _short(items: Iterable[Any], n: int = 3, width: int = 160) -> str:
    items = [str(x)[:width] for x in items]
    return "; ".join(items[:n]) + (f" (+{len(items) - n})" if len(items) > n else "")


def _signer_name(subject: str) -> str:
    """'CN="Acme, Inc.", O=...' -> 'Acme, Inc.'"""
    m = re.search(r'CN=(?:"([^"]+)"|([^,]+))', str(subject or ""))
    return ((m.group(1) or m.group(2)).strip() if m else str(subject or "").strip())[:80]


def _added_root(b: Dict[str, Any]) -> bool:
    return any(str(x).startswith("ROOTCERT") for x in (b.get("Persistence") or {}).get("Hidden") or [])


def signed_autostart(b: Dict[str, Any], kind: str) -> Dict[str, str]:
    """{service or startup file name: signer} for the ones whose program is validly signed and installed under Program
    Files. Empty when the sample also added a root certificate: every signature seen after that could be its own."""
    if _added_root(b):
        return {}
    out: Dict[str, str] = {}
    for f in b.get("AutostartFiles") or []:
        path = str(f.get("Path") or "")
        if (f.get("Kind") == kind and f.get("SigStatus") == "Valid" and _PROGRAM_FILES_RX.match(path)
                and ".." not in path and not _INTERPRETER_RX.search(path)):
            out[str(f.get("Name") or "").lower()] = _signer_name(str(f.get("Signer") or ""))
    return out


def service_findings(b: Dict[str, Any], services: List[str]) -> Findings:
    signed = signed_autostart(b, "service")
    known = [s for s in services if str(s).split("|")[0].strip().lower() in signed]
    other = [s for s in services if s not in known]
    red = [f"{len(other)} yeni servis kuruldu."] if other else []
    notes = []
    if known:
        names = [f"{str(s).split('|')[0].strip()} ({signed[str(s).split('|')[0].strip().lower()] or '?'})" for s in known]
        notes.append(f"Program Files içine kurulan imzalı program kendi servisini ekledi: {_short(names, 4)}")
    return red, notes


def startup_findings(b: Dict[str, Any], entries: List[str]) -> Findings:
    signed = signed_autostart(b, "startup")
    leaf = lambda x: str(x).replace("/", "\\").rsplit("\\", 1)[-1]      # noqa: E731
    known = [x for x in entries if leaf(x).lower() in signed]
    other = [x for x in entries if x not in known]
    red = [f"Başlangıç klasörüne {len(other)} dosya eklendi."] if other else []
    notes = [f"İmzalı program Başlangıç klasörüne kısayol ekledi: {_short([leaf(x) for x in known])}"] if known else []
    return red, notes


_LOOPBACK_RX = re.compile(r"^\s*(127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[?::1\]?):\d+\b")


def listener_findings(listeners: List[str]) -> Findings:
    """A port open only to the machine itself is how installers, updaters and Electron programs talk to their own
    parts; a port open to the network is a possible backdoor."""
    local = [x for x in listeners if _LOOPBACK_RX.match(str(x))]
    other = [x for x in listeners if x not in local]
    red = [f"Yeni dinleyici (listening) TCP portu açıldı: {_short(other, 4)}"] if other else []
    notes = [f"Yalnızca bilgisayarın kendi içinden erişilen port açıldı: {_short(local, 4)}"] if local else []
    return red, notes


# ---------------------------------------------------------------- remote access programs
# Legitimate, signed remote-control tools that attackers install silently to keep access. Nothing here is malware:
# what matters is that a file which is not that tool installed it.
_REMOTE_TOOLS: List[Tuple[str, str]] = [
    ("ScreenConnect / ConnectWise", r"screenconnect|connectwisecontrol"),
    ("AnyDesk", r"anydesk"),
    ("TeamViewer", r"teamviewer"),
    ("Atera", r"ateraagent|agentpackage"),
    ("Splashtop", r"splashtop|srservice\.exe|srmanager\.exe"),
    ("NetSupport", r"client32\.exe|netsupport"),
    ("RustDesk", r"rustdesk"),
    ("MeshAgent", r"meshagent|mesh agent"),
    ("SimpleHelp", r"simplehelp|remote access\\jwrapper|simplegateway"),
    ("LogMeIn / GoTo", r"logmein|lmiguardian|gotoassist|g2comm|gotoresolve"),
    ("Action1", r"action1_agent|action1\\"),
    ("UltraVNC / TightVNC / RealVNC", r"winvnc|tvnserver|vncserver|ultravnc|tightvnc"),
    ("Remote Utilities", r"rutserv|rfusclient|remote utilities"),
    ("Syncro", r"syncro\.(service|app)|\\syncro\\"),
    ("DWAgent", r"dwagent|dwagsvc"),
    ("Ammyy", r"ammyy|aa_v3"),
    ("Radmin", r"rserver3|(?<![a-z])radmin"),
    ("PDQ Connect", r"pdq-?connect"),
    ("Tactical RMM", r"tacticalrmm|tacticalagent"),
    ("NinjaOne", r"ninjarmm"),
    ("Level", r"\\level\\level\.exe|level-windows"),
    ("FleetDeck", r"fleetdeck"),
    ("HopToDesk", r"hoptodesk"),
    ("Supremo", r"supremo\w*\.exe"),
    ("Zoho Assist", r"zohoursservice|za_connect|zohomeeting"),
]
_REMOTE_RX = [(name, re.compile(rx, re.I)) for name, rx in _REMOTE_TOOLS]


_USER_FOLDER_RX = re.compile(r"\\Users\\[^\\]+\\", re.I)


def _squash(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def remote_tools(b: Dict[str, Any], sample_names: Iterable[str]) -> Findings:
    """Remote-control programs the sample started, installed as a service or unpacked."""
    P, F = b.get("Persistence") or {}, b.get("Files") or {}
    places: List[Tuple[str, str]] = []
    for p in b.get("Processes") or []:
        if isinstance(p, dict) and p.get("InTree") is True:
            places.append(("çalıştı", f"{p.get('Path') or ''} {p.get('Name') or ''}"))
    places += [("servis", str(x)) for x in P.get("Services") or []]
    places += [("dosya", str(x)) for x in F.get("NewExecutables") or []]
    places = [(how, _USER_FOLDER_RX.sub(r"\\Users\\", text)) for how, text in places]       # a user called "anydesk" installed nothing
    own = _squash(" ".join(str(x) for x in sample_names if x))
    red: List[str] = []
    notes: List[str] = []
    for name, rx in _REMOTE_RX:
        hit = [(how, m.group(0)) for how, text in places for m in [rx.search(text)] if m]
        if not hit:
            continue
        hows = ", ".join(sorted({h for h, _ in hit}))
        if any(len(tok) > 3 and tok in own for tok in (_squash(x) for x in re.split(r"\s*/\s*", name))):
            notes.append(f"Bu dosya bir uzaktan erişim programı ({name}): kuran kişi bilgisayarı uzaktan yönetebilir.")
        else:
            red.append(f"Örnek bir uzaktan erişim programı kurdu ya da çalıştırdı: {name} ({hows}). Bu programlar yasaldır, "
                       "ama başka bir dosyanın içinden sessizce kurulmaları bilgisayarı uzaktan ele geçirmek için kullanılır.")
    return red, notes


# ---------------------------------------------------------------- "KIND | place :: name = value" lines
_UAC_CLASSES_RX = re.compile(r"\\Classes\\(ms-settings|mscfile|exefile|batfile|cmdfile|comfile|Folder|Directory|AppX[0-9a-z]+)\\", re.I)
# value name -> the setting that weakens Windows
_WEAK_VALUES: Dict[str, Tuple[str, ...]] = {
    "enablelua": ("0",), "consentpromptbehavioradmin": ("0",), "promptonsecuredesktop": ("0",),
    "localaccounttokenfilterpolicy": ("1",), "runasppl": ("0",), "disablerestrictedadmin": ("0",),
    "uselogoncredential": ("1",),
}


def _split_change(line: str) -> Tuple[str, str, str, str]:
    kind, _, rest = str(line).partition(" | ")
    place, _, assign = rest.partition(" :: ")
    name, _, value = assign.partition(" = ")
    return kind.strip(), place.strip(), name.strip(), value.strip()


def _weakens(name: str, value: str) -> Optional[bool]:
    """True: protection lowered, False: raised or unrelated, None: not a value we know."""
    n = name.lower()
    if n in _WEAK_VALUES:
        return value in _WEAK_VALUES[n]
    if n.startswith("disable"):
        return value not in ("0", "")
    return None


def _is_local_proxy(value: str) -> bool:
    hosts = re.findall(r"(?:https?://)?(\[[^\]]+\]|[A-Za-z0-9_.-]+)(?::\d+)?(?:/[^;\s]*)?", value)
    hosts = [h.strip("[]").lower() for h in hosts if h.lower() not in ("http", "https", "ftp", "socks")]
    return bool(hosts) and all(h == "localhost" or h == "::1" or h.startswith("127.") for h in hosts)


def hidden_change_findings(b: Dict[str, Any]) -> Findings:
    red: List[str] = []
    notes: List[str] = []
    groups: Dict[str, List[str]] = {}
    for line in (b.get("Persistence") or {}).get("Hidden") or []:
        kind, place, name, value = _split_change(line)
        text = line.partition(" | ")[2]
        key = kind
        if kind == "AUTORUN" and name.lower() == "scrnsave.exe":
            key = "SCREENSAVER"
        elif kind == "HIJACK":
            key = "UACHIJACK" if _UAC_CLASSES_RX.search(place + "\\") else "OPENWITH"
        elif kind == "SECURITY":
            weak = _weakens(name, value)
            key = "WEAKENED" if weak else "SECOTHER"
            if weak is False:
                continue
        elif kind == "REMOTE":
            if name.lower() == "fdenytsconnections":
                if value != "0":
                    continue
                key = "RDP"
            else:
                key = "PORTPROXY"
        elif kind == "PROXY":
            n = name.lower()
            if n == "proxyenable":
                continue                     # says nothing without the address, which is its own line
            key = "LOCALPROXY" if _is_local_proxy(value) else "PROXY"
        elif kind == "USER":
            key = "USEROFF" if "disabled=true" in text.lower() else "USER"
        groups.setdefault(key, []).append(text)

    def say(key: str, out: List[str], text: str) -> None:
        if groups.get(key):
            out.append(f"{text}: {_short(groups[key])}")

    say("ROOTCERT", red, "Güvenilen kök sertifika eklendi; bununla sahte siteler ve sahte imzalar geçerli görünebilir")
    say("AUTORUN", red, "Windows'un az bilinen bir başlatma noktasına kayıt eklendi")
    say("UACHIJACK", red, "Yönetici onayını (UAC) atlatmakta kullanılan kayıt yazıldı")
    say("WEAKENED", red, "Windows korumaları gevşetildi")
    say("RDP", red, "Uzak masaüstü (RDP) bağlantısı açıldı")
    say("PORTPROXY", red, "Ağ trafiğini başka adrese yönlendiren kural eklendi (portproxy)")
    say("USER", red, "Yeni Windows kullanıcı hesabı oluşturuldu ya da etkinleştirildi")
    say("EXTENSION", red, "Tarayıcıya kaldırılamayan uzantı zorla yüklendi")
    say("PROXY", red, "İnternet trafiği dışarıdaki bir vekil sunucuya (proxy) yönlendirildi")
    say("LOCALPROXY", notes, "İnternet ayarlarına bilgisayarın kendi içindeki bir vekil sunucu (proxy) yazıldı")
    say("OPENWITH", notes, "Bir dosya türünü açan program kullanıcı için değiştirildi")
    say("SCREENSAVER", notes, "Ekran koruyucu değiştirildi; ekran koruyucular da programdır")
    say("PRINT", notes, "Yazıcı bağlantı noktası sürücüsü eklendi (PDF yazıcıları da ekler)")
    say("SECOTHER", notes, "Windows güvenlik ayarı değişti")
    say("USEROFF", notes, "Kapalı bir Windows kullanıcı hesabı eklendi")
    return red, notes
