"""Network addresses: which group a domain or IP belongs to (noise, telemetry, shared cloud, abused service,
unknown), IP clean-up, and the C2 hosts found in extracted malware configs.

Moved out of pipeline.py unchanged; pipeline re-exports every name here."""
import ipaddress
import re
from typing import Any, List, Optional


# ======================================================================== C2 hosts in extracted configs
_C2_URL_RX = re.compile(r"https?://[^\s'\"<>]{3,200}", re.I)


_C2_HOST_RX = re.compile(r"(?<![\w.-])(?:(?:\d{1,3}\.){3}\d{1,3}|[a-z0-9](?:[a-z0-9-]{0,62}\.)+[a-z]{2,24})(?::\d{1,5})?(?![\w-])", re.I)


# Keys whose values are network locations in CAPE configs (C2, CNCs, Hosts, Domains, Panel, Gate, Webhook ...).
_C2_KEY_RX = re.compile(r"c2|cnc|c&c|host|domain|url|uri|server|panel|gate|address|addr|\bip\b|ips|endpoint|webhook|"
                        r"telegram|discord|smtp|ftp|proxy|dns|onion|callback|beacon|controller|backup|fallback", re.I)


# Keys that look like addresses but are not: "version": "1.2.3.4", "mutex": "abc.xyz", keys, build ids.
_C2_SKIP_KEY_RX = re.compile(r"version|ver\b|build|mutex|campaign|botnet|bot_?id|key|crypt|aes|rc4|salt|\biv\b|hash|"
                             r"family|install|sleep|delay|pass|user|name|path|file|folder|registry|tag", re.I)


_FILE_EXT_TAIL = (".exe", ".dll", ".dat", ".txt", ".json", ".log", ".bin", ".tmp", ".ini", ".cfg")


def _valid_c2_host(h: str) -> bool:
    host = h.rsplit(":", 1)[0] if re.search(r":\d{1,5}$", h) else h
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
        ip = _clean_ip(host)
        return bool(ip) and not (ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_multicast)
    return not host.lower().endswith(_FILE_EXT_TAIL)


def _config_c2(cfg: Any, found: Optional[List[str]] = None, key: str = "") -> List[str]:
    """Network addresses in an extracted malware config. URLs count anywhere (unambiguous); bare IPs and domains only
    under network-looking keys, never under version/mutex/key/build-like ones, so "version": "1.2.3.4" is not a C2."""
    found = [] if found is None else found
    if isinstance(cfg, dict):
        for k, v in cfg.items():
            ks = str(k)
            if _C2_SKIP_KEY_RX.search(ks) and not _C2_KEY_RX.search(ks):
                _config_c2(v, found, "\x00skip")
            else:
                _config_c2(v, found, ks if _C2_KEY_RX.search(ks) else key)
    elif isinstance(cfg, (list, tuple)):
        for v in cfg:
            _config_c2(v, found, key)
    elif isinstance(cfg, str):
        for u in _C2_URL_RX.findall(cfg):
            if u not in found:
                found.append(u)
        if key and key != "\x00skip":
            rest = _C2_URL_RX.sub(" ", cfg)
            for h in _C2_HOST_RX.findall(rest):
                if h not in found and _valid_c2_host(h):
                    found.append(h)
    return found[:30]


# ======================================================================== domain classes
# Domains only Microsoft itself uses (pure background noise of a fresh Windows).
NOISE = ("microsoft.com", "windowsupdate.com", "windows.com", "msftconnecttest.com", "msftncsi.com", "live.com",
         "live.net", "bing.com", "bing.net", "msn.com", "office.com", "office.net", "office365.com", "microsoftonline.com", "msedge.net",
         "akadns.net", "digicert.com", "verisign.com", "sectigo.com", "globalsign.com", "lencr.org", "msocsp.com", "skype.com",
         "xboxlive.com", "microsoftstore.com", "onestore.ms", "aka.ms", "msauth.net", "msftauth.net", "gfx.ms", "sfx.ms",
         "login.windows.net", "graph.windows.net", "delivery.mp.microsoft.com",
         "usertrust.com",          # Sectigo / USERTrust certificate checks (crt., ocsp.)
         "passport.net")           # Microsoft's old sign-in host, seen in Windows components' memory


ADOBE = ("adobe.com", "adobe.io", "adobelogin.com", "adobess.com", "adobedtm.com", "typekit.net", "behance.net", "adobecc.com", "adobe.net", "omtrdc.net",
         "contentcredentials.org", "contentauthenticity.org")      # Content Credentials (C2PA), led by Adobe


# Crash / error reporting services ordinary programs send to. Shown, but not listed as unknown addresses.
TELEMETRY = ("sentry.io", "bugsnag.com", "crashlytics.com")


CLASS_TELEMETRY = "Hata raporlama / telemetri"


# Infrastructure anyone can rent: Windows uses some of it too, but so does malware (e.g. data sent to *.blob.core.windows.net).
SHARED_CLOUD = ("windows.net", "azureedge.net", "azurefd.net", "trafficmanager.net", "azurewebsites.net", "cloudapp.azure.com",
                "akamaized.net", "akamaiedge.net", "akamaihd.net", "edgekey.net", "edgesuite.net", "amazonaws.com", "cloudfront.net",
                "googleusercontent.com", "storage.googleapis.com", "appspot.com", "firebaseio.com", "firebasestorage.googleapis.com",
                "digitaloceanspaces.com", "r2.dev", "herokuapp.com", "vercel.app", "netlify.app", "github.io", "fastly.net",
                "b-cdn.net", "backblazeb2.com")


# Services that cracked installers have no business talking to, and that stealers/loaders use all the time:
# C2 over chat APIs, paste sites, tunnels, dynamic DNS, anonymous file drops, and "what is my IP" lookups.
ABUSED = ("api.telegram.org", "t.me", "discord.com", "discordapp.com", "discordapp.net", "pastebin.com", "paste.ee", "hastebin.com",
          "rentry.co", "raw.githubusercontent.com", "gist.githubusercontent.com", "ngrok.io", "ngrok-free.app", "ngrok.app",
          "trycloudflare.com", "workers.dev", "duckdns.org", "no-ip.com", "ddns.net", "hopto.org", "zapto.org", "sytes.net",
          "serveo.net", "transfer.sh", "file.io", "gofile.io", "catbox.moe", "anonfiles.com", "temp.sh", "bashupload.com",
          "api.ipify.org", "ipify.org", "ip-api.com", "ipinfo.io", "icanhazip.com", "checkip.amazonaws.com", "ifconfig.me",
          "myexternalip.com", "ipwho.is", "ipapi.co", "wtfismyip.com", "freegeoip.app")


CLASS_ABUSED = "KÖTÜYE KULLANIMA AÇIK SERVİS — incele"


CLASS_CLOUD = "Paylaşımlı bulut / CDN — incele"


CLASS_UNKNOWN = "BİLİNMEYEN — incele"


def _match(d: str, suffixes) -> bool:
    return any(d == s or d.endswith("." + s) for s in suffixes)


def domain_class(d: str) -> str:
    raw = (d or "").strip().lower().rstrip(".")
    if not raw:
        return "Yerel (gürültü)"
    if raw.startswith("[") and "]" in raw:
        host_only = raw[1:raw.index("]")]
    elif raw.count(":") == 1:
        host_only = raw.split(":", 1)[0]
    else:
        host_only = raw
    host_only = host_only.rstrip(".")
    if not host_only:
        return "Yerel (gürültü)"
    if _match(host_only, ABUSED):
        return CLASS_ABUSED
    if _match(host_only, ADOBE):
        return "Adobe"
    if _match(host_only, NOISE):
        return "Windows/Microsoft (gürültü)"
    if _match(host_only, TELEMETRY):
        return CLASS_TELEMETRY
    if _match(host_only, SHARED_CLOUD):
        return CLASS_CLOUD
    ip_obj = _clean_ip(host_only)
    if ip_obj and (ip_obj.is_multicast or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_private or ip_obj.is_unspecified):
        return "Yerel (gürültü)"
    if (
        host_only.endswith((".arpa", ".local", ".mshome.net", ".home.arpa", ".internal", ".lan"))
        or host_only == "wpad"
        or host_only.startswith("wpad.")
        or "." not in host_only
    ):
        return "Yerel (gürültü)"
    return CLASS_UNKNOWN


_NOISE_DOMAIN_CLASSES = {"Windows/Microsoft (gürültü)", "Yerel (gürültü)", "Hata raporlama / telemetri"}


def _clean_ip(raw: Any) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    txt = str(raw or "").strip()
    if not txt:
        return None
    if txt.startswith("[") and "]" in txt:
        txt = txt[1:txt.index("]")]
    try:
        return ipaddress.ip_address(txt)
    except ValueError:
        return None
