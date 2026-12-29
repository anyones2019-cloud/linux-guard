# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Group outgoing destinations by organisation or domain, to keep Outbound Watch quiet."""
import ipaddress, re

PRIVATE_LABEL = "private network / VPN tunnel"
PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "fc00::/7", "fe80::/10", "169.254.0.0/16", "127.0.0.0/8", "::1/128")]
GOOGLE_NETS = [ipaddress.ip_network(n) for n in ("2a00:1450::/32", "2001:4860::/32")]

ORGANISATIONS = {
    "Google": ("1e100.net", "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
               "youtube.com", "ytimg.com", "ggpht.com", "googlevideo.com", "google.co.uk"),
    "Amazon": ("cloudfront.net", "amazonaws.com", "amazon.com", "awsglobalaccelerator.com",
               "media-amazon.com", "ssl-images-amazon.com"),
    "Cloudflare": ("cloudflare.com", "cloudflare.net", "cloudflare-dns.com", "one.one.one.one"),
    "Akamai": ("akamai.net", "akamaiedge.net", "akamaihd.net", "akamaized.net", "akamaitechnologies.com",
               "edgekey.net", "edgesuite.net"),
    "Fastly": ("fastly.net", "fastly.com", "fastlylb.net"),
    "Microsoft": ("microsoft.com", "msedge.net", "azureedge.net", "azure.com", "windows.net",
                  "trafficmanager.net", "live.com", "office.com", "office.net"),
    "Apple": ("apple.com", "icloud.com", "aaplimg.com", "cdn-apple.com"),
    "Meta": ("facebook.com", "fbcdn.net", "facebook.net", "fbsv.net", "instagram.com", "whatsapp.net"),
    "Mozilla": ("mozilla.com", "mozilla.org", "mozilla.net"),
    "GitHub": ("github.com", "githubusercontent.com"),
    "Valve": ("steampowered.com", "steamcontent.com", "steamserver.net", "valvesoftware.com"),
    "MEGA": ("mega.nz", "mega.co.nz", "mega.io"),
    "Proton": ("proton.me", "protonmail.com", "protonvpn.com", "protonvpn.net"),
}
DOMAINS = {d: org for org, ds in ORGANISATIONS.items() for d in ds}
ASNS = {"15169": "Google", "396982": "Google", "16509": "Amazon", "14618": "Amazon",
        "13335": "Cloudflare", "20940": "Akamai", "16625": "Akamai", "54113": "Fastly",
        "8075": "Microsoft", "8068": "Microsoft", "32934": "Meta", "714": "Apple"}
OWNER_PATTERNS = [
    ("Google", r"google(?: llc| inc)?|google-\d+"),
    ("Amazon", r"amazon(?:\.com(?:,? inc\.?)?| technologies(?: inc\.?)?| web services.*|-0?3| aws.*)?|aws.*"),
    ("Cloudflare", r"cloudflare(?:net)?(?:,? inc\.?)?"),
    ("Akamai", r"akamai(?: technologies.*| international.*)?"),
    ("Fastly", r"fastly(?:,? inc\.?)?"),
    ("Microsoft", r"microsoft(?: corporation| corp.*)?"),
]
MULTI_SUFFIX = set("""
co.uk org.uk me.uk ac.uk gov.uk net.uk ltd.uk plc.uk
com.au net.au org.au edu.au gov.au co.nz net.nz org.nz
co.jp ne.jp or.jp ac.jp go.jp co.kr or.kr ne.kr
com.br net.br org.br com.cn net.cn org.cn com.hk com.sg com.tw
com.mx com.ar com.tr co.in net.in org.in co.za org.za co.il
com.pl net.pl com.ua com.my com.sa com.eg com.ph com.vn
""".split())

BROWSER_IDS = {
    "com.brave.browser", "org.mozilla.firefox", "org.mozilla.firefox_esr", "com.google.chrome",
    "org.chromium.chromium", "com.vivaldi.vivaldi", "io.gitlab.librewolf-community",
    "com.microsoft.edge", "org.gnome.epiphany", "org.kde.falkon", "org.kde.konqueror",
    "com.opera.opera", "one.ablaze.floorp", "app.zen_browser.zen",
}
BROWSER_NAMES = {
    "brave", "brave-browser", "brave-browser-beta", "brave-browser-nightly", "brave browser",
    "firefox", "firefox-bin", "firefox-esr", "mozilla firefox",
    "chrome", "google-chrome", "google-chrome-stable", "google-chrome-beta", "google-chrome-unstable",
    "google chrome", "chromium", "chromium-browse", "chromium-browser",
    "vivaldi", "vivaldi-bin", "vivaldi-stable", "librewolf",
    "msedge", "microsoft-edge", "microsoft-edge-stable", "microsoft-edge-beta", "microsoft-edge-dev",
    "microsoft edge", "edge", "epiphany", "epiphany-browser", "gnome-web", "gnome web",
    "falkon", "konqueror", "opera", "zen", "zen-bin", "floorp",
}


def address(ip):
    try:
        a = ipaddress.ip_address(str(ip or ""))
    except ValueError:
        return None
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        return a.ipv4_mapped
    return a


def is_private(ip):
    a = address(ip)
    return a is not None and any(a.version == n.version and a in n for n in PRIVATE_NETS)


def registrable_domain(host):
    h = str(host or "").strip().lower().rstrip(".")
    if not h or address(h) is not None or not re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+", h):
        return ""
    if h.endswith((".arpa", ".local", ".lan", ".home", ".internal")):
        return ""
    labels = h.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_SUFFIX:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def normalise_owner(owner):
    owner = " ".join(str(owner or "").split())
    for name, pattern in OWNER_PATTERNS:
        if re.fullmatch(pattern, owner.lower()):
            return name
    return owner


def parse_range(value):
    try:
        start, end = str(value or "").split(" - ", 1)
        a, b = ipaddress.ip_address(start), ipaddress.ip_address(end)
        if a.version == b.version and int(a) <= int(b):
            return a.version, int(a), int(b)
    except ValueError:
        pass
    return None


class Ranges:
    def __init__(self, cache):
        self.items = {}
        for v in cache.values():
            if not isinstance(v, dict) or v.get("status") != "ok" or not (v.get("owner") or v.get("asns")):
                continue
            r = parse_range(v.get("range"))
            if r and r not in self.items:
                self.items[r] = v

    def find(self, ip):
        a = address(ip)
        if a is None or not a.is_global:
            return {}
        n = int(a)
        best, size = {}, None
        for (version, start, end), v in self.items.items():
            if version == a.version and start <= n <= end and (size is None or end - start < size):
                best, size = v, end - start
        return best


def identify(ip, hostname="", destination="", cache=None, ranges=None):
    cache = cache or {}
    a = address(ip)
    if a is not None and is_private(str(a)):
        return {"key": "private", "owner": PRIVATE_LABEL, "domain": "", "private": True}
    domain = registrable_domain(hostname) or registrable_domain(destination)
    if domain:
        owner = DOMAINS.get(domain, "")
        return {"key": "org:" + owner.lower() if owner else "domain:" + domain,
                "owner": owner, "domain": domain, "private": False}
    if a is not None and any(a.version == n.version and a in n for n in GOOGLE_NETS):
        return {"key": "org:google", "owner": "Google", "domain": "", "private": False}
    c = cache.get(str(a)) if a is not None else None
    if not isinstance(c, dict) or c.get("status") != "ok" or not (c.get("owner") or c.get("asns")):
        c = ranges.find(ip) if ranges is not None else {}
    if c:
        asns = [str(x).upper().removeprefix("AS") for x in (c.get("asns") or [])]
        owner = next((ASNS[x] for x in asns if x in ASNS), "") or normalise_owner(c.get("owner"))
        if owner:
            return {"key": "org:" + owner.lower(), "owner": owner, "domain": "", "private": False}
        if asns:
            return {"key": "asn:" + asns[0], "owner": "AS" + asns[0], "domain": "", "private": False}
    value = str(a) if a is not None else str(ip or destination or "unknown")
    return {"key": "ip:" + value, "owner": "", "domain": "", "private": False}


def label(info, hostname=""):
    if info.get("private"):
        return PRIVATE_LABEL
    from . import outbound_lookup
    hint = outbound_lookup.location_hint(hostname)
    city = hint.removeprefix("Server location hint: ").removesuffix(" (from hostname)") if hint else ""
    owner, domain = info.get("owner") or "", info.get("domain") or ""
    if owner:
        extra = [x for x in (domain, city) if x]
        return owner + (" (" + ", ".join(extra) + ")" if extra else "")
    if domain:
        return domain + (f" ({city})" if city else "")
    return str(info.get("key", "")).removeprefix("ip:")


def is_browser(e):
    """True for web browsers. e may be a recorded event or a program row."""
    info = e.get("app_info") if isinstance(e.get("app_info"), dict) else e
    friendly = e.get("friendly") if isinstance(e.get("friendly"), dict) else {}
    key = str(e.get("app_id") or e.get("id") or "").lower()
    fp = str(e.get("flatpak") or "").lower()
    if fp in BROWSER_IDS:
        return True
    prefix, _, rest = key.partition(":")
    if prefix == "flatpak" and rest in BROWSER_IDS:
        return True
    if prefix in ("app", "snap"):
        if rest in BROWSER_NAMES:
            return True
        if prefix == "snap" and rest.split("_")[0] in BROWSER_NAMES:
            return True
    if prefix in ("service", "update", "core"):
        return False
    if prefix in ("appimage", "desktop") or key == "":
        names = [str(e.get("process") or "").lower(), str(e.get("program") or e.get("name") or "").lower()]
        if any(n in BROWSER_NAMES for n in names):
            return True
    if prefix in ("app", "flatpak", "snap", "appimage", "desktop"):
        for item in (info, friendly):
            if item.get("category") == "Browsers" or item.get("app_type") == "Web browser":
                return True
    return False
