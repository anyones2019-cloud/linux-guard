# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Look up destination owners. Public RDAP registries; no API key or account."""
import ipaddress, json, re, urllib.error, urllib.parse, urllib.request

from . import outbound

TIMEOUT = 8


def fetch(url):
    if not url.startswith("https://"):
        raise ValueError("only HTTPS is used for lookups")
    req = urllib.request.Request(url, headers={"Accept": "application/rdap+json, application/json",
                                               "User-Agent": "Linux-Guard-Outbound-Watch"})

    class NoPlainRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            if not newurl.startswith("https://"):
                raise urllib.error.URLError("refused a redirect to an unencrypted address")
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    with urllib.request.build_opener(NoPlainRedirect).open(req, timeout=TIMEOUT) as r:
        return json.loads(r.read(2 * 1024 * 1024).decode("utf-8"))


def parse_target(text):
    """IP, IP:port, [IPv6]:port, host name or URL -> ('ip'|'host', value)."""
    s = str(text or "").strip()
    if not s:
        raise RuntimeError("give an IP address or a host name")
    try:
        return "ip", outbound.norm_ip(s)
    except ValueError:
        pass
    try:
        u = urllib.parse.urlsplit(s if "://" in s else "//" + s)
        host = u.hostname
    except ValueError:
        host = None
    if host:
        try:
            return "ip", outbound.norm_ip(host)
        except ValueError:
            pass
        try:
            host = host.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError:
            host = ""
        if host and len(host) <= 253 and all(
                re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", part) for part in host.split(".")):
            return "host", host
    raise RuntimeError(f"'{outbound.clean(s)}' is not an IP address or a host name")


def _entities(entities, depth=0):
    if depth > 4 or not isinstance(entities, list):
        return
    for e in entities:
        if isinstance(e, dict):
            yield e
            yield from _entities(e.get("entities"), depth + 1)


def _entity_name(e):
    vcard = e.get("vcardArray")
    vals = {}
    if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
        for item in vcard[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] in ("fn", "org"):
                v = item[3]
                if isinstance(v, list):
                    v = " ".join(str(x) for x in v)
                if v:
                    vals.setdefault(item[0], str(v))
    return outbound.clean(vals.get("fn") or vals.get("org") or "")


def _registrant_country(data):
    """ARIN and some other registries put the country in the owner's address card."""
    entities = list(_entities(data.get("entities")))
    for e in entities:
        if "registrant" not in (e.get("roles") or []):
            continue
        vcard = e.get("vcardArray")
        if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
            continue
        for item in vcard[1]:
            if not isinstance(item, list) or len(item) < 4 or item[0] != "adr":
                continue
            params = item[1] if isinstance(item[1], dict) else {}
            value = item[3]
            if isinstance(value, list) and len(value) >= 7:
                country = value[6]
                if isinstance(country, list):
                    country = " ".join(str(x) for x in country if x)
                if isinstance(country, str) and country.strip():
                    return country.strip()
            cc = params.get("cc")
            if isinstance(cc, str) and re.fullmatch(r"[A-Za-z]{2}", cc.strip()):
                return cc.strip().upper()
            label = params.get("label")
            if isinstance(label, str):
                parts = [x.strip() for x in label.replace("\\n", "\n").splitlines() if x.strip()]
                # Only the last of several address lines is the country.
                if len(parts) >= 2:
                    last = parts[-1].rsplit(",", 1)[-1].strip()
                    if last and not any(ch.isdigit() for ch in last):
                        return last
    return ""


def parse_rdap(data):
    data = data if isinstance(data, dict) else {}
    orgs = []
    for e in _entities(data.get("entities")):
        roles = e.get("roles") or []
        if "registrant" in roles:
            n = _entity_name(e)
            # maintenance objects are not the owner
            if n and not n.upper().endswith("-MNT") and n not in orgs:
                orgs.append(n)
    asns = []

    def add(v):
        m = re.fullmatch(r"(?i)(?:AS)?\s*(\d+)", str(v).strip())
        if m:
            a = "AS" + m.group(1)
            if a not in asns:
                asns.append(a)

    for k in ("arin_originas0_originautnums", "originAutnums", "origin_asns"):
        v = data.get(k)
        if isinstance(v, list):
            for x in v:
                add(x)
    if data.get("nicbr_autnum") is not None:
        v = data["nicbr_autnum"]
        for x in v if isinstance(v, list) else [v]:
            add(x)
    descriptions = []
    for r in data.get("remarks") or []:
        if not isinstance(r, dict):
            continue
        for line in r.get("description") or []:
            line = str(line)
            descriptions.append(line)
            for m in re.finditer(r"\b(?:AS|ASN)\s*[:#]?\s*(\d{1,10})\b", line):
                add(m.group(1))
    country = data.get("country") or _registrant_country(data)
    return {"network": outbound.clean(data.get("name") or ""),
            "organisations": orgs, "asns": asns,
            "country": outbound.clean(country),
            "range": (f"{data.get('startAddress')} - {data.get('endAddress')}"
                      if data.get("startAddress") and data.get("endAddress") else "")}


# Amazon CloudFront reverse DNS puts the edge location after the server name:
# server-13-224-77-62.man50.r.cloudfront.net -> Manchester (AWS re:Post).
# Only a small set of well-known airport codes; unknown codes produce no hint.
CLOUDFRONT_LOCATIONS = {
    "lhr": "London", "man": "Manchester", "dub": "Dublin", "cdg": "Paris",
    "fra": "Frankfurt", "ams": "Amsterdam", "mad": "Madrid", "mxp": "Milan",
    "arn": "Stockholm", "zrh": "Zurich", "waw": "Warsaw", "cph": "Copenhagen",
    "iad": "Ashburn", "jfk": "New York", "ord": "Chicago", "atl": "Atlanta",
    "dfw": "Dallas", "mia": "Miami", "sfo": "San Francisco", "sea": "Seattle",
    "lax": "Los Angeles", "yyz": "Toronto", "gru": "Sao Paulo",
    "nrt": "Tokyo", "icn": "Seoul", "sin": "Singapore", "bom": "Mumbai",
    "syd": "Sydney", "jnb": "Johannesburg",
}


def location_hint(*hostnames):
    for h in hostnames:
        if not isinstance(h, str):
            continue
        m = re.fullmatch(r"server-[0-9a-f-]+\.([a-z]{3})[0-9]{1,3}\.r\.cloudfront\.net\.?",
                         h.strip().lower())
        if m and m.group(1) in CLOUDFRONT_LOCATIONS:
            return f"Server location hint: {CLOUDFRONT_LOCATIONS[m.group(1)]} (from hostname)"
    return ""


def ripestat_country(ip, get=fetch):
    """Approximate country from RIPEstat's public MaxMind GeoLite data. No key needed."""
    try:
        a = ipaddress.ip_address(str(ip))
        if not a.is_global:
            return ""
        d = get("https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource=" +
                urllib.parse.quote(str(a), safe=""))
        data = d.get("data") if isinstance(d, dict) else None
        if not isinstance(data, dict) or d.get("status", "ok") != "ok":
            return ""
        countries = set()
        for resource in data.get("located_resources") or []:
            if not isinstance(resource, dict):
                continue
            for loc in resource.get("locations") or []:
                if not isinstance(loc, dict):
                    continue
                code = loc.get("country")
                if isinstance(code, str) and re.fullmatch(r"[A-Za-z]{2}", code.strip()):
                    countries.add(code.strip().upper())
        # A single IP should have one answer; do not choose between conflicting countries.
        return next(iter(countries)) if len(countries) == 1 else ""
    except (OSError, ValueError, TypeError, AttributeError, urllib.error.URLError):
        return ""


def add_country_fallback(entry, ip, get=fetch):
    if not entry.get("country"):
        country = ripestat_country(ip, get)
        if country:
            entry["country"] = country
            entry["country_source"] = "RIPEstat"
    return entry


def rdap_url(ip, get=fetch):
    a = ipaddress.ip_address(ip)
    try:
        boot = get(f"https://data.iana.org/rdap/ipv{a.version}.json")
        best, best_len = None, -1
        for prefixes, urls in boot.get("services", []):
            for p in prefixes:
                try:
                    net = ipaddress.ip_network(p, strict=False)
                except ValueError:
                    continue
                if a.version == net.version and a in net and net.prefixlen > best_len:
                    https = [u for u in urls if isinstance(u, str) and u.startswith("https://")]
                    if https:
                        best, best_len = https[0], net.prefixlen
        if best:
            return best.rstrip("/") + "/ip/" + urllib.parse.quote(str(a), safe="")
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    return "https://rdap.org/ip/" + urllib.parse.quote(str(a), safe="")


def lookup(target, get=fetch, dns=True):
    kind, value = parse_target(target)
    result = {"query": value, "addresses": [], "telemetry": [], "notes": []}
    _allow, tele, warnings = outbound.load_lists()
    result["notes"] += warnings
    if kind == "ip":
        ips = [value]
    else:
        res = outbound.lookups([("fwd", value)], timeout=4)
        ips = list(res.get(("fwd", value)) or [])
        ips.sort(key=lambda x: (ipaddress.ip_address(x).version, x))
        if not ips:
            result["notes"].append(f"Could not find an IP address for {value}.")
        if len(ips) > 3:
            result["notes"].append(f"{value} has {len(ips)} addresses; showing the first 3.")
            ips = ips[:3]

    def add_tele(names):
        for h, why in tele:
            if any(outbound.dest_matches(h, n) for n in names if n):
                item = {"host": h, "description": why}
                if item not in result["telemetry"]:
                    result["telemetry"].append(item)

    rev = outbound.lookups([("rev", ip) for ip in ips], timeout=3) if dns and ips else {}
    candidates = [h for h, _ in tele if outbound.exact_host(h)]
    fwd = outbound.lookups([("fwd", h) for h in candidates], timeout=3) if dns and ips else {}
    add_tele([value])
    for ip in ips:
        a = ipaddress.ip_address(ip)
        entry = {"ip": ip, "reverse_dns": rev.get(("rev", ip)) or "", "organisations": [], "asns": [],
                 "asn_source": "", "country": "", "network": "", "range": "", "rdap": "", "error": ""}
        known = [h for h in candidates if ip in (fwd.get(("fwd", h)) or [])]
        entry["known_hosts"] = known
        add_tele([ip, entry["reverse_dns"]] + known)
        # 198.18.0.0/15 is reserved for benchmarks (and used by some proxies); treat only global addresses as public
        if not a.is_global:
            entry["error"] = "Local or reserved address: there is no public registration to look up."
            result["addresses"].append(entry)
            continue
        try:
            url = rdap_url(ip, get)
            entry["rdap"] = url
            entry.update(parse_rdap(get(url)))
            if entry["asns"]:
                entry["asn_source"] = "RDAP"
        except (OSError, ValueError, urllib.error.URLError) as e:
            entry["error"] = f"RDAP lookup failed: {outbound.clean(e)}"
        add_country_fallback(entry, ip, get)
        if not entry["asns"]:
            # Many IP registration records do not contain the routing number. RIPEstat is public too.
            try:
                d = get("https://stat.ripe.net/data/network-info/data.json?resource=" +
                        urllib.parse.quote(ip, safe=""))
                nums = (d.get("data") or {}).get("asns") or []
                entry["asns"] = ["AS" + str(n) for n in nums if str(n).isdigit()]
                if entry["asns"]:
                    entry["asn_source"] = "RIPEstat (the RDAP record did not include an ASN)"
            except (OSError, ValueError, AttributeError, urllib.error.URLError):
                pass
        if entry["asns"]:
            try:
                n = entry["asns"][0][2:]
                if entry["asns"] and len(entry["asns"]) <= 3:
                    ad = get("https://rdap.org/autnum/" + n)
                    if isinstance(ad, dict) and ad.get("name"):
                        entry["asn_name"] = outbound.clean(ad["name"])
            except (OSError, ValueError, urllib.error.URLError):
                pass
        result["addresses"].append(entry)
    return result


def lines(r):
    out = [f"IP lookup: {r['query']}"]
    for a in r["addresses"]:
        out += [f"  Address:        {a['ip']}",
                f"  Reverse DNS:    {a['reverse_dns'] or 'not available'}"]
        hint = location_hint(a.get("reverse_dns"))
        if hint:
            out.append("  " + hint)
        if a.get("error"):
            out.append("  " + a["error"])
        if not a.get("error") or a.get("asns") or a.get("country"):
            out += [f"  Owner:          {', '.join(a['organisations']) or a['network'] or 'not given by RDAP'}",
                    f"  Network:        {a['network'] or 'not given'}" + (f" ({a['range']})" if a["range"] else ""),
                    f"  ASN:            {', '.join(a['asns']) or 'not available'}" +
                    (f" ({a['asn_name']})" if a.get("asn_name") else "") +
                    (f" - {a['asn_source']}" if a.get("asn_source") else ""),
                    f"  Country:        {a['country'] or 'not given by RDAP'}" +
                    (" - approximate (RIPEstat)" if a.get("country") and a.get("country_source") == "RIPEstat" else "")]
    if r["telemetry"]:
        for t in r["telemetry"]:
            out.append(f"  ** WARNING: on the telemetry list: {t['host']} ({t['description']}) **")
    else:
        out.append("  Telemetry list: not listed")
    out += ["  " + n for n in r["notes"]]
    return out
