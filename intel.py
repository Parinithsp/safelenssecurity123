"""Live lookups: DNS, domain age (RDAP), TLS certificate, redirects, and blocklists.
Every function fails soft: network errors return None / raise, the caller reports 'skipped'."""
import base64, ipaddress, socket, ssl, time, threading
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin
import dns.resolver, requests
try:
    import certifi
    _CAFILE = certifi.where()
except ImportError:
    _CAFILE = None
from common import reg_domain

UA = {"User-Agent": "SafeLens-awareness-project/1.0"}
_op_lock = threading.Lock()
_pa_lock = threading.Lock()
_rdap_lock = threading.Lock()
_online = {"t": 0, "ok": False}
_rdap_cache = {}  # reg_domain -> (timestamp, age_days_or_None)

def online() -> bool:
    """Is this server connected to the internet? Avoids marking every domain 'fake' when offline."""
    if time.time() - _online["t"] > 30:
        try:
            socket.getaddrinfo("example.com", 443)
            _online["ok"] = True
        except OSError:
            _online["ok"] = False
        _online["t"] = time.time()
    return _online["ok"]

def is_public_host(host: str):
    """True = public internet, False = private/internal (SSRF guard), None = does not resolve."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return None
    return all(ipaddress.ip_address(i[4][0].split("%")[0]).is_global for i in infos)

def domain_age_days(host: str):
    reg = reg_domain(host)
    with _rdap_lock:
        hit = _rdap_cache.get(reg)
        if hit and time.time() - hit[0] < 21600:
            return hit[1]
    r = requests.get(f"https://rdap.org/domain/{reg}", timeout=10, headers=UA)
    if r.status_code != 200:
        return None
    age = None
    for ev in r.json().get("events", []):
        if ev.get("eventAction") == "registration":
            when = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
            age = (datetime.now(timezone.utc) - when).days
            break
    with _rdap_lock:
        _rdap_cache[reg] = (time.time(), age)
    return age

def tls_info(host: str) -> dict:
    ctx = ssl.create_default_context(cafile=_CAFILE)
    try:
        with socket.create_connection((host, 443), timeout=5) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            c = t.getpeercert()
    except ssl.SSLCertVerificationError as e:
        return {"valid": False, "error": e.verify_message}
    issuer = dict(x[0] for x in c.get("issuer", ()))
    start, end = ssl.cert_time_to_seconds(c["notBefore"]), ssl.cert_time_to_seconds(c["notAfter"])
    return {"valid": True, "issuer": issuer.get("organizationName", "unknown"),
            "age_days": int((time.time() - start) / 86400), "days_left": int((end - time.time()) / 86400)}

def follow(url: str, max_hops: int = 5) -> dict:
    """Follow redirects by hand, checking every hop against the SSRF guard. Never downloads the body."""
    chain, cur, ctype, status = [url], url, "", None
    for _ in range(max_hops):
        p = urlparse(cur)
        if p.scheme not in ("http", "https") or p.port not in (None, 80, 443) or is_public_host(p.hostname or "") is not True:
            break
        r = requests.get(cur, allow_redirects=False, timeout=(3, 5), stream=True, headers=UA)
        status, loc, ctype = r.status_code, r.headers.get("Location"), r.headers.get("Content-Type", "")
        r.close()
        if status in (301, 302, 303, 307, 308) and loc:
            cur = urljoin(cur, loc)
            chain.append(cur)
        else:
            break
    return {"chain": chain, "status": status, "content_type": ctype}

# ---- blocklists -------------------------------------------------------------
_op = {"t": 0, "urls": set(), "hosts": set()}
_pa = {"t": 0, "domains": set()}

def openphish(url: str):
    """OpenPhish community feed (free, refreshed hourly). Returns 'exact', 'host' or None."""
    with _op_lock:
        if time.time() - _op["t"] > 3600:
            r = requests.get("https://openphish.com/feed.txt", timeout=10, headers=UA)
            r.raise_for_status()
            lines = [l.strip().lower().rstrip("/") for l in r.text.splitlines() if l.strip()]
            _op.update(t=time.time(), urls=set(lines), hosts={urlparse(l).hostname for l in lines})
    if url.lower().rstrip("/") in _op["urls"]:
        return "exact"
    return "host" if (urlparse(url).hostname or "") in _op["hosts"] else None

def phishing_army(host: str) -> bool:
    """Phishing Army aggregated blocklist (free, no key): PhishTank, OpenPhish, CERT.PL, Phishunt, etc."""
    with _pa_lock:
        if time.time() - _pa["t"] > 14400:
            r = requests.get("https://phishing.army/download/phishing_army_blocklist.txt", timeout=15, headers=UA)
            r.raise_for_status()
            doms = {l.strip().lower() for l in r.text.splitlines() if l.strip() and not l.startswith("#")}
            _pa.update(t=time.time(), domains=doms)
    h = host.lower().strip(".")
    reg = reg_domain(h).lower()
    doms = _pa["domains"]
    while h:
        if h in doms:
            return True
        if h == reg or "." not in h:
            break
        h = h.split(".", 1)[1]
    return False

def cloudflare_security_dns(host: str):
    """Cloudflare Security DNS-over-HTTPS (1.1.1.2, free, no key): blocks known malware & phishing."""
    r = requests.get("https://security.cloudflare-dns.com/dns-query",
                     params={"name": host, "type": "A"},
                     headers={"Accept": "application/dns-json", **UA}, timeout=6)
    r.raise_for_status()
    data = r.json()
    answers = [str(a.get("data", "")) for a in data.get("Answer", [])]
    comments = " ".join(str(c) for c in data.get("Comment", [])).lower()
    if any(ip in ("0.0.0.0", "::") for ip in answers) or "censored" in comments or "blocked" in comments:
        return True
    return False

def safe_browsing(url: str, key: str) -> list:
    body = {"client": {"clientId": "safelens", "clientVersion": "1.0"},
            "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                           "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"], "threatEntries": [{"url": url}]}}
    r = requests.post("https://safebrowsing.googleapis.com/v4/threatMatches:find", params={"key": key}, json=body, timeout=6)
    r.raise_for_status()
    return [m["threatType"] for m in r.json().get("matches", [])]

def virustotal(url: str, key: str):
    uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    r = requests.get(f"https://www.virustotal.com/api/v3/urls/{uid}", headers={"x-apikey": key}, timeout=8)
    if r.status_code == 404:
        return None            # never scanned before
    r.raise_for_status()
    return r.json()["data"]["attributes"]["last_analysis_stats"]

# ---- email sender domain ----------------------------------------------------
def mail_dns(domain: str) -> dict:
    res = dns.resolver.Resolver()
    res.lifetime = 4
    out = {"mx": False, "exists": True, "spf": False, "dmarc": False}
    try:
        out["mx"] = bool(res.resolve(domain, "MX"))
    except dns.resolver.NXDOMAIN:
        out["exists"] = False
        return out
    except Exception:
        try:
            out["mx"] = bool(res.resolve(domain, "A"))
        except Exception:
            pass
    for name, key, tag in ((domain, "spf", "v=spf1"), ("_dmarc." + domain, "dmarc", "v=dmarc1")):
        try:
            out[key] = any(tag in str(r).lower() for r in res.resolve(name, "TXT"))
        except Exception:
            pass
    return out
