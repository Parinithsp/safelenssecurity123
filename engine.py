"""SafeLens detection engine.
Layer 1 (offline rules): keywords, URL structure, sender address, email headers.
Layer 2 (live lookups):  DNS, domain age, TLS, redirects, blocklists, sender domain.
All findings carry a weight; the weights are added (cap 100) and mapped to Low / Medium / High."""
import os, re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse
import common, emailcheck, intel
from common import imitated_brand, is_ip, is_official, has_valid_suffix

def F(w, t, d, c="Phishing", **kw):
    return dict(w=w, t=t, d=d, c=c, **kw)

TEXT_RULES = [  # (weight, title, explanation, regex, category)
 (25, "Authority and arrest threat", "Scammers pose as CBI, police, customs or TRAI officers. No agency conducts “digital arrests”.", r"digital arrest|arrest warrant|\bcbi\b|narcotics|customs (officer|department)|enforcement directorate|money laundering|\btrai\b|cyber ?crime branch", "Digital arrest"),
 (25, "Secrecy or isolation demand", "Being told to stay on video call or tell no one is a hallmark of digital arrest scams.", r"do not (tell|disconnect)|don'?t tell|keep (this )?(strictly )?confidential|stay on (the )?(video )?call|do not inform", "Digital arrest"),
 (25, "App install or remote access request", "Malicious apps and remote tools like AnyDesk give attackers control of your phone.", r"\.apk\b|install (this |the )?app|anydesk|teamviewer|quick ?support|download (the |this )?app", "Malicious app"),
 (30, "Risky permission request", "Allowing unknown sources, accessibility or screen sharing hands control of your phone to the app.", r"unknown sources|accessibility (service|permission)|screen ?shar(e|ing)|allow (all )?permissions|grant (all )?permissions", "Malicious app"),
 (20, "Asks for sensitive details", "Banks and agencies never ask for OTP, PIN, CVV or passwords.", r"\botp\b|\bpin\b|\bcvv\b|password|aadhaar|pan card|card number|net ?banking", "Phishing"),
 (15, "Account suspension or KYC pressure", "Fake “KYC expired” and “account blocked” notices push you to click a link.", r"\bkyc\b|account (will be |has been )?(blocked|suspended|frozen)|verify your account|update your (details|account)", "Phishing"),
 (15, "Urgency language", "Pressure to act within minutes stops you from thinking.", r"urgent(ly)?|immediately|within \d+ ?(hours?|hrs?|minutes?|mins?)|last chance|act now|final notice|expires? (today|soon)", "Phishing"),
 (12, "Money, fine or prize bait", "Unexpected fines, refunds, lotteries and rewards are common hooks.", r"transfer|\bfine\b|penalty|refund|lottery|prize|reward|cashback|processing fee|you have won", "Phishing"),
]
SHORT = re.compile(r"(bit\.ly|tinyurl\.com|t\.co|goo\.gl|cutt\.ly|is\.gd|rb\.gy|shorturl\.at)$")
RISKY_TLD = re.compile(r"\.(xyz|top|click|zip|loan|work|tk|icu|gq|ml|cf|buzz)$")
URL_RE = re.compile(r"""(https?://[^\s<>"']+|(?<![@\w./-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>"']*)?)""", re.I)

def preprocess(t: str) -> str:
    t = t.replace("\r\n", "\n")
    t = re.sub(r"hxxp", "http", t, flags=re.I)
    t = re.sub(r"\[\.\]|\(\.\)|\(dot\)", ".", t, flags=re.I)
    return re.sub(r"[ \t]+", " ", t).strip()

def extract_urls(t: str) -> list:
    out = []
    for m in URL_RE.finditer(t):
        u = m.group(0).rstrip(".,);:!?'\"")
        try:
            host = urlparse(u if "://" in u else "http://" + u).hostname or ""
        except ValueError:
            continue
        if host and (is_ip(host) or has_valid_suffix(host)) and u not in out:
            out.append(u)
    return out

def text_findings(t: str) -> list:
    return [F(w, title, d, c) for w, title, d, rx, c in TEXT_RULES if re.search(rx, t, re.I)]

def url_findings(raw: str) -> list:
    explicit = re.match(r"^[a-z]+://", raw, re.I)
    try:
        u = urlparse(raw if explicit else "http://" + raw)
        h = (u.hostname or "").lower()
    except ValueError:
        h = ""
    if not h:
        return [F(10, "Malformed URL", "The link could not be parsed, which is unusual for legitimate links.", src=raw)]
    f = []
    def add(w, t, d, c="Phishing"):
        f.append(F(w, t, d, c, src=raw))
    if is_ip(h): add(25, "IP address instead of a domain", "Legitimate services use domain names, not raw IP addresses.")
    if SHORT.search(h): add(15, "Shortened link", "Short links hide the real destination.")
    if re.match(r"^http://", raw, re.I): add(10, "No HTTPS", "The connection is not encrypted.")
    if "@" in raw: add(20, "“@” inside the link", "Everything before @ is ignored by browsers, which hides the real host.")
    if len(h.split(".")) > 4: add(10, "Too many subdomains", "Attackers stack subdomains to make a fake host look official.")
    if len(raw) > 75: add(8, "Very long URL", "Long URLs can hide the real destination.")
    if "xn--" in h: add(20, "Punycode lookalike domain", "May imitate a known brand using foreign characters.")
    if RISKY_TLD.search(h): add(15, "Risky domain ending", "These endings are heavily used in throwaway scam sites.")
    if re.search(r"login|verify|secure|update|kyc|wallet|reward|claim", h): add(12, "Sensitive keyword in domain", "Words like login or verify are added to look trustworthy.")
    if h.count("-") >= 2: add(10, "Many hyphens in domain", "Fake domains often chain words with hyphens.")
    if re.search(r"\.apk($|\?)", u.path or "", re.I): add(25, "Direct app file download", "Apps outside the Play Store or App Store can be malware.", "Malicious app")
    if re.search(r"play-?store|playstore|app-?store|googleplay", h) and h not in ("play.google.com", "apps.apple.com"):
        add(25, "Fake app store page", "The address imitates an app store but is not play.google.com or apps.apple.com.", "Malicious app")
    if re.search(r"apkpure|apkmirror|apk-|-apk|apkdownload|modapk", h): add(20, "Third-party app download site", "Apps from unofficial sites skip store security checks.", "Malicious app")
    b = imitated_brand(h)
    if b: add(20, "Possible brand impersonation", f"The domain mentions “{b[0]}” but is not the official {b[1]}.")
    return f

def sender_findings(addr: str, text: str) -> list:
    m = re.fullmatch(r"[^@\s]+@([^@\s]+)", addr.lower())
    if not m:
        return [F(10, "Sender address looks malformed", "Genuine organisations send from a proper email address.")] if addr else []
    d, local, f = m.group(1), addr.split("@")[0].lower(), []
    if re.match(r"(gmail|yahoo|outlook|hotmail|rediffmail|proton)\.", d) and re.search(r"bank|support|care|police|cbi|official|helpdesk|service|kyc|security|gov", local):
        f.append(F(20, "Official-sounding name on a free email service", "Banks and agencies send from their own domain, not Gmail or Yahoo."))
    b = imitated_brand(d)
    if b: f.append(F(25, "Sender domain imitates a brand", f"The address mentions “{b[0]}” but is not from {b[1]}."))
    if RISKY_TLD.search(d): f.append(F(15, "Sender uses a risky domain ending", "Throwaway domains are common in phishing emails."))
    if d.count("-") >= 2 or re.search(r"\d{3,}", d): f.append(F(10, "Odd characters in sender domain", "Long hyphenated or numeric domains are often auto-generated."))
    return f

# ---------------------------------------------------------------------------- live
def live_url(url: str, keys: dict):
    checks, found, confirmed = [], [], False
    full = url if "://" in url else "http://" + url
    p = urlparse(full)
    host = (p.hostname or "").lower()
    def C(name, status, detail, w=0, title=None, cat="Phishing"):
        checks.append(dict(scope=host, name=name, status=status, detail=detail))
        if w: found.append(F(w, title or name, detail, cat, src=url))
    pub = intel.is_public_host(host)
    if pub is None:
        C("DNS", "bad", "This domain does not exist (or has been taken down).", 20, "Domain does not resolve"); return checks, found, confirmed
    if pub is False:
        C("DNS", "bad", "The address points to a private or internal network.", 25, "Internal address"); return checks, found, confirmed
    C("DNS", "ok", "The domain resolves on the public internet.")

    def safe(name, fn):
        try: return fn()
        except Exception as e:
            C(name, "skip", f"Lookup failed ({type(e).__name__}).")
    # blocklists (free, no API key required)
    r = safe("OpenPhish", lambda: intel.openphish(full))
    if r == "exact": C("OpenPhish blocklist", "bad", "This exact link is listed as phishing.", 60, "Listed on OpenPhish"); confirmed = True
    elif r == "host": C("OpenPhish blocklist", "bad", "This site hosts other listed phishing pages.", 50, "Host listed on OpenPhish"); confirmed = True
    elif r is None and not any(c["name"] == "OpenPhish" for c in checks): C("OpenPhish blocklist", "ok", "Not listed.")
    if not is_ip(host):
        pa = safe("Phishing Army blocklist", lambda: intel.phishing_army(host))
        if pa is True: C("Phishing Army blocklist", "bad", "Listed in the aggregated phishing blocklist (PhishTank, CERT.PL, Phishunt & more).", 60, "Listed on Phishing Army"); confirmed = True
        elif pa is False: C("Phishing Army blocklist", "ok", "Not listed (PhishTank, CERT.PL, Phishunt & more).")
        cf = safe("Cloudflare Security DNS", lambda: intel.cloudflare_security_dns(host))
        if cf is True: C("Cloudflare Security DNS", "bad", "Blocked by Cloudflare 1.1.1.2 as known malware or phishing.", 65, "Blocked by Cloudflare Security DNS"); confirmed = True
        elif cf is False: C("Cloudflare Security DNS", "ok", "Not flagged as malware or phishing.")
    # optional API-key blocklists (used automatically when configured)
    if keys.get("gsb"):
        m = safe("Google Safe Browsing", lambda: intel.safe_browsing(full, keys["gsb"]))
        if m: C("Google Safe Browsing", "bad", "Flagged: " + ", ".join(m).lower().replace("_", " ") + ".", 70, "Flagged by Google Safe Browsing"); confirmed = True
        elif m == []: C("Google Safe Browsing", "ok", "Not flagged.")
    if keys.get("vt"):
        st = safe("VirusTotal", lambda: intel.virustotal(full, keys["vt"]))
        if st is None and not any(c["name"] == "VirusTotal" for c in checks): C("VirusTotal", "skip", "This link has never been scanned there.")
        elif st:
            mal = st["malicious"] + st.get("phishing", 0)
            if mal >= 3: C("VirusTotal", "bad", f"{mal} security vendors flag this link.", 50, "Flagged by VirusTotal vendors", ); confirmed = True
            elif mal >= 1: C("VirusTotal", "warn", f"{mal} vendor(s) flag this link.", 20, "Flagged by a VirusTotal vendor")
            else: C("VirusTotal", "ok", "No vendor flags it.")
    # domain age
    if not is_ip(host):
        age = safe("Domain age", lambda: intel.domain_age_days(host))
        if age is None and not any(c["name"] == "Domain age" for c in checks): C("Domain age", "skip", "Registration date unavailable for this domain.")
        elif age is not None:
            if age < 30: C("Domain age", "bad", f"Registered only {age} day(s) ago. Scam sites are usually brand new.", 30 if age < 7 else 22, "Newly registered domain")
            elif age < 180: C("Domain age", "warn", f"Registered {age} days ago.", 8, "Recently registered domain")
            else: C("Domain age", "ok", f"Registered about {age // 365} year(s) ago." if age >= 365 else f"Registered {age} days ago.")
    # TLS
    if p.scheme != "http":
        t = safe("TLS certificate", lambda: intel.tls_info(host))
        if t:
            if not t["valid"]: C("TLS certificate", "bad", f"Certificate is not trusted: {t['error']}.", 25, "Invalid security certificate")
            elif t["age_days"] < 14: C("TLS certificate", "warn", f"Issued by {t['issuer']} only {t['age_days']} day(s) ago.", 5, "Brand-new certificate")
            else: C("TLS certificate", "ok", f"Valid, issued by {t['issuer']}.")
    # redirects
    rd = safe("Redirects", lambda: intel.follow(full))
    if rd:
        ch, ct = rd["chain"], rd["content_type"]
        if len(ch) == 1: C("Redirects", "ok", "No redirects.")
        else:
            moved = common.reg_domain(urlparse(ch[-1]).hostname or "") != common.reg_domain(host)
            C("Redirects", "warn" if moved or len(ch) > 3 else "ok", f"{len(ch) - 1} redirect(s), ends at {urlparse(ch[-1]).hostname}.", 15 if moved else (10 if len(ch) > 3 else 0), "Redirects to a different site")
            if moved:
                dest_host = (urlparse(ch[-1]).hostname or "").lower()
                for x in url_findings(ch[-1]):
                    found.append({**x, "t": "Destination: " + x["t"]})
                try:
                    if intel.openphish(ch[-1]) is not None:
                        C("Redirect blocklist", "bad", f"Redirect destination ({dest_host}) is listed on OpenPhish.", 60, "Redirects to OpenPhish site"); confirmed = True
                    elif dest_host and not is_ip(dest_host) and intel.phishing_army(dest_host):
                        C("Redirect blocklist", "bad", f"Redirect destination ({dest_host}) is listed on Phishing Army.", 60, "Redirects to Phishing Army site"); confirmed = True
                except Exception:
                    pass
        if "android.package-archive" in ct: C("Download type", "bad", "The page serves an Android app file.", 25, "Serves an Android app", "Malicious app")
    return checks, found, confirmed

def live_sender(addr: str):
    dom = addr.split("@")[-1].lower()
    checks, found = [], []
    def C(name, status, detail, w=0, title=None):
        checks.append(dict(scope=dom, name=name, status=status, detail=detail))
        if w: found.append(F(w, title or name, detail))
    try:
        r = intel.mail_dns(dom)
    except Exception as e:
        C("Sender DNS", "skip", f"Lookup failed ({type(e).__name__})."); return checks, found
    if not r["exists"]: C("Sender domain", "bad", "The sender’s domain does not exist, so the address is fake.", 30, "Sender domain does not exist"); return checks, found
    C("Mail servers", "ok" if r["mx"] else "warn", "The domain can receive mail." if r["mx"] else "No mail servers are set up for this domain.", 0 if r["mx"] else 15, "Sender domain has no mail servers")
    C("SPF / DMARC records", "ok" if r["spf"] and r["dmarc"] else "warn", f"SPF {'present' if r['spf'] else 'missing'}, DMARC {'present' if r['dmarc'] else 'missing'}. Big brands publish both.")
    try:
        age = intel.domain_age_days(dom)
        if age is not None and age < 30: C("Sender domain age", "bad", f"Registered only {age} day(s) ago.", 25, "Brand-new sender domain")
        elif age is not None and age < 180: C("Sender domain age", "warn", f"Registered {age} days ago.", 8, "Recently registered sender domain")
        elif age is not None: C("Sender domain age", "ok", "Established domain.")
    except Exception:
        pass
    return checks, found

# ---------------------------------------------------------------------------- main
def analyze(raw: str, sender: str = "", live: bool = True) -> dict:
    text, notes, findings, checks, confirmed = preprocess(raw), [], [], [], False
    body, mail = text, None
    if emailcheck.looks_like_raw_email(text):
        mail = emailcheck.parse(text)
        body, sender = preprocess(mail["body"]) or text, sender or mail["from_addr"]
        findings += emailcheck.findings(mail, notes)
        notes.append("Full email source detected: SPF, DKIM, DMARC and header checks were applied.")
    findings += text_findings(body + " " + (mail["subject"] if mail else ""))
    urls = extract_urls(body)
    for l in (mail["links"] if mail else []):
        if l not in urls and l.startswith("http"): urls.append(l)
    urls = urls[:5]
    for u in urls: findings += url_findings(u)
    if sender: findings += sender_findings(sender, body)
    mode = "rules"
    if live:
        if not intel.online():
            notes.append("This server has no internet access, so live lookups were skipped. Rule-based results only.")
        else:
            mode = "live"
            keys = {"gsb": os.getenv("GSB_API_KEY"), "vt": os.getenv("VT_API_KEY")}
            jobs = [("u", u) for u in urls[:3]] + ([("s", sender)] if "@" in sender else [])
            with ThreadPoolExecutor(max_workers=6) as ex:
                futs = [ex.submit(live_url, v, keys) if k == "u" else ex.submit(live_sender, v) for k, v in jobs]
                for (k, _), fu in zip(jobs, futs):
                    try: res = fu.result(timeout=25)
                    except Exception: notes.append("One live lookup timed out."); continue
                    checks += res[0]; findings += res[1]; confirmed = confirmed or (k == "u" and res[2])
    seen, uniq = set(), []
    for f in findings:
        key = (f["t"], f.get("src", ""))
        if key not in seen: seen.add(key); uniq.append(f)
    score = min(100, sum(f["w"] for f in uniq))
    if confirmed: score = max(score, 85)      # a blocklist hit is strong evidence on its own
    cats = {"Phishing": 0, "Digital arrest": 0, "Malicious app": 0}
    for f in uniq: cats[f["c"]] = min(100, cats[f["c"]] + f["w"])
    level = "Low" if score < 25 else "Medium" if score < 55 else "High"
    return {"score": score, "level": level, "findings": sorted(uniq, key=lambda f: -f["w"]), "cats": cats,
            "checks": checks, "notes": notes, "urls": urls, "mode": mode, "confirmed": confirmed}
