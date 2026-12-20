"""Parse a pasted raw email (with headers) and judge the header evidence."""
import re, email
from email import policy
from email.utils import parseaddr
from html import unescape
from urllib.parse import urlparse
from common import reg_domain, imitated_brand

HDR = re.compile(r"^(received|from|return-path|delivered-to|subject|message-id|authentication-results|date|to):", re.I | re.M)

def looks_like_raw_email(text: str) -> bool:
    if "\n\n" not in text:
        return False
    return len(HDR.findall(text.split("\n\n", 1)[0])) >= 2

def _dom(addr: str) -> str:
    return addr.split("@")[-1].lower() if "@" in addr else ""

def parse(raw: str) -> dict:
    m = email.message_from_string(raw, policy=policy.default)
    name, addr = parseaddr(str(m.get("From", "")))
    d = {"from_name": name, "from_addr": addr.lower(), "subject": str(m.get("Subject", "")),
         "reply_to": parseaddr(str(m.get("Reply-To", "")))[1].lower(),
         "return_path": parseaddr(str(m.get("Return-Path", "")))[1].lower(), "auth": {}}
    # Receiving mail servers record SPF / DKIM / DMARC verdicts in these headers.
    blob = " ".join(str(h) for h in m.get_all("Authentication-Results", []) + m.get_all("Received-SPF", []))
    for k in ("spf", "dkim", "dmarc"):
        hit = re.search(rf"\b{k}\s*=\s*(\w+)", blob, re.I)
        if hit:
            d["auth"][k] = hit.group(1).lower()
    if "spf" not in d["auth"]:
        hit = re.match(r"\s*(pass|fail|softfail|neutral|none)\b", " ".join(str(h) for h in m.get_all("Received-SPF", [])), re.I)
        if hit:
            d["auth"]["spf"] = hit.group(1).lower()
    text = html = ""
    for part in m.walk():
        try:
            if part.get_content_type() == "text/plain":
                text += part.get_content()
            elif part.get_content_type() == "text/html":
                html += part.get_content()
        except Exception:
            pass
    links, mismatch = [], []
    for href, label in re.findall(r'<a\s[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', html, re.I | re.S):
        links.append(href)
        label = re.sub(r"<[^>]+>", "", label).strip()
        if re.match(r"(https?://)?[\w-]+(\.[\w-]+)+", label, re.I):   # the visible text looks like a link
            lh = urlparse(label if "://" in label else "http://" + label).hostname
            hh = urlparse(href).hostname
            if lh and hh and reg_domain(lh) != reg_domain(hh):
                mismatch.append((label, href))
    d["body"] = text or unescape(re.sub(r"<[^>]+>", " ", html))
    d["links"], d["mismatch"] = links, mismatch
    return d

def findings(d: dict, notes: list) -> list:
    out = []
    def add(w, t, desc, cat="Phishing"):
        out.append(dict(w=w, t=t, d=desc, c=cat))
    a = d["auth"]
    if not a:
        notes.append("No SPF, DKIM or DMARC results were found in the headers, so sender authentication could not be judged.")
    for k, bad_w in (("spf", 25), ("dkim", 20), ("dmarc", 25)):
        v = a.get(k)
        if v in ("fail", "softfail", "none", "permerror", "temperror"):
            add(bad_w if v in ("fail", "permerror") else 12, f"{k.upper()} check {v}",
                f"The receiving mail server could not verify the sender with {k.upper()}, so the “From” address may be forged.")
    fd = _dom(d["from_addr"])
    if d["reply_to"] and reg_domain(_dom(d["reply_to"])) != reg_domain(fd):
        add(15, "Reply-To differs from sender", "Replies go to a different domain than the one shown in “From”.")
    if d["return_path"] and fd and reg_domain(_dom(d["return_path"])) != reg_domain(fd):
        add(8, "Return-Path differs from sender", "The real sending domain differs from the displayed one (also seen in some mailing lists).")
    brand = imitated_brand(d["from_name"].lower().replace(" ", ""))
    if brand and fd and not any(fd == o or fd.endswith("." + o) for o in [brand[1]]):
        add(25, "Display name claims a brand", f"The sender name mentions “{brand[0]}” but the address is from {fd}.")
    for label, href in d["mismatch"][:3]:
        add(25, "Link text does not match its destination", f"The email shows “{label}” but the link actually goes to {href}.")
    return out
