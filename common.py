"""Shared helpers: domain parsing and the list of brands scammers imitate."""
import re
import tldextract

# Uses the public-suffix list bundled with the package, so no network is needed.
_ext = tldextract.TLDExtract(suffix_list_urls=())

# brand keyword -> its genuine domains
BRANDS = {
    "sbi": ["sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"], "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"], "axis": ["axisbank.com"], "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"], "npci": ["npci.org.in"], "irctc": ["irctc.co.in"],
    "amazon": ["amazon.in", "amazon.com"], "google": ["google.com", "google.co.in"],
}

def reg_domain(host: str) -> str:
    """example.co.in for mail.example.co.in"""
    e = _ext(host)
    return getattr(e, "top_domain_under_public_suffix", None) or e.registered_domain or host

def has_valid_suffix(host: str) -> bool:
    return bool(_ext(host).suffix)

def is_ip(host: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host or ""))

def is_official(host: str, domains) -> bool:
    host = host.lower()
    return any(host == d or host.endswith("." + d) for d in domains)

def imitated_brand(host: str):
    """Return the brand a host pretends to be (mentions the name, is not the real domain)."""
    for brand, domains in BRANDS.items():
        if brand in host and not is_official(host, domains):
            return brand, domains[0]
    return None
