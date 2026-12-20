# SafeLens: Cybersecurity Awareness Platform (with live threat checks)

Mini Project BAD586, Dept. of AI & Data Science, BGS College of Engineering and Technology.

## Easiest way: no install, no terminal
Double-click `SafeLens.html`. It opens in your browser and works on its own. When you are online it also looks up DNS records, domain age and sender mail records straight from the browser. Blocklists, TLS certificate and redirect checks need the Python version below.

## Quick start (full version with Python)
Windows: double-click `run.bat`. Mac or Linux: `./run.sh`. Then open http://127.0.0.1:5000

## Run manually
```
pip install -r requirements.txt
python app.py            # open http://127.0.0.1:5000
python -m unittest discover tests -v     # 18 tests, no internet needed
```
Optional: copy `.env.example` to `.env` and add a Google Safe Browsing key (`GSB_API_KEY`) and/or a VirusTotal key (`VT_API_KEY`). Both have free tiers and turn on automatically when set. Without them, SafeLens still runs free, no-key live threat checks (OpenPhish, Phishing Army, Cloudflare Security DNS).

## What "is it real?" means here
No tool can prove a link or sender is 100% safe. SafeLens combines independent evidence and shows each piece, so the user can see why.

| Layer | Check | File |
|---|---|---|
| Rules | scam keywords (arrest threats, secrecy, OTP requests, urgency, app install, risky permissions) | `engine.py` `TEXT_RULES` |
| Rules | URL structure (IP host, shortener, @, punycode, risky ending, brand lookalike, fake app store, .apk) | `engine.py` `url_findings` |
| Rules | sender address (free mail with official name, brand lookalike, risky domain) | `engine.py` `sender_findings` |
| Email headers | SPF / DKIM / DMARC verdicts, Reply-To and Return-Path mismatch, display-name brand claim, link text vs real destination | `emailcheck.py` |
| Live | DNS: does the domain exist and is it public | `intel.py` |
| Live | Domain age via RDAP (new domains are a strong scam signal, cached 6 hrs) | `intel.py` |
| Live | TLS certificate validity and age (verified with `certifi`) | `intel.py` |
| Live | Redirect chain followed safely (private addresses blocked), checks destination against blocklists, serves an Android app? | `intel.py` |
| Live | Free blocklists (no API key): OpenPhish feed, Phishing Army (149k+ aggregated domains), Cloudflare Security DNS (1.1.1.2) | `intel.py` |
| Live | Optional API blocklists: Google Safe Browsing (`GSB_API_KEY`), VirusTotal (`VT_API_KEY`) | `intel.py` |
| Live | Sender domain: exists, has mail servers, SPF/DMARC records, age | `intel.py` |

**Scoring:** every finding has a weight. Weights add up (cap 100): under 25 Low, 25 to 54 Medium, 55+ High. A confirmed blocklist hit forces at least 85.

## Safety notes
- The server contacts the links it is given (to read redirects). Redirect hops are checked so internal addresses (127.x, 10.x, 169.254.x) are never fetched. Run it on a normal machine, not inside a sensitive network.
- If the server has no internet it skips live checks instead of marking every domain fake.
- Rate limit: 12 analyses per minute per visitor. Input limit: 30,000 characters.
- Results are indicative. A new, unlisted scam site can still score Low; an old legitimate site can be hijacked. Verify through official channels.

## Layout
`app.py` Flask API and static server, `engine.py` scoring, `intel.py` live lookups, `emailcheck.py` header parsing, `common.py` helpers, `static/` the web interface, `tests/` unit tests.

## Deploy online (optional)
The `Procfile` runs the app with gunicorn, so it works on Render, Railway or similar hosts. Set `GSB_API_KEY` and `VT_API_KEY` as environment variables there.
