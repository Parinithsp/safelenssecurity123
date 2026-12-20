"""Run:  python -m unittest discover tests -v     (no internet needed: network calls are mocked)"""
import os, sys, unittest
from unittest.mock import patch
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import engine, intel, emailcheck

RAW = """From: "HDFC Bank" <support.hdfc@gmail.com>
Reply-To: help@hdfc-secure.top
Return-Path: <bounce@mailer.xyz>
Authentication-Results: mx.google.com; spf=fail smtp.mailfrom=gmail.com; dkim=none; dmarc=fail
Subject: Account suspended
Content-Type: text/html; charset=utf-8

<html><body>Dear customer verify KYC within 2 hours <a href="http://hdfc-kyc.top/login">https://www.hdfcbank.com</a></body></html>
"""

class Rules(unittest.TestCase):
    def a(self, t, s=""): return engine.analyze(t, s, live=False)
    def test_digital_arrest_is_high(self):
        r = self.a("CBI officer: you are under digital arrest. Stay on the video call, do not tell anyone. Pay the fine now.")
        self.assertEqual(r["level"], "High"); self.assertGreater(r["cats"]["Digital arrest"], 40)
    def test_fake_kyc_link(self):
        self.assertEqual(self.a("Your SBI KYC expires in 2 hours. Share OTP: http://sbi-kyc-verify.xyz/login")["level"], "High")
    def test_normal_message_low(self):
        self.assertEqual(self.a("Meet at 5 near the library. Mr.Sharma and file.txt are coming.")["score"], 0)
    def test_real_bank_site_low(self):
        self.assertEqual(self.a("https://www.sbi.co.in/web/personal-banking")["score"], 0)
        self.assertEqual(self.a("sbi.co.in")["score"], 0)        # bare domain is not 'no HTTPS'
    def test_fake_app_store(self):
        self.assertTrue(any(f["t"] == "Fake app store page" for f in self.a("http://playstore-apps.xyz/app")["findings"]))
    def test_defanged_link_is_read(self):
        self.assertTrue(self.a("hxxp://paytm-reward[.]top/claim")["urls"])
    def test_sender_on_free_mail(self):
        r = self.a("Verify your account", "support.hdfc@gmail.com")
        self.assertTrue(any("free email" in f["t"] for f in r["findings"]))

class Email(unittest.TestCase):
    def test_header_analysis(self):
        self.assertTrue(emailcheck.looks_like_raw_email(RAW))
        r = engine.analyze(RAW, live=False)
        titles = [f["t"] for f in r["findings"]]
        for t in ("SPF check fail", "DMARC check fail", "Reply-To differs from sender", "Link text does not match its destination"):
            self.assertIn(t, titles)
        self.assertEqual(r["level"], "High")

class Live(unittest.TestCase):
    """Network is mocked to prove the live layer adds the right evidence."""
    def run_live(self, **over):
        p = dict(online=True, is_public_host=True, openphish=None, phishing_army=False, cloudflare_security_dns=False,
                 domain_age_days=900, tls_info={"valid": True, "issuer": "X", "age_days": 90, "days_left": 60},
                 follow={"chain": ["https://example.com/"], "status": 200, "content_type": "text/html"})
        p.update(over)
        with patch.object(intel, "online", return_value=p["online"]), patch.object(intel, "is_public_host", return_value=p["is_public_host"]), \
             patch.object(intel, "openphish", return_value=p["openphish"]), \
             patch.object(intel, "phishing_army", return_value=p["phishing_army"]), \
             patch.object(intel, "cloudflare_security_dns", return_value=p["cloudflare_security_dns"]), \
             patch.object(intel, "domain_age_days", return_value=p["domain_age_days"]), \
             patch.object(intel, "tls_info", return_value=p["tls_info"]), patch.object(intel, "follow", return_value=p["follow"]):
            return engine.analyze("https://example.com/", live=True)
    def test_clean_site(self):
        r = self.run_live(); self.assertEqual(r["level"], "Low"); self.assertEqual(r["mode"], "live")
    def test_blocklist_hit_forces_high(self):
        r = self.run_live(openphish="exact"); self.assertEqual(r["level"], "High"); self.assertGreaterEqual(r["score"], 85)
    def test_phishing_army_hit_forces_high(self):
        r = self.run_live(phishing_army=True); self.assertEqual(r["level"], "High"); self.assertGreaterEqual(r["score"], 85)
    def test_cloudflare_security_dns_hit_forces_high(self):
        r = self.run_live(cloudflare_security_dns=True); self.assertEqual(r["level"], "High"); self.assertGreaterEqual(r["score"], 85)
    def test_no_api_key_skip_clutter(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GSB_API_KEY", None); os.environ.pop("VT_API_KEY", None)
            r = self.run_live()
        names = [c["name"] for c in r["checks"]]
        self.assertIn("OpenPhish blocklist", names)
        self.assertIn("Phishing Army blocklist", names)
        self.assertIn("Cloudflare Security DNS", names)
        self.assertNotIn("Google Safe Browsing", names)
        self.assertNotIn("VirusTotal", names)
    def test_new_domain_raises_risk(self):
        r = self.run_live(domain_age_days=3); self.assertGreaterEqual(r["score"], 30)
    def test_bad_certificate(self):
        r = self.run_live(tls_info={"valid": False, "error": "hostname mismatch"}); self.assertGreaterEqual(r["score"], 25)
    def test_dead_domain(self):
        r = self.run_live(is_public_host=None); self.assertTrue(any(f["t"] == "Domain does not resolve" for f in r["findings"]))
    def test_offline_server_does_not_cause_false_alarms(self):
        r = self.run_live(online=False); self.assertEqual(r["mode"], "rules"); self.assertEqual(r["score"], 0)

class Security(unittest.TestCase):
    def test_ssrf_guard_blocks_internal(self):
        self.assertIs(intel.is_public_host("127.0.0.1"), False)
        self.assertIs(intel.is_public_host("10.0.0.5"), False)
        self.assertIs(intel.is_public_host("169.254.169.254"), False)

if __name__ == "__main__":
    unittest.main()
