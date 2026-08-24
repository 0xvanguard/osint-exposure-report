"""Tests for modules/risk_engine.py"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.risk_engine import RiskEngine


class TestRiskEngine:
    def _make_modules(self, **overrides):
        """Create a mock modules dict with sensible defaults."""
        base = {
            "dns": {
                "A": ["1.2.3.4"],
                "MX": ["mx.example.com"],
                "NS": ["ns1.example.com"],
                "TXT": [],
                "email_security": {
                    "spf": "v=spf1 include:_spf.google.com ~all",
                    "dmarc": "v=DMARC1; p=reject",
                    "dkim": "google: v=dkim1; p=MIGf...",
                },
            },
            "subdomains": [],
            "ports": [],
            "emails": [],
            "ip_reputation": [],
        }
        base.update(overrides)
        return base

    def test_clean_site_low_risk(self):
        modules = self._make_modules()
        engine = RiskEngine(modules)
        result = engine.calculate()
        assert result["score"] == 0
        assert result["level"] == "BAJO"
        assert result["findings"] == []

    def test_missing_spf_raises_score(self):
        modules = self._make_modules()
        modules["dns"]["email_security"]["spf"] = None
        engine = RiskEngine(modules)
        result = engine.calculate()
        assert any(f["id"] == "F01" for f in result["findings"])
        assert result["score"] >= 15

    def test_missing_dmarc_raises_score(self):
        modules = self._make_modules()
        modules["dns"]["email_security"]["dmarc"] = None
        engine = RiskEngine(modules)
        result = engine.calculate()
        assert any(f["id"] == "F02" for f in result["findings"])
        assert result["score"] >= 15

    def test_rdp_exposed_is_critical(self):
        modules = self._make_modules()
        modules["ports"] = [{"port": 3389, "state": "open"}]
        engine = RiskEngine(modules)
        result = engine.calculate()
        assert any(f["id"] == "F04" for f in result["findings"])
        assert result["score"] >= 25

    def test_database_exposed_is_critical(self):
        modules = self._make_modules()
        modules["ports"] = [{"port": 27017, "state": "open"}]
        engine = RiskEngine(modules)
        result = engine.calculate()
        assert any(f["id"] == "F05" for f in result["findings"])
        assert result["score"] >= 25

    def test_many_subdomains_medium_risk(self):
        modules = self._make_modules()
        modules["subdomains"] = [{"subdomain": f"sub{i}.example.com"} for i in range(25)]
        engine = RiskEngine(modules)
        result = engine.calculate()
        assert any(f["id"] == "F06" for f in result["findings"])

    def test_many_emails_medium_risk(self):
        modules = self._make_modules()
        modules["emails"] = [{"email": f"user{i}@example.com"} for i in range(10)]
        engine = RiskEngine(modules)
        result = engine.calculate()
        assert any(f["id"] == "F07" for f in result["findings"])

    def test_abuse_ip_high_risk(self):
        modules = self._make_modules()
        modules["ip_reputation"] = [{"ip": "1.2.3.4", "abuse_score": 50}]
        engine = RiskEngine(modules)
        result = engine.calculate()
        assert any(f["id"] == "F08" for f in result["findings"])
        assert result["score"] >= 20

    def test_score_capped_at_100(self):
        modules = self._make_modules()
        modules["dns"]["email_security"]["spf"] = None
        modules["dns"]["email_security"]["dmarc"] = None
        modules["dns"]["email_security"]["dkim"] = None
        modules["ports"] = [{"port": 3389, "state": "open"}, {"port": 27017, "state": "open"}]
        modules["ip_reputation"] = [{"ip": "1.2.3.4", "abuse_score": 50}]
        modules["subdomains"] = [{"subdomain": f"s{i}.x.com"} for i in range(30)]
        modules["emails"] = [{"email": f"e{i}@x.com"} for i in range(10)]
        engine = RiskEngine(modules)
        result = engine.calculate()
        assert result["score"] <= 100

    def test_attacker_time_estimates(self):
        modules = self._make_modules()
        modules["dns"]["email_security"]["spf"] = None
        modules["ports"] = [{"port": 3389, "state": "open"}]
        engine = RiskEngine(modules)
        result = engine.calculate()
        assert "attacker_time" in result
        assert "attacker_desc" in result
