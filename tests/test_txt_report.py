"""Tests for reporter/txt_report.py"""
import sys
import os
import tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from reporter.txt_report import TXTReport


class TestTXTReport:
    def _make_results(self):
        return {
            "domain": "example.com",
            "risk": {
                "score": 45,
                "level": "MEDIO",
                "findings": [
                    {
                        "id": "F01",
                        "severity": "ALTO",
                        "title": "SPF no configurado",
                        "description": "Sin SPF.",
                        "recommendation": "Agregar registro SPF.",
                    }
                ],
            },
            "modules": {
                "subdomains": [
                    {"subdomain": "mail.example.com", "not_before": "2024-01-15T00:00:00", "issuer": "Let's Encrypt"},
                ],
                "dns": {
                    "A": ["1.2.3.4"],
                    "MX": ["mx.example.com"],
                    "NS": ["ns1.example.com"],
                    "TXT": ["v=spf1 include:_spf.google.com ~all"],
                    "email_security": {
                        "spf": None,
                        "dmarc": "v=DMARC1; p=reject",
                        "dkim": None,
                    },
                },
                "ports": [
                    {"port": 443, "state": "open", "service": "HTTPS", "product": "nginx", "version": "1.18"},
                    {"port": 22, "state": "closed", "service": "SSH"},
                ],
                "emails": [
                    {"email": "admin@example.com", "type": "personal", "position": "CEO"},
                ],
                "ip_reputation": [
                    {"ip": "1.2.3.4", "abuse_score": 10, "total_reports": 2, "country": "US", "isp": "Cloudflare"},
                ],
            },
        }

    def test_generates_file(self):
        results = self._make_results()
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
            path = f.name
        try:
            report = TXTReport(results, path)
            report.generate()
            assert os.path.exists(path)
            with open(path, "r") as f:
                content = f.read()
            assert "OSINT EXPOSURE REPORT" in content
            assert "example.com" in content
            assert "MEDIO" in content
            assert "F01" in content
            assert "SPF no configurado" in content
            assert "mail.example.com" in content
            assert "1.2.3.4" in content
        finally:
            os.unlink(path)

    def test_includes_raw_json(self):
        results = self._make_results()
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
            path = f.name
        try:
            report = TXTReport(results, path)
            report.generate()
            with open(path, "r") as f:
                content = f.read()
            assert "RAW JSON" in content
        finally:
            os.unlink(path)
