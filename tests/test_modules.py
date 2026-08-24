"""Tests for modules with mocked external calls"""
import sys
import os
from unittest.mock import patch, MagicMock
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.subdomains import SubdomainEnumerator
from modules.dns_recon import DNSRecon
from modules.email_harvest import EmailHarvester
from modules.ip_reputation import IPReputation


class TestSubdomainEnumerator:
    @patch("modules.subdomains.requests.get")
    def test_parses_crtsh_response(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.json.return_value = [
            {"name_value": "mail.example.com\nweb.example.com", "issuer_name": "Let's Encrypt", "not_before": "2024-01-15"},
            {"name_value": "api.example.com", "issuer_name": "DigiCert", "not_before": "2024-02-01"},
        ]
        mock_resp.raise_for_status = MagicMock()
        mock_get.return_value = mock_resp

        enumerator = SubdomainEnumerator("example.com")
        results = enumerator.run()
        subs = {r["subdomain"] for r in results}
        assert len(results) == 3
        assert "mail.example.com" in subs
        assert "web.example.com" in subs
        assert "api.example.com" in subs

    @patch("modules.subdomains.requests.get")
    def test_deduplicates(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.json.return_value = [
            {"name_value": "mail.example.com", "issuer_name": "LE", "not_before": "2024-01-01"},
            {"name_value": "mail.example.com", "issuer_name": "LE", "not_before": "2024-01-01"},
        ]
        mock_resp.raise_for_status = MagicMock()
        mock_get.return_value = mock_resp

        enumerator = SubdomainEnumerator("example.com")
        results = enumerator.run()
        assert len(results) == 1

    @patch("modules.subdomains.requests.get")
    def test_filters_unrelated_domains(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.json.return_value = [
            {"name_value": "mail.other.com", "issuer_name": "LE", "not_before": "2024-01-01"},
            {"name_value": "api.example.com", "issuer_name": "LE", "not_before": "2024-01-01"},
        ]
        mock_resp.raise_for_status = MagicMock()
        mock_get.return_value = mock_resp

        enumerator = SubdomainEnumerator("example.com")
        results = enumerator.run()
        assert len(results) == 1
        assert results[0]["subdomain"] == "api.example.com"


class TestDNSRecon:
    @patch("modules.dns_recon.dns.resolver.Resolver")
    def test_returns_structured_data(self, MockResolver):
        mock_resolver = MagicMock()
        MockResolver.return_value = mock_resolver
        mock_resolver.resolve.side_effect = Exception("No records")

        recon = DNSRecon("example.com")
        result = recon.run()
        assert "A" in result
        assert "MX" in result
        assert "NS" in result
        assert "TXT" in result
        assert "email_security" in result

    @patch("modules.dns_recon.dns.resolver.Resolver")
    def test_spf_detection(self, MockResolver):
        mock_resolver = MagicMock()
        MockResolver.return_value = mock_resolver

        def side_effect(name, rtype):
            answer = MagicMock()
            answer.__iter__ = MagicMock(return_value=iter(['v=spf1 include:_spf.google.com ~all']))
            return answer

        mock_resolver.resolve.side_effect = side_effect

        recon = DNSRecon("example.com")
        result = recon.run()
        assert result["email_security"]["spf"] is not None
        assert "spf1" in result["email_security"]["spf"]

    @patch("modules.dns_recon.dns.resolver.Resolver")
    def test_dmarc_detection(self, MockResolver):
        mock_resolver = MagicMock()
        MockResolver.return_value = mock_resolver

        def side_effect(name, rtype):
            if "_dmarc" in name:
                answer = MagicMock()
                answer.__iter__ = MagicMock(return_value=iter(['v=DMARC1; p=reject']))
                return answer
            raise Exception("NXDOMAIN")

        mock_resolver.resolve.side_effect = side_effect

        recon = DNSRecon("example.com")
        result = recon.run()
        assert result["email_security"]["dmarc"] is not None
        assert "DMARC1" in result["email_security"]["dmarc"]

    @patch("modules.dns_recon.dns.resolver.Resolver")
    def test_no_spf_returns_none(self, MockResolver):
        mock_resolver = MagicMock()
        MockResolver.return_value = mock_resolver
        mock_resolver.resolve.side_effect = Exception("No records")

        recon = DNSRecon("example.com")
        result = recon.run()
        assert result["email_security"]["spf"] is None


class TestEmailHarvester:
    @patch("modules.email_harvest.requests.get")
    def test_hunter_api(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {
            "data": {
                "emails": [
                    {"value": "admin@example.com", "type": "personal", "first_name": "John", "last_name": "Doe", "position": "CEO"},
                    {"value": "info@example.com", "type": "generic", "first_name": "", "last_name": "", "position": ""},
                ]
            }
        }
        mock_get.return_value = mock_resp

        harvester = EmailHarvester("example.com", api_key="test-key")
        results = harvester.run()
        assert len(results) == 2
        assert results[0]["email"] == "admin@example.com"
        assert results[0]["source"] == "hunter.io"

    @patch("modules.email_harvest.requests.get")
    def test_scraping_fallback(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.text = '<html>contact admin@example.com or sales@example.com</html>'
        mock_get.return_value = mock_resp

        harvester = EmailHarvester("example.com")
        results = harvester.run()
        assert len(results) >= 1
        assert all(r["source"] == "web_scraping" for r in results)


class TestIPReputation:
    @patch("modules.ip_reputation.socket.gethostbyname")
    def test_resolves_ip(self, mock_resolve):
        mock_resolve.return_value = "1.2.3.4"
        rep = IPReputation("example.com", {"A": []})
        ips = rep._get_ips()
        assert "1.2.3.4" in ips

    @patch("modules.ip_reputation.requests.get")
    def test_ip_api_fallback(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {
            "status": "success",
            "country": "US",
            "isp": "Cloudflare",
            "org": "Cloudflare Inc",
        }
        mock_get.return_value = mock_resp

        rep = IPReputation("example.com", {"A": ["1.2.3.4"]})
        results = rep.run()
        assert len(results) == 1
        assert results[0]["country"] == "US"
        assert results[0]["source"] == "ip-api.com"

    def test_uses_dns_a_records(self):
        rep = IPReputation("example.com", {"A": ["1.1.1.1", "8.8.8.8"]})
        ips = rep._get_ips()
        assert "1.1.1.1" in ips
        assert "8.8.8.8" in ips
