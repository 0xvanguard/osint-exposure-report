"""
modules/ip_reputation.py
Check IP reputation via AbuseIPDB free API with fallback to whois headers.
"""
import socket
import requests

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
HEADERS_BASE = {"Accept": "application/json"}


class IPReputation:
    def __init__(self, domain: str, dns_data: dict, api_key: str | None = None, timeout: int = 60):
        self.domain = domain
        self.dns_data = dns_data
        self.api_key = api_key
        self.timeout = timeout

    def _get_ips(self) -> list[str]:
        ips = list(self.dns_data.get("A", []))
        if not ips:
            try:
                ips = [socket.gethostbyname(self.domain)]
            except Exception:
                pass
        return list(set(ips))

    def _check_abuseipdb(self, ip: str) -> dict:
        headers = {**HEADERS_BASE, "Key": self.api_key}
        params = {"ipAddress": ip, "maxAgeInDays": 90, "verbose": False}
        resp = requests.get(ABUSEIPDB_URL, headers=headers, params=params, timeout=self.timeout)
        data = resp.json().get("data", {})
        return {
            "ip": ip,
            "abuse_score": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "country": data.get("countryCode", "N/A"),
            "isp": data.get("isp", "N/A"),
            "domain": data.get("domain", self.domain),
            "source": "abuseipdb",
        }

    def _check_no_api(self, ip: str) -> dict:
        """Return basic IP info without API key."""
        try:
            resp = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,isp,org", timeout=10)
            d = resp.json()
            return {
                "ip": ip,
                "abuse_score": 0,
                "total_reports": 0,
                "country": d.get("country", "N/A"),
                "isp": d.get("isp", "N/A"),
                "domain": self.domain,
                "source": "ip-api.com",
            }
        except Exception:
            return {"ip": ip, "abuse_score": 0, "total_reports": 0, "country": "N/A", "isp": "N/A", "domain": self.domain, "source": "none"}

    def run(self) -> list[dict]:
        ips = self._get_ips()
        results = []
        for ip in ips:
            if self.api_key:
                try:
                    results.append(self._check_abuseipdb(ip))
                except Exception:
                    results.append(self._check_no_api(ip))
            else:
                results.append(self._check_no_api(ip))
        return results
