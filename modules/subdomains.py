"""
modules/subdomains.py
Enumerate subdomains via crt.sh Certificate Transparency API.
"""
import requests
import time

CRT_URL = "https://crt.sh/?q={domain}&output=json"


class SubdomainEnumerator:
    def __init__(self, domain: str, timeout: int = 60):
        self.domain = domain
        self.timeout = timeout

    def run(self) -> list[dict]:
        """Return list of {subdomain, issuer, not_before} dicts."""
        url = CRT_URL.format(domain=f"%.{self.domain}")
        try:
            resp = requests.get(url, timeout=self.timeout, headers={"Accept": "application/json"})
            resp.raise_for_status()
            data = resp.json()
        except Exception:
            # Retry once
            time.sleep(3)
            resp = requests.get(url, timeout=self.timeout, headers={"Accept": "application/json"})
            resp.raise_for_status()
            data = resp.json()

        seen = set()
        results = []
        for entry in data:
            names = entry.get("name_value", "").split("\n")
            for name in names:
                name = name.strip().lower()
                if name and name not in seen and self.domain in name:
                    seen.add(name)
                    results.append({
                        "subdomain": name,
                        "issuer": entry.get("issuer_name", "N/A"),
                        "not_before": entry.get("not_before", "N/A"),
                    })
        return sorted(results, key=lambda x: x["subdomain"])
