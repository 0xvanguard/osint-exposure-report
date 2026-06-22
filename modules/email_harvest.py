"""
modules/email_harvest.py
Harvest exposed email addresses via Hunter.io API and scraping fallback.
"""
import re
import requests
from bs4 import BeautifulSoup

HUNTER_URL = "https://api.hunter.io/v2/domain-search?domain={domain}&api_key={key}&limit=100"
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
}


class EmailHarvester:
    def __init__(self, domain: str, api_key: str | None = None, timeout: int = 60):
        self.domain = domain
        self.api_key = api_key
        self.timeout = timeout

    def _hunter_api(self) -> list[dict]:
        url = HUNTER_URL.format(domain=self.domain, key=self.api_key)
        resp = requests.get(url, timeout=self.timeout, headers=HEADERS)
        data = resp.json().get("data", {})
        emails = []
        for entry in data.get("emails", []):
            emails.append({
                "email": entry.get("value"),
                "type": entry.get("type", "generic"),
                "first_name": entry.get("first_name", ""),
                "last_name": entry.get("last_name", ""),
                "position": entry.get("position", ""),
                "source": "hunter.io",
            })
        return emails

    def _scrape_emails(self) -> list[dict]:
        found = set()
        pattern = re.compile(r"[a-zA-Z0-9._%+\-]+@" + re.escape(self.domain))
        search_url = f"https://www.google.com/search?q=%22%40{self.domain}%22&num=20"
        try:
            resp = requests.get(search_url, timeout=self.timeout, headers=HEADERS)
            for match in pattern.findall(resp.text):
                found.add(match.lower())
        except Exception:
            pass
        return [{"email": e, "type": "scraped", "source": "web_scraping"} for e in found]

    def run(self) -> list[dict]:
        if self.api_key:
            try:
                return self._hunter_api()
            except Exception:
                pass
        return self._scrape_emails()
