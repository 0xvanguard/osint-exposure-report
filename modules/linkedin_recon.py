"""
modules/linkedin_recon.py
Basic LinkedIn company info via web scraping (no login required).
"""
import requests
from bs4 import BeautifulSoup
import re

HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; LinkedInBot/1.0; +https://www.linkedin.com/)",
    "Accept-Language": "es-ES,es;q=0.9,en;q=0.8",
}


class LinkedInRecon:
    def __init__(self, domain: str, timeout: int = 60):
        self.domain = domain
        self.timeout = timeout
        # Derive company slug from domain (best effort)
        self.company_slug = domain.split(".")[0]

    def _search_linkedin(self) -> dict:
        """Search LinkedIn via public company page (no auth needed for meta info)."""
        url = f"https://www.linkedin.com/company/{self.company_slug}/"
        try:
            resp = requests.get(url, timeout=self.timeout, headers=HEADERS)
            soup = BeautifulSoup(resp.text, "lxml")

            name = None
            desc = None
            employees = None

            # OG tags
            og_title = soup.find("meta", property="og:title")
            if og_title:
                name = og_title.get("content", "").split(" | ")[0].strip()

            og_desc = soup.find("meta", property="og:description")
            if og_desc:
                desc = og_desc.get("content", "").strip()

            # Employee count pattern
            text = soup.get_text()
            match = re.search(r"([\d,]+)\s*(?:employees|empleados|seguidores)", text, re.IGNORECASE)
            if match:
                employees = match.group(1)

            return {
                "company_name": name or self.company_slug,
                "description": desc or "",
                "employee_count": employees or "N/A",
                "linkedin_url": url,
            }
        except Exception as e:
            return {
                "company_name": self.company_slug,
                "description": "",
                "employee_count": "N/A",
                "linkedin_url": "",
                "error": str(e),
            }

    def run(self) -> dict:
        return self._search_linkedin()
