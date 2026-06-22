"""
modules/dns_recon.py
DNS record enumeration and email security checks (SPF, DMARC, DKIM).
"""
import dns.resolver

COMMON_DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "mail", "dkim", "smtp", "k1", "key1"]


class DNSRecon:
    def __init__(self, domain: str, timeout: int = 60):
        self.domain = domain
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = 10
        self.resolver.lifetime = 10

    def _query(self, name: str, rtype: str) -> list[str]:
        try:
            answers = self.resolver.resolve(name, rtype)
            return [str(r) for r in answers]
        except Exception:
            return []

    def _check_spf(self) -> str | None:
        txt_records = self._query(self.domain, "TXT")
        for r in txt_records:
            if "v=spf1" in r.lower():
                return r.strip('"')
        return None

    def _check_dmarc(self) -> str | None:
        records = self._query(f"_dmarc.{self.domain}", "TXT")
        for r in records:
            if "v=dmarc1" in r.lower():
                return r.strip('"')
        return None

    def _check_dkim(self) -> str | None:
        for selector in COMMON_DKIM_SELECTORS:
            records = self._query(f"{selector}._domainkey.{self.domain}", "TXT")
            for r in records:
                if "v=dkim1" in r.lower() or "p=" in r.lower():
                    return f"{selector}: {r.strip(chr(34))}"
        return None

    def run(self) -> dict:
        return {
            "A":   self._query(self.domain, "A"),
            "MX":  self._query(self.domain, "MX"),
            "NS":  self._query(self.domain, "NS"),
            "TXT": self._query(self.domain, "TXT"),
            "email_security": {
                "spf":   self._check_spf(),
                "dmarc": self._check_dmarc(),
                "dkim":  self._check_dkim(),
            },
        }
