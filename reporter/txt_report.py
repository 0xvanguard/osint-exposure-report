"""
reporter/txt_report.py
Generates a plain-text raw data dump for technical reference.
"""
import json
from datetime import datetime


class TXTReport:
    def __init__(self, results: dict, output_path: str):
        self.results = results
        self.out_path = output_path

    def generate(self):
        domain = self.results.get("domain", "N/A")
        risk   = self.results.get("risk", {})
        mods   = self.results.get("modules", {})
        lines  = [
            "=" * 70,
            "  OSINT EXPOSURE REPORT — RAW DATA DUMP",
            f"  Domain    : {domain}",
            f"  Generated : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"  Risk Level: {risk.get('level','N/A')} | Score: {risk.get('score',0)}/100",
            "=" * 70,
            "",
            "[SUBDOMAINS]",
        ]
        for s in mods.get("subdomains", []):
            lines.append(f"  {s['subdomain']}  |  {s['not_before'][:10]}  |  {s['issuer'][:50]}")

        lines += ["", "[DNS RECORDS]"]
        dns = mods.get("dns", {})
        for rtype in ["A", "MX", "NS", "TXT"]:
            for r in dns.get(rtype, []):
                lines.append(f"  {rtype:5} {r}")

        email_sec = dns.get("email_security", {})
        lines += ["", "[EMAIL SECURITY]",
                  f"  SPF  : {email_sec.get('spf') or 'NOT FOUND'}",
                  f"  DMARC: {email_sec.get('dmarc') or 'NOT FOUND'}",
                  f"  DKIM : {email_sec.get('dkim') or 'NOT FOUND'}"]

        lines += ["", "[OPEN PORTS]"]
        for p in mods.get("ports", []):
            if p.get("state") == "open":
                lines.append(f"  {p['port']:6} {p['service']:15} {p.get('product','')} {p.get('version','')}")

        lines += ["", "[EXPOSED EMAILS]"]
        for e in mods.get("emails", []):
            lines.append(f"  {e.get('email','')}  [{e.get('type','')}]  {e.get('position','')}")

        lines += ["", "[IP REPUTATION]"]
        for r in mods.get("ip_reputation", []):
            lines.append(f"  {r['ip']:20} Score:{r.get('abuse_score',0):3}  Reports:{r.get('total_reports',0):5}  {r.get('country','?')}  {r.get('isp','')}")

        lines += ["", "[FINDINGS]"]
        for f in risk.get("findings", []):
            lines.append(f"  [{f['severity']:8}] {f['id']} — {f['title']}")
            lines.append(f"    {f['description']}")
            lines.append(f"    → {f['recommendation']}")
            lines.append("")

        lines += ["", "[RAW JSON]"]
        lines.append(json.dumps(self.results, ensure_ascii=False, indent=2))

        with open(self.out_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
