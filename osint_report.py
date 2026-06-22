#!/usr/bin/env python3
"""
osint_report.py
Main CLI entry point for OSINT Exposure Report Tool.
Author : 0xVanguard
License: MIT
"""

import argparse
import os
import sys
import time
from datetime import datetime
from pathlib import Path
from dotenv import load_dotenv

from utils.logger import Logger
from modules.subdomains import SubdomainEnumerator
from modules.dns_recon import DNSRecon
from modules.port_scan import PortScanner
from modules.email_harvest import EmailHarvester
from modules.linkedin_recon import LinkedInRecon
from modules.ip_reputation import IPReputation
from modules.risk_engine import RiskEngine
from reporter.pdf_report import PDFReport
from reporter.txt_report import TXTReport

load_dotenv()

BANNER = r"""
  ___  ____  ___ _   _ _____   _____  ___  _   _ _     
 / _ \/ ___|_ _| \ | |_   _| |_   _|/ _ \| | | | |    
| | | \___ \| ||  \| | | |     | | | | | | | | | |    
| |_| |___) | || |\  | | |     | | | |_| | |_| | |___ 
 \___/|____/___|_| \_| |_|     |_|  \___/ \___/|_____|
                                                        
  OSINT Exposure Report  |  github.com/0xvanguard
"""


def parse_args():
    parser = argparse.ArgumentParser(
        description="OSINT Exposure Report — Automated reconnaissance & PDF report generator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n  python osint_report.py --domain empresa.com\n  python osint_report.py --domain startup.io --skip-ports --output /tmp/reports/"
    )
    parser.add_argument("--domain", required=True, help="Target domain (e.g. empresa.com)")
    parser.add_argument("--output", default="./reports", help="Output directory (default: ./reports)")
    parser.add_argument("--skip-ports", action="store_true", help="Skip nmap port scanning")
    parser.add_argument("--skip-linkedin", action="store_true", help="Skip LinkedIn scraping")
    parser.add_argument("--timeout", type=int, default=60, help="Per-module timeout in seconds (default: 60)")
    return parser.parse_args()


def main():
    print(BANNER)
    args = parse_args()
    log = Logger()

    domain = args.domain.strip().lower().removeprefix("https://").removeprefix("http://").rstrip("/")
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M")
    safe_domain = domain.replace(".", "_")
    out_dir = Path(args.output) / f"{safe_domain}_{timestamp}"
    out_dir.mkdir(parents=True, exist_ok=True)

    log.info(f"Target  : {domain}")
    log.info(f"Output  : {out_dir}")
    log.info(f"Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print()

    results = {"domain": domain, "timestamp": timestamp, "modules": {}}
    total_start = time.time()

    # ── 1. Subdomains ─────────────────────────────────────────────
    log.section("[1/7] Enumeración de Subdominios — crt.sh")
    try:
        enum = SubdomainEnumerator(domain, timeout=args.timeout)
        results["modules"]["subdomains"] = enum.run()
        log.success(f"{len(results['modules']['subdomains'])} subdominios encontrados")
    except Exception as e:
        log.error(f"Subdomains module failed: {e}")
        results["modules"]["subdomains"] = []

    # ── 2. DNS Records + Email Security ───────────────────────────
    log.section("[2/7] Registros DNS y Seguridad de Email")
    try:
        dns = DNSRecon(domain, timeout=args.timeout)
        results["modules"]["dns"] = dns.run()
        email_sec = results["modules"]["dns"].get("email_security", {})
        spf  = "✔" if email_sec.get("spf")  else "✘"
        dmarc = "✔" if email_sec.get("dmarc") else "✘"
        dkim  = "✔" if email_sec.get("dkim")  else "✘"
        log.success(f"SPF: {spf}  DMARC: {dmarc}  DKIM: {dkim}")
    except Exception as e:
        log.error(f"DNS module failed: {e}")
        results["modules"]["dns"] = {}

    # ── 3. Port Scan ───────────────────────────────────────────────
    if not args.skip_ports:
        log.section("[3/7] Escaneo de Puertos y Servicios")
        try:
            scanner = PortScanner(domain, timeout=args.timeout)
            results["modules"]["ports"] = scanner.run()
            open_count = len([p for p in results["modules"]["ports"] if p.get("state") == "open"])
            log.success(f"{open_count} puertos abiertos detectados")
        except Exception as e:
            log.error(f"Port scan module failed: {e}")
            results["modules"]["ports"] = []
    else:
        log.warn("[3/7] Escaneo de puertos omitido (--skip-ports)")
        results["modules"]["ports"] = []

    # ── 4. Email Harvesting ────────────────────────────────────────
    log.section("[4/7] Recolección de Emails Expuestos")
    try:
        harvester = EmailHarvester(domain, api_key=os.getenv("HUNTER_API_KEY"), timeout=args.timeout)
        results["modules"]["emails"] = harvester.run()
        log.success(f"{len(results['modules']['emails'])} emails encontrados")
    except Exception as e:
        log.error(f"Email harvest module failed: {e}")
        results["modules"]["emails"] = []

    # ── 5. LinkedIn ────────────────────────────────────────────────
    if not args.skip_linkedin:
        log.section("[5/7] Reconocimiento LinkedIn")
        try:
            li = LinkedInRecon(domain, timeout=args.timeout)
            results["modules"]["linkedin"] = li.run()
            log.success(f"LinkedIn info obtenida: {results['modules']['linkedin'].get('company_name', 'N/A')}")
        except Exception as e:
            log.error(f"LinkedIn module failed: {e}")
            results["modules"]["linkedin"] = {}
    else:
        log.warn("[5/7] LinkedIn omitido (--skip-linkedin)")
        results["modules"]["linkedin"] = {}

    # ── 6. IP Reputation ──────────────────────────────────────────
    log.section("[6/7] Reputación IP — AbuseIPDB")
    try:
        ip_rep = IPReputation(
            domain,
            dns_data=results["modules"].get("dns", {}),
            api_key=os.getenv("ABUSEIPDB_API_KEY"),
            timeout=args.timeout
        )
        results["modules"]["ip_reputation"] = ip_rep.run()
        flagged = sum(1 for r in results["modules"]["ip_reputation"] if r.get("abuse_score", 0) > 0)
        log.success(f"{flagged} IPs con reportes de abuso")
    except Exception as e:
        log.error(f"IP reputation module failed: {e}")
        results["modules"]["ip_reputation"] = []

    # ── 7. Risk Engine ─────────────────────────────────────────────
    log.section("[7/7] Cálculo de Riesgo")
    try:
        engine = RiskEngine(results["modules"])
        results["risk"] = engine.calculate()
        log.success(f"Nivel de riesgo: {results['risk']['level']} (Score: {results['risk']['score']}/100)")
    except Exception as e:
        log.error(f"Risk engine failed: {e}")
        results["risk"] = {"level": "DESCONOCIDO", "score": 0, "findings": [], "recommendations": []}

    # ── Generate Reports ───────────────────────────────────────────
    print()
    log.section("Generando Reportes")

    pdf_path = out_dir / f"{safe_domain}_report.pdf"
    txt_path = out_dir / f"{safe_domain}_raw.txt"

    try:
        pdf = PDFReport(results, str(pdf_path))
        pdf.generate()
        log.success(f"PDF generado: {pdf_path}")
    except Exception as e:
        log.error(f"PDF generation failed: {e}")

    try:
        txt = TXTReport(results, str(txt_path))
        txt.generate()
        log.success(f"TXT generado: {txt_path}")
    except Exception as e:
        log.error(f"TXT generation failed: {e}")

    elapsed = round(time.time() - total_start, 1)
    print()
    log.info(f"Escaneo completado en {elapsed}s")
    log.info(f"Archivos guardados en: {out_dir}")


if __name__ == "__main__":
    main()
