# 🔍 OSINT Exposure Report

> **Automated reconnaissance tool that generates professional PDF exposure reports for companies, startups, and SMEs.**

![Python](https://img.shields.io/badge/Python-3.9%2B-blue?style=flat-square&logo=python)
![CI](https://img.shields.io/github/actions/workflow/status/0xvanguard/osint-exposure-report/ci.yml?branch=main&style=flat-square&label=CI)
![Tests](https://img.shields.io/badge/tests-37%20passed-brightgreen?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-lightgrey?style=flat-square)
![Free APIs](https://img.shields.io/badge/APIs-100%25%20Free-orange?style=flat-square)

---

## 🎯 What It Does

Given a company domain (e.g. `empresa.com`), this tool automatically:

| Module | Data Collected |
|---|---|
| 🌐 **Subdomains** | crt.sh Certificate Transparency API |
| 📧 **Email Exposure** | Hunter.io free API + web scraping |
| 🔌 **Open Ports** | python-nmap / socket fallback |
| 📡 **DNS Records** | A, MX, TXT, NS via dnspython |
| 🛡️ **Email Security** | SPF, DMARC, DKIM presence check |
| 👥 **LinkedIn** | Company employee count via scraping |
| 🚨 **IP Reputation** | AbuseIPDB free API check |

Then generates:
- **📄 Professional PDF report in Spanish** — executive summary, attack surface map, critical findings in red, remediation recommendations, and estimated attacker dwell time.
- **📝 Raw TXT file** — full technical data dump for analysts.

---

## 🚀 Quick Start

### 1. Clone the repository

```bash
git clone https://github.com/0xvanguard/osint-exposure-report.git
cd osint-exposure-report
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

> ⚠️ **nmap must be installed on the system** (not just the Python library):
> - **Linux:** `sudo apt install nmap`
> - **Windows:** Download from [nmap.org](https://nmap.org/download.html) and add to PATH.

### 3. (Optional) Configure free API keys

Copy the example env file and fill in your free keys:

```bash
cp .env.example .env
```

| Variable | Where to get it | Required? |
|---|---|---|
| `HUNTER_API_KEY` | [hunter.io/api-key](https://hunter.io/api-keys) | Optional |
| `ABUSEIPDB_API_KEY` | [abuseipdb.com/account/api](https://www.abuseipdb.com/account/api) | Optional |

Without keys the tool still works — it uses scraping fallbacks.

### 4. Run a scan

```bash
python osint_report.py --domain empresa.com
```

#### All options

```
usage: osint_report.py [-h] --domain DOMAIN [--output OUTPUT] [--skip-ports] [--skip-linkedin] [--timeout TIMEOUT]

Arguments:
  --domain      Target domain (required)       example: empresa.com
  --output      Output folder                  default: ./reports/
  --skip-ports  Skip nmap port scan            faster run
  --skip-linkedin Skip LinkedIn scraping       avoids rate limiting
  --timeout     Per-module timeout in seconds  default: 60
```

#### Examples

```bash
# Full scan
python osint_report.py --domain tesla.com

# Quick scan without port scan
python osint_report.py --domain startup.io --skip-ports

# Custom output folder
python osint_report.py --domain empresa.com --output /tmp/audits/
```

---

## 📁 Output Files

After each scan two files are saved in `./reports/`:

```
reports/
  empresa_com_2026-06-22_18-00/
    empresa_com_report.pdf      ← Executive PDF in Spanish
    empresa_com_raw.txt         ← Full technical data dump
```

### PDF Report Sections

1. **Portada** — domain, date, risk level badge (CRÍTICO / ALTO / MEDIO / BAJO)
2. **Resumen Ejecutivo** — non-technical summary of findings and business risk
3. **Superficie de Ataque** — full attack surface table
4. **Hallazgos Críticos** — highlighted in red with CVSS-like severity
5. **Registros DNS** — A, MX, TXT, NS records
6. **Seguridad de Email** — SPF / DMARC / DKIM status
7. **Subdominios Expuestos** — full list with timestamps from crt.sh
8. **Puertos y Servicios Abiertos** — banner-grabbed service info
9. **Exposición de Emails** — leaked addresses with source
10. **Reputación IP** — AbuseIPDB confidence scores
11. **Recomendaciones** — prioritized remediation steps per finding
12. **Tiempo Estimado de Compromiso** — attacker effort estimate

---

## 🧪 Testing

```bash
# Install dev dependencies
pip install -r requirements-dev.txt

# Run all tests
python -m pytest tests/ -v

# Run with coverage
python -m pytest tests/ -v --cov=modules --cov=reporter --cov=utils --cov-report=term-missing
```

**37 tests** covering all modules with mocked external API calls — no network access required.

---

## 📦 Requirements

See [`requirements.txt`](requirements.txt). Python 3.9+ required.

```
requests>=2.31.0
dnspython>=2.4.2
reportlab>=4.0.4
beautifulsoup4>=4.12.2
python-nmap>=0.7.1
python-dotenv>=1.0.0
lxml>=4.9.3
```

---

## 🏗️ Architecture

```
osint_report.py          ← Main CLI entry point
modules/
  subdomains.py          ← crt.sh enumeration
  dns_recon.py           ← dnspython DNS records + email security
  port_scan.py           ← nmap / socket port scanner
  email_harvest.py       ← Hunter.io + scraping
  linkedin_recon.py      ← LinkedIn company info scraping
  ip_reputation.py       ← AbuseIPDB check
  risk_engine.py         ← Scoring and risk calculation
reporter/
  pdf_report.py          ← ReportLab PDF generator
  txt_report.py          ← Raw TXT dump
utils/
  logger.py              ← Colored console output
  helpers.py             ← Shared utilities
```

---

## ⚖️ Legal Disclaimer

This tool is intended **exclusively for authorized security assessments**, penetration testing engagements, and educational purposes. Scanning domains without explicit written permission from the owner may violate local and international laws.

**The author assumes no responsibility for misuse.**

---

## 📜 License

MIT License — see [`LICENSE`](LICENSE)

---

## 👤 Author

**0xVanguard** · Cybersecurity | OSINT | AppSec

[![GitHub](https://img.shields.io/badge/GitHub-0xvanguard-181717?style=flat-square&logo=github)](https://github.com/0xvanguard)
