"""
reporter/pdf_report.py
Generates a professional PDF report in Spanish using ReportLab.
"""
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
from datetime import datetime

# ── Color Palette ──────────────────────────────────────────────────────────────
COLOR_BG          = colors.HexColor("#0D1117")
COLOR_ACCENT      = colors.HexColor("#58A6FF")
COLOR_CRITICAL    = colors.HexColor("#FF4444")
COLOR_HIGH        = colors.HexColor("#FF8C00")
COLOR_MEDIUM      = colors.HexColor("#FFD700")
COLOR_LOW         = colors.HexColor("#44BB44")
COLOR_WHITE       = colors.white
COLOR_LIGHT_GRAY  = colors.HexColor("#F6F8FA")
COLOR_DARK_GRAY   = colors.HexColor("#586069")
COLOR_BORDER      = colors.HexColor("#30363D")
COLOR_TABLE_HEADER= colors.HexColor("#161B22")

SEVERITY_COLORS = {
    "CRÍTICO": COLOR_CRITICAL,
    "ALTO":    COLOR_HIGH,
    "MEDIO":   COLOR_MEDIUM,
    "BAJO":    COLOR_LOW,
}


class PDFReport:
    def __init__(self, results: dict, output_path: str):
        self.results  = results
        self.out_path = output_path
        self.domain   = results.get("domain", "N/A")
        self.risk     = results.get("risk", {})
        self.modules  = results.get("modules", {})
        self.styles   = getSampleStyleSheet()
        self._setup_styles()

    def _setup_styles(self):
        self.style_title = ParagraphStyle(
            "ReportTitle", fontSize=26, textColor=COLOR_ACCENT,
            alignment=TA_CENTER, spaceAfter=6, fontName="Helvetica-Bold"
        )
        self.style_subtitle = ParagraphStyle(
            "Subtitle", fontSize=12, textColor=COLOR_DARK_GRAY,
            alignment=TA_CENTER, spaceAfter=4, fontName="Helvetica"
        )
        self.style_h2 = ParagraphStyle(
            "H2", fontSize=14, textColor=COLOR_ACCENT,
            spaceBefore=14, spaceAfter=6, fontName="Helvetica-Bold"
        )
        self.style_body = ParagraphStyle(
            "Body", fontSize=10, textColor=colors.black,
            spaceAfter=4, leading=14, alignment=TA_JUSTIFY, fontName="Helvetica"
        )
        self.style_code = ParagraphStyle(
            "Code", fontSize=8, textColor=colors.HexColor("#24292E"),
            backColor=COLOR_LIGHT_GRAY, fontName="Courier",
            leftIndent=8, rightIndent=8, spaceAfter=2, leading=11
        )
        self.style_small = ParagraphStyle(
            "Small", fontSize=8, textColor=COLOR_DARK_GRAY,
            fontName="Helvetica", spaceAfter=2
        )

    def _risk_color(self, level: str) -> colors.Color:
        return SEVERITY_COLORS.get(level, COLOR_LOW)

    def _hr(self):
        return HRFlowable(width="100%", thickness=0.5, color=COLOR_BORDER, spaceAfter=8, spaceBefore=4)

    # ── Cover Page ─────────────────────────────────────────────────────────────
    def _cover(self) -> list:
        level = self.risk.get("level", "DESCONOCIDO")
        score = self.risk.get("score", 0)
        rc = self._risk_color(level)
        elements = [
            Spacer(1, 2*cm),
            Paragraph("🔍 REPORTE DE EXPOSICIÓN OSINT", self.style_title),
            Paragraph(f"Dominio objetivo: <b>{self.domain}</b>", self.style_subtitle),
            Paragraph(f"Fecha: {datetime.now().strftime('%d/%m/%Y %H:%M')} | Generado por: OSINT Exposure Report", self.style_small),
            Spacer(1, 1.5*cm),
            Table(
                [[Paragraph(f"NIVEL DE RIESGO: {level}", ParagraphStyle('rb', fontSize=18, textColor=COLOR_WHITE, alignment=TA_CENTER, fontName='Helvetica-Bold')),
                  Paragraph(f"Score: {score}/100", ParagraphStyle('rs', fontSize=14, textColor=COLOR_WHITE, alignment=TA_CENTER, fontName='Helvetica'))]],
                colWidths=[11*cm, 5*cm],
                style=TableStyle([
                    ("BACKGROUND", (0, 0), (-1, -1), rc),
                    ("GRID", (0, 0), (-1, -1), 0, rc),
                    ("TOPPADDING", (0, 0), (-1, -1), 14),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 14),
                    ("LEFTPADDING", (0, 0), (-1, -1), 12),
                    ("ROUNDEDCORNERS", [6]),
                ])
            ),
            Spacer(1, 1*cm),
            Paragraph(
                f"<b>Tiempo estimado de compromiso:</b> {self.risk.get('attacker_time', 'N/A')}<br/>"
                f"{self.risk.get('attacker_desc', '')}",
                self.style_body
            ),
            Spacer(1, 0.5*cm),
            self._hr(),
            Paragraph(
                "<i>Este reporte fue generado automáticamente con fines de auditoría de seguridad. "
                "Toda la información recopilada proviene de fuentes públicas. "
                "El escaneo se realizó exclusivamente sobre datos accesibles sin autenticación.</i>",
                self.style_small
            ),
            PageBreak(),
        ]
        return elements

    # ── Executive Summary ─────────────────────────────────────────────────────
    def _executive_summary(self) -> list:
        findings = self.risk.get("findings", [])
        critical = [f for f in findings if f["severity"] == "CRÍTICO"]
        high     = [f for f in findings if f["severity"] == "ALTO"]
        medium   = [f for f in findings if f["severity"] == "MEDIO"]

        elements = [
            Paragraph("1. Resumen Ejecutivo", self.style_h2),
            self._hr(),
            Paragraph(
                f"El análisis de reconocimiento OSINT sobre el dominio <b>{self.domain}</b> identificó "
                f"<b>{len(findings)} hallazgos de seguridad</b>, de los cuales "
                f"<b><font color='#{COLOR_CRITICAL.hexval()[2:]}'>{len(critical)} son críticos</font></b>, "
                f"<b>{len(high)} de nivel alto</b> y <b>{len(medium)} de nivel medio</b>.",
                self.style_body
            ),
            Spacer(1, 0.3*cm),
        ]

        # Summary table
        data = [
            ["Módulo", "Datos"],
            ["Subdominios expuestos", str(len(self.modules.get("subdomains", [])))],
            ["Emails corporativos expuestos", str(len(self.modules.get("emails", [])))],
            ["Puertos abiertos detectados", str(len([p for p in self.modules.get("ports", []) if p.get("state") == "open"]))],
            ["Registros DNS analizados", str(sum(len(v) for v in self.modules.get("dns", {}).values() if isinstance(v, list)))],
            ["SPF configurado", "✔ Sí" if self.modules.get("dns", {}).get("email_security", {}).get("spf") else "✘ No"],
            ["DMARC configurado", "✔ Sí" if self.modules.get("dns", {}).get("email_security", {}).get("dmarc") else "✘ No"],
            ["DKIM detectado", "✔ Sí" if self.modules.get("dns", {}).get("email_security", {}).get("dkim") else "✘ No"],
            ["IPs con reportes de abuso", str(sum(1 for r in self.modules.get("ip_reputation", []) if r.get("abuse_score", 0) > 0))],
        ]
        table = Table(data, colWidths=[10*cm, 6*cm])
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), COLOR_TABLE_HEADER),
            ("TEXTCOLOR", (0, 0), (-1, 0), COLOR_WHITE),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [COLOR_LIGHT_GRAY, COLOR_WHITE]),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ]))
        elements.append(table)
        elements.append(Spacer(1, 0.5*cm))
        return elements

    # ── Critical Findings ─────────────────────────────────────────────────────
    def _critical_findings(self) -> list:
        findings = self.risk.get("findings", [])
        if not findings:
            return []
        elements = [
            Paragraph("2. Hallazgos de Seguridad", self.style_h2),
            self._hr(),
        ]
        for f in findings:
            sev_color = self._risk_color(f["severity"])
            badge_style = ParagraphStyle(
                "badge", fontSize=9, textColor=COLOR_WHITE,
                backColor=sev_color, fontName="Helvetica-Bold",
                leftIndent=4, rightIndent=4
            )
            elements += [
                Table(
                    [[
                        Paragraph(f"[{f['severity']}] {f['id']} — {f['title']}",
                                  ParagraphStyle("fh", fontSize=11, textColor=COLOR_WHITE,
                                                 fontName="Helvetica-Bold"))
                    ]],
                    colWidths=[16*cm],
                    style=TableStyle([
                        ("BACKGROUND", (0, 0), (-1, -1), sev_color),
                        ("TOPPADDING", (0, 0), (-1, -1), 8),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                        ("LEFTPADDING", (0, 0), (-1, -1), 10),
                    ])
                ),
                Paragraph(f"<b>Descripción:</b> {f['description']}", self.style_body),
                Paragraph(f"<b>Recomendación:</b> {f['recommendation']}",
                          ParagraphStyle("rec", fontSize=10, textColor=colors.HexColor("#006400"),
                                         fontName="Helvetica", spaceAfter=8, leading=14)),
                Spacer(1, 0.2*cm),
            ]
        elements.append(Spacer(1, 0.5*cm))
        return elements

    # ── DNS Section ───────────────────────────────────────────────────────────
    def _dns_section(self) -> list:
        dns = self.modules.get("dns", {})
        elements = [
            Paragraph("3. Registros DNS", self.style_h2),
            self._hr(),
        ]
        for rtype in ["A", "MX", "NS", "TXT"]:
            records = dns.get(rtype, [])
            if records:
                elements.append(Paragraph(f"<b>Registros {rtype}:</b>", self.style_body))
                for r in records:
                    elements.append(Paragraph(f"• {r}", self.style_code))
                elements.append(Spacer(1, 0.2*cm))

        # Email Security
        email_sec = dns.get("email_security", {})
        sec_data = [
            ["Protocolo", "Estado", "Valor"],
            ["SPF",   "✔ Configurado" if email_sec.get("spf")  else "✘ Ausente", str(email_sec.get("spf") or "")[:80]],
            ["DMARC", "✔ Configurado" if email_sec.get("dmarc") else "✘ Ausente", str(email_sec.get("dmarc") or "")[:80]],
            ["DKIM",  "✔ Detectado"  if email_sec.get("dkim")  else "✘ No detectado", str(email_sec.get("dkim") or "")[:80]],
        ]
        t = Table(sec_data, colWidths=[3*cm, 4.5*cm, 8.5*cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), COLOR_TABLE_HEADER),
            ("TEXTCOLOR", (0, 0), (-1, 0), COLOR_WHITE),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [COLOR_LIGHT_GRAY, COLOR_WHITE]),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        elements.append(Paragraph("<b>Seguridad de Email (Anti-Spoofing):</b>", self.style_body))
        elements.append(t)
        elements.append(Spacer(1, 0.5*cm))
        return elements

    # ── Subdomains ────────────────────────────────────────────────────────────
    def _subdomains_section(self) -> list:
        subs = self.modules.get("subdomains", [])
        elements = [
            Paragraph(f"4. Subdominios Expuestos ({len(subs)} encontrados)", self.style_h2),
            self._hr(),
        ]
        if not subs:
            elements.append(Paragraph("No se encontraron subdominios.", self.style_body))
            return elements

        data = [["Subdominio", "Emisor SSL", "Fecha"]]
        for s in subs[:50]:  # Limit to 50 in PDF
            data.append([s["subdomain"], s["issuer"][:40], s["not_before"][:10]])
        t = Table(data, colWidths=[7*cm, 6*cm, 3*cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), COLOR_TABLE_HEADER),
            ("TEXTCOLOR", (0, 0), (-1, 0), COLOR_WHITE),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("GRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [COLOR_LIGHT_GRAY, COLOR_WHITE]),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        elements.append(t)
        if len(subs) > 50:
            elements.append(Paragraph(f"... y {len(subs)-50} subdominios adicionales (ver archivo TXT).", self.style_small))
        elements.append(Spacer(1, 0.5*cm))
        return elements

    # ── Ports ─────────────────────────────────────────────────────────────────
    def _ports_section(self) -> list:
        ports = [p for p in self.modules.get("ports", []) if p.get("state") == "open"]
        elements = [
            Paragraph(f"5. Puertos y Servicios Abiertos ({len(ports)} detectados)", self.style_h2),
            self._hr(),
        ]
        if not ports:
            elements.append(Paragraph("No se detectaron puertos abiertos o el módulo fue omitido.", self.style_body))
            return elements

        data = [["Puerto", "Servicio", "Producto", "Versión"]]
        for p in ports:
            data.append([str(p["port"]), p["service"], p.get("product", ""), p.get("version", "")])
        t = Table(data, colWidths=[2.5*cm, 4*cm, 5.5*cm, 4*cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), COLOR_TABLE_HEADER),
            ("TEXTCOLOR", (0, 0), (-1, 0), COLOR_WHITE),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [COLOR_LIGHT_GRAY, COLOR_WHITE]),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        elements.append(t)
        elements.append(Spacer(1, 0.5*cm))
        return elements

    # ── Emails ────────────────────────────────────────────────────────────────
    def _emails_section(self) -> list:
        emails = self.modules.get("emails", [])
        elements = [
            Paragraph(f"6. Emails Corporativos Expuestos ({len(emails)} encontrados)", self.style_h2),
            self._hr(),
        ]
        if not emails:
            elements.append(Paragraph("No se encontraron emails expuestos.", self.style_body))
            return elements
        data = [["Email", "Tipo", "Cargo", "Fuente"]]
        for e in emails[:30]:
            data.append([
                e.get("email", ""),
                e.get("type", ""),
                e.get("position", ""),
                e.get("source", ""),
            ])
        t = Table(data, colWidths=[6*cm, 2.5*cm, 4.5*cm, 3*cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), COLOR_TABLE_HEADER),
            ("TEXTCOLOR", (0, 0), (-1, 0), COLOR_WHITE),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [COLOR_LIGHT_GRAY, COLOR_WHITE]),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        elements.append(t)
        elements.append(Spacer(1, 0.5*cm))
        return elements

    # ── IP Reputation ─────────────────────────────────────────────────────────
    def _ip_section(self) -> list:
        ips = self.modules.get("ip_reputation", [])
        elements = [
            Paragraph("7. Reputación IP", self.style_h2),
            self._hr(),
        ]
        if not ips:
            elements.append(Paragraph("No se encontraron datos de reputación IP.", self.style_body))
            return elements
        data = [["IP", "Score Abuso", "Reportes", "País", "ISP"]]
        for r in ips:
            data.append([
                r.get("ip", ""),
                str(r.get("abuse_score", 0)),
                str(r.get("total_reports", 0)),
                r.get("country", "N/A"),
                r.get("isp", "N/A")[:30],
            ])
        t = Table(data, colWidths=[3.5*cm, 2.5*cm, 2.5*cm, 2*cm, 5.5*cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), COLOR_TABLE_HEADER),
            ("TEXTCOLOR", (0, 0), (-1, 0), COLOR_WHITE),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [COLOR_LIGHT_GRAY, COLOR_WHITE]),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        elements.append(t)
        elements.append(Spacer(1, 0.5*cm))
        return elements

    # ── Main generate ─────────────────────────────────────────────────────────
    def generate(self):
        doc = SimpleDocTemplate(
            self.out_path,
            pagesize=A4,
            rightMargin=2*cm, leftMargin=2*cm,
            topMargin=2*cm, bottomMargin=2*cm,
            title=f"OSINT Exposure Report — {self.domain}",
            author="0xVanguard / OSINT Exposure Report",
            subject="Reporte de Exposición OSINT",
        )
        story = []
        story += self._cover()
        story += self._executive_summary()
        story += self._critical_findings()
        story += self._dns_section()
        story += self._subdomains_section()
        story += self._ports_section()
        story += self._emails_section()
        story += self._ip_section()
        doc.build(story)
