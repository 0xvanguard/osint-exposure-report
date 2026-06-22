"""
modules/risk_engine.py
Calculates overall risk score, findings, and recommendations.
"""

FINDINGS_RULES = [
    {
        "id": "F01",
        "check": lambda m: not m.get("dns", {}).get("email_security", {}).get("spf"),
        "severity": "ALTO",
        "title": "SPF no configurado",
        "description": "El dominio no tiene registro SPF. Cualquier atacante puede enviar emails suplantando esta organización.",
        "recommendation": "Crear registro TXT: v=spf1 include:_spf.google.com ~all (ajustar según proveedor de email).",
        "score": 15,
    },
    {
        "id": "F02",
        "check": lambda m: not m.get("dns", {}).get("email_security", {}).get("dmarc"),
        "severity": "ALTO",
        "title": "DMARC no configurado",
        "description": "Sin DMARC, los emails fraudulentos no son bloqueados y la organización no recibe reportes de abuso.",
        "recommendation": "Agregar: _dmarc.dominio TXT v=DMARC1; p=quarantine; rua=mailto:dmarc@dominio",
        "score": 15,
    },
    {
        "id": "F03",
        "check": lambda m: not m.get("dns", {}).get("email_security", {}).get("dkim"),
        "severity": "MEDIO",
        "title": "DKIM no detectado",
        "description": "No se detectó DKIM en los selectores comunes. Verificar con el proveedor de email.",
        "recommendation": "Configurar DKIM en el proveedor de email y publicar el selector correspondiente en DNS.",
        "score": 10,
    },
    {
        "id": "F04",
        "check": lambda m: any(p.get("port") in [3389, 5900, 23] for p in m.get("ports", []) if p.get("state") == "open"),
        "severity": "CRÍTICO",
        "title": "Servicios de acceso remoto expuestos",
        "description": "Puertos RDP (3389), VNC (5900) o Telnet (23) expuestos a internet son vector primario de ataques.",
        "recommendation": "Cerrar estos puertos al público. Usar VPN o bastion host para acceso remoto.",
        "score": 25,
    },
    {
        "id": "F05",
        "check": lambda m: any(p.get("port") in [6379, 27017, 5432, 3306, 1433] for p in m.get("ports", []) if p.get("state") == "open"),
        "severity": "CRÍTICO",
        "title": "Bases de datos expuestas a internet",
        "description": "Puertos de bases de datos (Redis, MongoDB, PostgreSQL, MySQL, MSSQL) accesibles públicamente.",
        "recommendation": "Colocar bases de datos en red privada. Nunca exponer directamente a internet.",
        "score": 25,
    },
    {
        "id": "F06",
        "check": lambda m: len(m.get("subdomains", [])) > 20,
        "severity": "MEDIO",
        "title": "Gran superficie de ataque por subdominios",
        "description": "Más de 20 subdominios expuestos aumentan la superficie de ataque significativamente.",
        "recommendation": "Auditar y eliminar subdominios innecesarios. Implementar wildcard SSL solo si necesario.",
        "score": 8,
    },
    {
        "id": "F07",
        "check": lambda m: len(m.get("emails", [])) > 5,
        "severity": "MEDIO",
        "title": "Emails corporativos expuestos públicamente",
        "description": "Múltiples direcciones de email corporativas indexadas públicamente facilitan ataques de phishing y fuerza bruta.",
        "recommendation": "Usar formularios de contacto en lugar de emails directos. Configurar filtros anti-phishing.",
        "score": 10,
    },
    {
        "id": "F08",
        "check": lambda m: any(r.get("abuse_score", 0) > 25 for r in m.get("ip_reputation", [])),
        "severity": "ALTO",
        "title": "IP con alto índice de reputación de abuso",
        "description": "Una o más IPs del dominio tienen historial de actividad maliciosa en AbuseIPDB.",
        "recommendation": "Verificar si la IP está en listas negras. Considerar cambio de proveedor o IP limpia.",
        "score": 20,
    },
]

RISK_LEVELS = [
    (75, "CRÍTICO"),
    (50, "ALTO"),
    (25, "MEDIO"),
    (0,  "BAJO"),
]

# Estimated time to compromise based on score (attacker effort)
ATTACKER_TIME = [
    (75, "< 24 horas",  "Un atacante con motivación media puede comprometer la organización en menos de un día."),
    (50, "1-3 días",    "Con técnicas básicas de reconocimiento y explotación, compromiso posible en días."),
    (25, "1-2 semanas", "Requiere esfuerzo sostenido pero sigue siendo factible para atacantes persistentes."),
    (0,  "> 1 mes",    "La postura de seguridad es sólida; un compromiso requeriría recursos y tiempo considerables."),
]


class RiskEngine:
    def __init__(self, modules: dict):
        self.modules = modules

    def calculate(self) -> dict:
        findings = []
        score = 0
        for rule in FINDINGS_RULES:
            try:
                if rule["check"](self.modules):
                    findings.append({
                        "id": rule["id"],
                        "severity": rule["severity"],
                        "title": rule["title"],
                        "description": rule["description"],
                        "recommendation": rule["recommendation"],
                        "score_impact": rule["score"],
                    })
                    score += rule["score"]
            except Exception:
                pass

        score = min(score, 100)

        level = "BAJO"
        for threshold, lv in RISK_LEVELS:
            if score >= threshold:
                level = lv
                break

        attacker_time = ATTACKER_TIME[-1][1]
        attacker_desc = ATTACKER_TIME[-1][2]
        for threshold, t, d in ATTACKER_TIME:
            if score >= threshold:
                attacker_time = t
                attacker_desc = d
                break

        return {
            "score": score,
            "level": level,
            "findings": findings,
            "attacker_time": attacker_time,
            "attacker_desc": attacker_desc,
        }
