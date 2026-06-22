"""
modules/port_scan.py
Port and service scanner using python-nmap with socket fallback.
"""
import socket

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 587, 993, 995,
                1433, 1521, 2375, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 8888, 27017]

SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    587: "SMTP-TLS", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    1521: "Oracle", 2375: "Docker", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 8888: "HTTP-Alt", 27017: "MongoDB",
}


class PortScanner:
    def __init__(self, domain: str, timeout: int = 60):
        self.domain = domain
        self.timeout = timeout
        self._use_nmap = self._check_nmap()

    def _check_nmap(self) -> bool:
        try:
            import nmap
            nm = nmap.PortScanner()
            nm.nmap_version()
            return True
        except Exception:
            return False

    def _resolve_ip(self) -> str | None:
        try:
            return socket.gethostbyname(self.domain)
        except Exception:
            return None

    def _nmap_scan(self, ip: str) -> list[dict]:
        import nmap
        nm = nmap.PortScanner()
        port_list = ",".join(map(str, COMMON_PORTS))
        nm.scan(ip, port_list, arguments="-sV -T4 --open --script=banner", timeout=self.timeout)
        results = []
        for host in nm.all_hosts():
            for proto in nm[host].all_protocols():
                for port in nm[host][proto].keys():
                    info = nm[host][proto][port]
                    results.append({
                        "port": port,
                        "state": info.get("state", "unknown"),
                        "service": info.get("name", SERVICE_NAMES.get(port, "unknown")),
                        "version": info.get("version", ""),
                        "product": info.get("product", ""),
                        "banner": info.get("script", {}).get("banner", ""),
                    })
        return results

    def _socket_scan(self, ip: str) -> list[dict]:
        results = []
        socket.setdefaulttimeout(3)
        for port in COMMON_PORTS:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    result = s.connect_ex((ip, port))
                    state = "open" if result == 0 else "closed"
                    if state == "open":
                        results.append({
                            "port": port,
                            "state": state,
                            "service": SERVICE_NAMES.get(port, "unknown"),
                            "version": "",
                            "product": "",
                            "banner": "",
                        })
            except Exception:
                pass
        return results

    def run(self) -> list[dict]:
        ip = self._resolve_ip()
        if not ip:
            return [{"error": f"Could not resolve {self.domain}"}]
        if self._use_nmap:
            return self._nmap_scan(ip)
        return self._socket_scan(ip)
