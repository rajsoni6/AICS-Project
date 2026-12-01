import socket
import concurrent.futures
from config.logger import logger
from config.config import COMMON_PORTS


class PortScanner:

    def __init__(self, domain):
        self.domain  = domain
        self.ip      = None
        self.results = {}

    def _resolve_ip(self):
        try:
            self.ip = socket.gethostbyname(self.domain)
            logger.info(f"[PORT] Resolved {self.domain} -> {self.ip}")
        except Exception as e:
            logger.error(f"[PORT] Could not resolve domain: {e}")
            self.ip = None

    def _check_port(self, port):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.5)
            result = s.connect_ex((self.ip, port))
            s.close()
            if result == 0:
                service = self._get_service(port)
                return {"port": port, "protocol": "tcp", "state": "open", "service": service, "product": "", "version": ""}
        except Exception:
            pass
        return None

    def _get_service(self, port):
        services = {
            21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
            53: "dns", 80: "http", 110: "pop3", 143: "imap",
            443: "https", 445: "smb", 3306: "mysql",
            3389: "rdp", 8080: "http-alt", 8443: "https-alt"
        }
        return services.get(port, "unknown")

    def _try_nmap(self):
        try:
            import nmap
            nm    = nmap.PortScanner()
            ports = ",".join(str(p) for p in COMMON_PORTS)
            nm.scan(self.ip, ports, arguments="-T4 --open --host-timeout 60s -n")
            open_ports = []
            for host in nm.all_hosts():
                for proto in nm[host].all_protocols():
                    for port in nm[host][proto].keys():
                        info = nm[host][proto][port]
                        if info["state"] == "open":
                            open_ports.append({
                                "port"    : port,
                                "protocol": proto,
                                "state"   : "open",
                                "service" : info.get("name", "unknown"),
                                "product" : info.get("product", ""),
                                "version" : info.get("version", ""),
                            })
                            logger.info(f"[PORT] Open: {port}/{proto} -> {info.get('name','?')}")
            return open_ports
        except Exception as e:
            logger.warning(f"[PORT] Nmap failed ({e}), using socket fallback.")
            return None

    def scan(self):
        self._resolve_ip()
        if not self.ip:
            self.results = {
                "ip": None,
                "open_ports": [],
                "scan_completed": False,
                "error": "Target did not resolve to an IP address.",
            }
            return self.results
        logger.info(f"[PORT] Starting port scan on {self.ip}")

        # Try nmap first
        nmap_result = self._try_nmap()
        if nmap_result is not None:
            self.results = {"ip": self.ip, "open_ports": nmap_result, "scan_completed": True, "method": "nmap"}
            logger.info(f"[PORT] Nmap scan done. Open ports: {len(nmap_result)}")
            return self.results

        # Fallback: fast socket scan with threading
        logger.info("[PORT] Running socket-based port scan...")
        open_ports = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
            futures = {ex.submit(self._check_port, p): p for p in COMMON_PORTS}
            for f in concurrent.futures.as_completed(futures):
                result = f.result()
                if result:
                    open_ports.append(result)
                    logger.info(f"[PORT] Open: {result['port']}/tcp -> {result['service']}")

        open_ports.sort(key=lambda x: x["port"])
        self.results = {"ip": self.ip, "open_ports": open_ports, "scan_completed": True, "method": "socket_fallback"}
        logger.info(f"[PORT] Socket scan done. Open ports: {len(open_ports)}")
        return self.results
