from phase1_recon.dns_recon        import DNSRecon
from phase1_recon.whois_recon      import WHOISRecon
from phase1_recon.ssl_recon        import SSLRecon
from phase1_recon.port_scanner     import PortScanner
from phase1_recon.tech_fingerprint import TechFingerprint
from phase1_recon.advanced_recon   import AdvancedRecon
from phase1_recon.pdf_report       import PDFReportGenerator
from config.logger import logger
import json, os
import time
import uuid
from datetime import datetime, timezone
from config.config import REPORTS_DIR, VERSION
from phase1_recon.target import normalize_target


class ReconManager:

    def __init__(self, domain, authorized=False):
        if not authorized:
            raise ValueError("Confirm that you are authorized to assess this target.")
        self.domain  = normalize_target(domain)
        self.authorized = authorized
        self.results = {}

    def run(self):
        scan_started = datetime.now(timezone.utc)
        monotonic_started = time.perf_counter()
        logger.info(f"[RECON] Starting AIRECON Phase 1 for: {self.domain}")

        dns = DNSRecon(self.domain)
        self.results["dns"] = dns.run_all()

        whois = WHOISRecon(self.domain)
        self.results["whois"] = whois.lookup()

        ssl = SSLRecon(self.domain)
        self.results["ssl"] = ssl.analyze()

        port = PortScanner(self.domain)
        self.results["ports"] = port.scan()

        tech = TechFingerprint(self.domain)
        self.results["tech"] = tech.analyze()

        # Advanced recon — pass resolved IP to avoid double resolution
        ip = self.results["dns"].get("IP")
        adv = AdvancedRecon(self.domain, ip=ip)
        self.results["advanced"] = adv.run_all()

        # Merge crt.sh subdomains into dns subdomains list
        existing_subs = {s["subdomain"] for s in self.results["dns"].get("subdomains", [])}
        for sub in self.results["advanced"].get("crtsh_subdomains", []):
            if sub["subdomain"] not in existing_subs:
                self.results["dns"]["subdomains"].append(sub)
                existing_subs.add(sub["subdomain"])

        completed_at = datetime.now(timezone.utc)
        module_checks = {
            "dns": bool(self.results.get("dns", {}).get("IP") or self.results.get("dns", {}).get("A")),
            "whois": any(value not in (None, "", "N/A", []) for value in self.results.get("whois", {}).values()) if isinstance(self.results.get("whois"), dict) else False,
            "ssl": self.results.get("ssl", {}).get("has_ssl") is True,
            "ports": bool(self.results.get("ports", {}).get("scan_completed")),
            "tech": self.results.get("tech", {}).get("status_code") is not None,
            "advanced": bool(self.results.get("advanced")),
        }
        self.results["meta"] = {
            "scan_id": str(uuid.uuid4()),
            "domain": self.domain,
            "scan_started_at_utc": scan_started.isoformat(timespec="seconds"),
            "scan_completed_at_utc": completed_at.isoformat(timespec="seconds"),
            "scan_time": completed_at.isoformat(timespec="seconds"),
            "scan_time_utc": completed_at.isoformat(timespec="seconds"),
            "duration_ms": round((time.perf_counter() - monotonic_started) * 1000, 1),
            "tool": "AIRECON",
            "tool_version": VERSION,
            "recon_schema_version": "1.0.0",
            "authorization_acknowledged": self.authorized,
            "modules": ["dns", "whois", "ssl", "ports", "tech", "advanced"],
            "module_observability": module_checks,
            "modules_completed": sum(module_checks.values()),
            "modules_total": len(module_checks),
        }

        json_path = self._save_json()
        pdf = PDFReportGenerator(self.results)
        pdf_path = pdf.generate()

        logger.info(f"[RECON] Phase 1 Complete for: {self.domain}")
        return self.results, json_path, pdf_path

    def _save_json(self):
        os.makedirs(REPORTS_DIR, exist_ok=True)
        filename = f"{self.domain}_recon_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        filepath = os.path.join(REPORTS_DIR, filename)
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(self.results, f, indent=4, default=str)
        logger.info(f"[RECON] JSON saved: {filepath}")
        return filepath
