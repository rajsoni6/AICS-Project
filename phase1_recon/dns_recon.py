import dns.resolver
import dns.zone
import dns.query
import socket
import concurrent.futures
from config.logger import logger


class DNSRecon:

    def __init__(self, domain):
        self.domain  = domain
        self.results = {}

    def _query(self, record_type):
        try:
            answers = dns.resolver.resolve(self.domain, record_type, lifetime=6)
            return [r.to_text() for r in answers]
        except Exception:
            return []

    def get_ip(self):
        try:
            ip = socket.gethostbyname(self.domain)
            self.results["IP"] = ip
            return ip
        except Exception:
            self.results["IP"] = None
            return None

    def get_all_records(self):
        for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"]:
            self.results[rtype] = self._query(rtype)
        logger.info(f"[DNS] Records fetched for {self.domain}")

    def analyze_spf_dmarc(self):
        """Parse SPF, DMARC, DKIM from TXT records"""
        txt = self.results.get("TXT", [])
        spf    = next((r for r in txt if "v=spf1" in r.lower()), None)
        dmarc  = []
        try:
            dmarc_ans = dns.resolver.resolve(f"_dmarc.{self.domain}", "TXT", lifetime=5)
            dmarc = [r.to_text() for r in dmarc_ans]
        except Exception:
            pass

        dkim = []
        for selector in ["default", "google", "mail", "k1", "s1", "s2", "dkim"]:
            try:
                ans = dns.resolver.resolve(f"{selector}._domainkey.{self.domain}", "TXT", lifetime=3)
                dkim.append({"selector": selector, "record": ans[0].to_text()[:80]})
            except Exception:
                pass

        spf_issues = []
        if not spf:
            spf_issues.append("No SPF record — email spoofing possible")
        elif "+all" in spf:
            spf_issues.append("SPF uses +all — allows any server to send mail")
        elif "~all" in spf:
            spf_issues.append("SPF uses ~all (softfail) — weak enforcement")

        dmarc_issues = []
        if not dmarc:
            dmarc_issues.append("No DMARC record — phishing risk")
        elif "p=none" in " ".join(dmarc).lower():
            dmarc_issues.append("DMARC policy is 'none' — no enforcement")

        self.results["email_security"] = {
            "spf"          : spf or "Not found",
            "spf_issues"   : spf_issues,
            "dmarc"        : dmarc[0] if dmarc else "Not found",
            "dmarc_issues" : dmarc_issues,
            "dkim_selectors": dkim,
            "email_spoofable": not spf or not dmarc,
        }
        logger.info(f"[DNS] SPF: {'found' if spf else 'missing'}, DMARC: {'found' if dmarc else 'missing'}")

    def zone_transfer_attempt(self):
        """Attempt DNS zone transfer (AXFR) — should be blocked on secure servers"""
        ns_records = self.results.get("NS", [])
        results    = []
        for ns in ns_records[:3]:
            ns_clean = ns.rstrip(".")
            try:
                z = dns.zone.from_xfr(dns.query.xfr(ns_clean, self.domain, timeout=5))
                records = [str(n) for n in z.nodes.keys()]
                results.append({"ns": ns_clean, "vulnerable": True, "records_leaked": len(records)})
                logger.warning(f"[DNS] ZONE TRANSFER SUCCESSFUL on {ns_clean} — CRITICAL!")
            except Exception:
                results.append({"ns": ns_clean, "vulnerable": False})

        self.results["zone_transfer"] = {
            "attempted"  : len(results),
            "vulnerable" : any(r["vulnerable"] for r in results),
            "details"    : results,
        }

    def enumerate_subdomains(self):
        wordlist = [
            "www", "mail", "ftp", "admin", "api", "dev", "test", "staging",
            "blog", "shop", "portal", "vpn", "remote", "secure", "login",
            "app", "mobile", "cdn", "static", "media", "images", "support",
            "help", "docs", "git", "gitlab", "jenkins", "jira", "confluence",
            "smtp", "pop", "imap", "webmail", "mx", "ns1", "ns2", "dns",
            "beta", "alpha", "demo", "old", "new", "backup", "db", "database",
            "mysql", "phpmyadmin", "cpanel", "whm", "plesk", "panel",
            "auth", "sso", "oauth", "id", "account", "accounts", "user",
            "users", "dashboard", "monitor", "status", "health", "metrics",
            "internal", "intranet", "corp", "office", "hr", "finance",
            "upload", "download", "files", "assets", "img", "js", "css",
            "api2", "apiv2", "v1", "v2", "v3", "graphql", "rest",
            "dev2", "test2", "uat", "qa", "prod", "production",
        ]
        found = []
        def _check(sub):
            subdomain = f"{sub}.{self.domain}"
            try:
                ip = socket.gethostbyname(subdomain)
                return {"subdomain": subdomain, "ip": ip, "source": "wordlist"}
            except Exception:
                return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=40) as ex:
            for result in ex.map(_check, wordlist):
                if result:
                    found.append(result)
                    logger.info(f"[DNS] Subdomain: {result['subdomain']} -> {result['ip']}")

        self.results["subdomains"] = found
        return found

    def run_all(self):
        logger.info(f"[DNS] Starting full DNS recon for: {self.domain}")
        self.get_ip()
        self.get_all_records()
        self.analyze_spf_dmarc()
        self.zone_transfer_attempt()
        self.enumerate_subdomains()
        logger.info(f"[DNS] DNS recon complete. Subdomains: {len(self.results.get('subdomains',[]))}")
        return self.results
