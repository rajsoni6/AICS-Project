import requests
import socket
import json
import re
import ssl
import concurrent.futures
from config.logger import logger


class AdvancedRecon:

    def __init__(self, domain, ip=None):
        self.domain  = domain
        self.ip      = ip
        self.results = {}
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        })

    # ── 1. crt.sh Certificate Transparency ───────────────
    def crtsh_subdomains(self):
        found = set()
        try:
            r = self.session.get(
                f"https://crt.sh/?q=%.{self.domain}&output=json", timeout=12
            )
            if r.status_code == 200:
                for entry in r.json():
                    for sub in entry.get("name_value", "").split("\n"):
                        sub = sub.strip().lstrip("*.")
                        if sub.endswith(self.domain) and sub != self.domain:
                            found.add(sub)
            logger.info(f"[ADV] crt.sh: {len(found)} subdomains")
        except Exception as e:
            logger.warning(f"[ADV] crt.sh failed: {e}")

        resolved = []
        def _resolve(sub):
            try:
                ip = socket.gethostbyname(sub)
                return {"subdomain": sub, "ip": ip, "source": "crt.sh"}
            except Exception:
                return {"subdomain": sub, "ip": "unresolved", "source": "crt.sh"}

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
            resolved = list(ex.map(_resolve, list(found)[:40]))

        self.results["crtsh_subdomains"] = resolved
        return resolved

    # ── 2. IP Intelligence (ASN, Hosting, Geo) ───────────
    def ip_intelligence(self):
        if not self.ip:
            try:
                self.ip = socket.gethostbyname(self.domain)
            except Exception:
                self.results["ip_intel"] = {}
                return {}
        try:
            r = self.session.get(f"https://ipinfo.io/{self.ip}/json", timeout=8)
            if r.status_code == 200:
                d = r.json()
                org  = d.get("org", "")
                intel = {
                    "ip"      : d.get("ip", self.ip),
                    "hostname": d.get("hostname", "N/A"),
                    "org"     : org,
                    "asn"     : org.split(" ")[0] if org else "N/A",
                    "isp"     : " ".join(org.split(" ")[1:]) if org else "N/A",
                    "city"    : d.get("city", "N/A"),
                    "region"  : d.get("region", "N/A"),
                    "country" : d.get("country", "N/A"),
                    "timezone": d.get("timezone", "N/A"),
                    "loc"     : d.get("loc", "N/A"),
                    "postal"  : d.get("postal", "N/A"),
                }
                self.results["ip_intel"] = intel
                logger.info(f"[ADV] IP: {intel['org']} / {intel['country']}")
                return intel
        except Exception as e:
            logger.warning(f"[ADV] IP intel failed: {e}")
        self.results["ip_intel"] = {}
        return {}

    # ── 3. Reverse IP Lookup ──────────────────────────────
    def reverse_ip(self):
        try:
            r = self.session.get(
                f"https://api.hackertarget.com/reverseiplookup/?q={self.ip}",
                timeout=8
            )
            if r.status_code == 200 and "error" not in r.text.lower():
                domains = [d.strip() for d in r.text.strip().split("\n") if d.strip()]
                self.results["reverse_ip"] = domains[:25]
                logger.info(f"[ADV] Reverse IP: {len(domains)} co-hosted domains")
                return domains[:25]
        except Exception as e:
            logger.warning(f"[ADV] Reverse IP failed: {e}")
        self.results["reverse_ip"] = []
        return []

    # ── 4. Port Banner Grabbing ───────────────────────────
    def banner_grab(self):
        """Grab service banners from open ports for version fingerprinting"""
        ports_to_grab = [21, 22, 25, 80, 110, 143, 443, 3306, 3389, 8080]
        banners = []
        for port in ports_to_grab:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(2)
                if s.connect_ex((self.ip or self.domain, port)) == 0:
                    try:
                        s.send(b"HEAD / HTTP/1.0\r\n\r\n")
                        banner = s.recv(256).decode("utf-8", errors="ignore").strip()
                        if banner:
                            banners.append({"port": port, "banner": banner[:150]})
                    except Exception:
                        banners.append({"port": port, "banner": "open (no banner)"})
                s.close()
            except Exception:
                pass
        self.results["banners"] = banners
        logger.info(f"[ADV] Banners grabbed: {len(banners)}")
        return banners

    # ── 5. WAF Detection ──────────────────────────────────
    def detect_waf(self):
        waf_signatures = {
            "Cloudflare"        : ["cloudflare", "cf-ray", "cf-cache-status", "__cfduid"],
            "Akamai"            : ["akamai", "akamaighost", "x-check-cacheable", "x-akamai"],
            "Sucuri"            : ["sucuri", "x-sucuri-id", "x-sucuri-cache"],
            "AWS WAF"           : ["awswaf", "x-amzn-requestid", "x-amz-cf-id", "x-amz-rid"],
            "Imperva/Incapsula" : ["incap_ses", "visid_incap", "x-iinfo", "incapsula"],
            "F5 BIG-IP"         : ["bigipserver", "f5-trafficshield", "x-wa-info"],
            "Barracuda"         : ["barra_counter_session", "barracuda_"],
            "ModSecurity"       : ["mod_security", "modsecurity", "x-mod-security"],
            "Wordfence"         : ["wordfence", "wfvt_"],
            "Fastly"            : ["fastly", "x-fastly", "x-served-by"],
            "Varnish"           : ["x-varnish", "via: varnish"],
            "Nginx"             : ["nginx"],
            "Apache"            : ["apache"],
        }
        detected = []
        try:
            for scheme in ["https", "http"]:
                try:
                    r = self.session.get(f"{scheme}://{self.domain}", timeout=8, allow_redirects=True)
                    combined = (json.dumps(dict(r.headers)) + str(r.cookies) + r.text[:3000]).lower()
                    for waf, sigs in waf_signatures.items():
                        if any(sig in combined for sig in sigs) and waf not in detected:
                            detected.append(waf)
                    break
                except Exception:
                    continue
        except Exception as e:
            logger.warning(f"[ADV] WAF detection failed: {e}")

        self.results["waf"] = {"waf_detected": bool(detected), "waf_names": detected}
        logger.info(f"[ADV] WAF: {detected or 'None'}")
        return self.results["waf"]

    # ── 6. HTTP Methods ───────────────────────────────────
    def check_http_methods(self):
        dangerous = ["PUT", "DELETE", "TRACE", "CONNECT", "PATCH", "PROPFIND", "MOVE"]
        allowed   = []
        try:
            for scheme in ["https", "http"]:
                try:
                    r = self.session.options(f"{scheme}://{self.domain}", timeout=6)
                    allow = r.headers.get("Allow", r.headers.get("allow", ""))
                    if allow:
                        allowed = [m.strip().upper() for m in allow.split(",")]
                    break
                except Exception:
                    continue
        except Exception as e:
            logger.warning(f"[ADV] HTTP methods failed: {e}")

        risky = [m for m in allowed if m in dangerous]
        self.results["http_methods"] = {
            "allowed_methods"  : allowed,
            "dangerous_methods": risky,
            "risk"             : "High" if risky else "Low",
        }
        return self.results["http_methods"]

    # ── 7. CORS Misconfiguration ──────────────────────────
    def check_cors(self):
        result = {"cors_enabled": False, "misconfigured": False, "details": "", "acao_header": ""}
        try:
            for scheme in ["https", "http"]:
                try:
                    r = self.session.get(
                        f"{scheme}://{self.domain}", timeout=6,
                        headers={"Origin": "https://evil-attacker.com"}
                    )
                    acao = r.headers.get("Access-Control-Allow-Origin", "")
                    acac = r.headers.get("Access-Control-Allow-Credentials", "")
                    if acao:
                        result["cors_enabled"] = True
                        result["acao_header"]  = acao
                        if acao == "*":
                            result["misconfigured"] = True
                            result["details"] = "Wildcard (*) — any origin allowed"
                        elif "evil-attacker.com" in acao:
                            result["misconfigured"] = True
                            result["details"] = "Reflects arbitrary Origin — CORS bypass possible"
                        if acac.lower() == "true":
                            result["misconfigured"] = True
                            result["details"] += " | Credentials allowed"
                    break
                except Exception:
                    continue
        except Exception as e:
            logger.warning(f"[ADV] CORS check failed: {e}")
        self.results["cors"] = result
        return result

    # ── 8. Cookie Security Analysis ───────────────────────
    def analyze_cookies(self):
        issues, cookies = [], []
        try:
            for scheme in ["https", "http"]:
                try:
                    r = self.session.get(f"{scheme}://{self.domain}", timeout=6)
                    for c in r.cookies:
                        httponly = c.has_nonstandard_attr("HttpOnly") or "httponly" in str(c).lower()
                        samesite = c.get_nonstandard_attr("SameSite") or "Not Set"
                        cookies.append({
                            "name"    : c.name,
                            "secure"  : c.secure,
                            "httponly": httponly,
                            "samesite": samesite,
                            "path"    : c.path,
                        })
                        if not c.secure:
                            issues.append(f"{c.name}: Missing Secure flag")
                        if not httponly:
                            issues.append(f"{c.name}: Missing HttpOnly (XSS risk)")
                        if samesite == "Not Set":
                            issues.append(f"{c.name}: Missing SameSite (CSRF risk)")
                    break
                except Exception:
                    continue
        except Exception as e:
            logger.warning(f"[ADV] Cookie analysis failed: {e}")

        self.results["cookie_analysis"] = {
            "cookies"    : cookies,
            "total"      : len(cookies),
            "issues"     : issues,
            "issue_count": len(issues),
        }
        return self.results["cookie_analysis"]

    # ── 9. Open Redirect Test ─────────────────────────────
    def check_open_redirect(self):
        payloads = [
            f"/?url=https://evil.com",
            f"/?redirect=https://evil.com",
            f"/?next=https://evil.com",
            f"/?return=https://evil.com",
            f"/?goto=https://evil.com",
            f"/?r=https://evil.com",
        ]
        vulnerable = []
        try:
            for payload in payloads:
                try:
                    r = self.session.get(
                        f"https://{self.domain}{payload}", timeout=4,
                        allow_redirects=False
                    )
                    loc = r.headers.get("Location", "")
                    if "evil.com" in loc:
                        vulnerable.append({"payload": payload, "location": loc})
                except Exception:
                    pass
        except Exception as e:
            logger.warning(f"[ADV] Open redirect check failed: {e}")

        self.results["open_redirect"] = {
            "vulnerable"      : bool(vulnerable),
            "vulnerable_params": vulnerable,
        }
        logger.info(f"[ADV] Open redirect: {'VULNERABLE' if vulnerable else 'Not detected'}")
        return self.results["open_redirect"]

    # ── 10. Clickjacking Test ─────────────────────────────
    def check_clickjacking(self):
        result = {"vulnerable": False, "details": ""}
        try:
            for scheme in ["https", "http"]:
                try:
                    r = self.session.get(f"{scheme}://{self.domain}", timeout=6)
                    xfo = r.headers.get("X-Frame-Options", "").upper()
                    csp = r.headers.get("Content-Security-Policy", "")
                    has_frame_ancestors = "frame-ancestors" in csp.lower()

                    if not xfo and not has_frame_ancestors:
                        result["vulnerable"] = True
                        result["details"]    = "No X-Frame-Options or CSP frame-ancestors — clickjacking possible"
                    elif xfo in ["ALLOW-FROM", "ALLOWALL"]:
                        result["vulnerable"] = True
                        result["details"]    = f"X-Frame-Options: {xfo} — weak protection"
                    else:
                        result["details"] = f"Protected: {xfo or 'CSP frame-ancestors'}"
                    break
                except Exception:
                    continue
        except Exception as e:
            logger.warning(f"[ADV] Clickjacking check failed: {e}")
        self.results["clickjacking"] = result
        return result

    # ── 11. HTTP Redirect Chain ───────────────────────────
    def check_redirects(self):
        chain = []
        try:
            r = self.session.get(f"http://{self.domain}", timeout=8, allow_redirects=True)
            for resp in r.history:
                chain.append({"url": resp.url, "status": resp.status_code})
            chain.append({"url": r.url, "status": r.status_code})
            http_to_https = any(
                h["url"].startswith("http://") and h["status"] in [301, 302]
                for h in chain
            )
            self.results["redirects"] = {
                "chain"        : chain,
                "hops"         : len(chain),
                "http_to_https": http_to_https,
                "final_url"    : r.url,
            }
        except Exception as e:
            logger.warning(f"[ADV] Redirect check failed: {e}")
            self.results["redirects"] = {"chain": [], "hops": 0, "http_to_https": False, "final_url": ""}
        return self.results["redirects"]

    # ── 12. Email Harvesting ──────────────────────────────
    def harvest_emails(self):
        emails = set()
        try:
            for scheme in ["https", "http"]:
                try:
                    r = self.session.get(f"{scheme}://{self.domain}", timeout=8)
                    found = re.findall(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}", r.text)
                    emails.update(found)
                    # Also check /contact and /about pages
                    for path in ["/contact", "/about", "/team"]:
                        try:
                            r2 = self.session.get(f"{scheme}://{self.domain}{path}", timeout=4)
                            found2 = re.findall(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}", r2.text)
                            emails.update(found2)
                        except Exception:
                            pass
                    break
                except Exception:
                    continue
        except Exception as e:
            logger.warning(f"[ADV] Email harvest failed: {e}")

        clean = [e for e in emails if not any(x in e for x in ["example", "test@", "user@", "email@"])]
        self.results["harvested_emails"] = list(clean)[:15]
        logger.info(f"[ADV] Emails harvested: {len(self.results['harvested_emails'])}")
        return self.results["harvested_emails"]

    # ── Run All ───────────────────────────────────────────
    def run_all(self):
        logger.info(f"[ADV] Starting advanced recon for: {self.domain}")
        self.crtsh_subdomains()
        self.ip_intelligence()
        self.reverse_ip()
        self.banner_grab()
        self.detect_waf()
        self.check_http_methods()
        self.check_cors()
        self.analyze_cookies()
        self.check_open_redirect()
        self.check_clickjacking()
        self.check_redirects()
        self.harvest_emails()
        logger.info(f"[ADV] Advanced recon complete for: {self.domain}")
        return self.results
