import requests
import re
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit
from config.logger import logger


class TechFingerprint:

    def __init__(self, domain):
        self.domain   = domain
        self.results  = {}
        self.headers  = {}
        self.html     = ""
        self.url      = ""
        self.status   = None
        self.collection = {}
        self.session  = requests.Session()
        self.session.headers.update({"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"})

    def _fetch(self):
        for scheme in ["https", "http"]:
            r = None
            try:
                started = time.perf_counter()
                r = self.session.get(
                    f"{scheme}://{self.domain}", timeout=10,
                    allow_redirects=True, stream=True
                )
                r.raw.decode_content = True
                body = r.raw.read(80_000)
                self.headers = dict(r.headers)
                self.html    = body.decode(r.encoding or "utf-8", errors="replace")
                self.url     = r.url
                self.status  = r.status_code
                cookie_headers = []
                try:
                    cookie_headers = r.raw.headers.getlist("Set-Cookie")
                except Exception:
                    if r.headers.get("Set-Cookie"): cookie_headers = [r.headers["Set-Cookie"]]
                cookie_flags = {"count": len(cookie_headers), "secure": 0, "httponly": 0, "samesite": 0}
                for cookie in cookie_headers:
                    attrs = {part.strip().split("=",1)[0].lower() for part in str(cookie).split(";")[1:]}
                    cookie_flags["secure"] += int("secure" in attrs)
                    cookie_flags["httponly"] += int("httponly" in attrs)
                    cookie_flags["samesite"] += int("samesite" in attrs)
                self.collection = {
                    "cookie_security": cookie_flags,
                    "checked_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "duration_ms": round((time.perf_counter() - started) * 1000, 1),
                    "response_bytes_observed": len(body),
                    "response_truncated_at_bytes": 80_000 if len(body) == 80_000 else None,
                    "redirect_hops": len(r.history),
                    "redirect_statuses": [hop.status_code for hop in r.history],
                    "content_length_header": r.headers.get("Content-Length"),
                }
                logger.info(f"[TECH] Fetched {r.url} -> {r.status_code}")
                return r.status_code
            except Exception:
                continue
            finally:
                if r is not None:
                    r.close()
        return None

    def _header(self, name):
        return next((value for key, value in self.headers.items() if key.lower() == name.lower()), "")

    def _detect_server(self):
        return {
            "server"    : self.headers.get("Server", self.headers.get("server", "Unknown")),
            "powered_by": self.headers.get("X-Powered-By", self.headers.get("x-powered-by", "Unknown")),
            "via"       : self.headers.get("Via", ""),
            "x_generator": self.headers.get("X-Generator", ""),
        }

    def _detect_cms(self):
        signatures = {
            "WordPress"   : ["/wp-content/", "/wp-includes/", "wp-json", "wp-login"],
            "Joomla"      : ["/components/com_", "Joomla!", "/media/jui/"],
            "Drupal"      : ["Drupal.settings", "/sites/default/files/", "drupal.js"],
            "Shopify"     : ["cdn.shopify.com", "Shopify.theme"],
            "Magento"     : ["Mage.Cookies", "/skin/frontend/", "magento"],
            "Wix"         : ["wix.com", "_wix_"],
            "Squarespace" : ["squarespace.com", "static.squarespace.com"],
            "Laravel"     : ["laravel_session", "XSRF-TOKEN"],
            "Django"      : ["csrfmiddlewaretoken", "django"],
            "React"       : ["__REACT_DEVTOOLS", "react-root", "_reactFiber", "react.development"],
            "Angular"     : ["ng-version", "ng-app", "angular.min.js"],
            "Vue.js"      : ["__vue__", "data-v-", "vue.min.js"],
            "Next.js"     : ["__NEXT_DATA__", "_next/static"],
            "Nuxt.js"     : ["__nuxt", "_nuxt/"],
            "Bootstrap"   : ["bootstrap.min.css", "bootstrap.bundle"],
            "jQuery"      : ["jquery.min.js", "jquery-", "/jquery/"],
            "ASP.NET"     : ["__VIEWSTATE", "asp.net", "aspnetcore"],
            "PHP"         : ["<?php", ".php", "PHPSESSID"],
            "Ruby on Rails": ["csrf-token", "rails", "action_dispatch"],
        }
        detected = []
        html_lower = self.html.lower()
        for tech, sigs in signatures.items():
            for sig in sigs:
                if sig.lower() in html_lower:
                    detected.append(tech)
                    break
        return detected

    def _detect_js_libraries(self):
        """Extract JS library versions from HTML"""
        patterns = {
            "jQuery"    : r'jquery[.-](\d+\.\d+[\.\d]*)',
            "Bootstrap" : r'bootstrap[.-](\d+\.\d+[\.\d]*)',
            "React"     : r'react[.-](\d+\.\d+[\.\d]*)',
            "Angular"   : r'angular[.-](\d+\.\d+[\.\d]*)',
            "Vue"       : r'vue[.-](\d+\.\d+[\.\d]*)',
            "Lodash"    : r'lodash[.-](\d+\.\d+[\.\d]*)',
            "Moment.js" : r'moment[.-](\d+\.\d+[\.\d]*)',
        }
        found = {}
        for lib, pattern in patterns.items():
            match = re.search(pattern, self.html, re.IGNORECASE)
            if match:
                found[lib] = match.group(1)
        return found

    def _detect_security_headers(self):
        checks = {
            "Strict-Transport-Security": "High — HTTPS not enforced",
            "Content-Security-Policy"  : "High — XSS possible",
            "X-Frame-Options"          : "Medium — Clickjacking risk",
            "X-Content-Type-Options"   : "Low — MIME sniffing",
            "Referrer-Policy"          : "Low — Info leakage",
            "Permissions-Policy"       : "Low — Feature abuse",
            "Cross-Origin-Opener-Policy": "Medium — Cross-origin isolation",
            "Cross-Origin-Resource-Policy": "Medium — Resource leakage",
            "Cross-Origin-Embedder-Policy": "Review — Cross-origin isolation",
        }
        present = []
        missing = []
        missing_with_risk = []
        headers_lower = {k.lower() for k in self.headers}
        for h, risk in checks.items():
            if h.lower() in headers_lower:
                present.append(h)
            else:
                missing.append(h)
                missing_with_risk.append({"header": h, "risk": risk})
        return {
            "present"          : present,
            "missing"          : missing,
            "missing_with_risk": missing_with_risk,
            "score"            : f"{len(present)}/{len(checks)}",
        }

    def _observed_signals(self):
        """Extract low-impact, evidence-backed signals without retaining page content."""
        text = self.html.lower()
        links = self._extract_internal_links()
        login_markers = [marker for marker in ("login", "log in", "sign in", "signin") if marker in text]
        default_markers = [
            marker for marker in ("welcome to nginx", "apache2 ubuntu default page", "it works!")
            if marker in text
        ]
        api_links = [link for link in links if any(
            marker in link.lower() for marker in ("/api/", "/v1/", "/v2/", "graphql", "swagger", "openapi")
        )]
        password_field = bool(re.search(r'<input[^>]+type=["\']?password', text))
        return {
            "schema_version": "1.0.0",
            "login_page_marker": {
                "value": bool(login_markers or password_field),
                "evidence": login_markers + (["password_input"] if password_field else []),
                "source": "homepage_html",
            },
            "default_page_marker": {
                "value": bool(default_markers),
                "evidence": default_markers,
                "source": "homepage_html",
            },
            "api_surface_marker": {
                "value": bool(api_links),
                "count": len(api_links),
                "evidence": api_links,
                "source": "homepage_links",
            },
            "security_header_observation": {
                "present_count": len(self._detect_security_headers()["present"]),
                "missing_count": len(self._detect_security_headers()["missing"]),
                "source": "http_response_headers",
            },
        }

    def _extract_meta_info(self):
        """Extract meta tags, title, description, generator"""
        title   = re.search(r'<title[^>]*>(.*?)</title>', self.html, re.IGNORECASE | re.DOTALL)
        desc    = re.search(r'<meta[^>]+name=["\']description["\'][^>]+content=["\'](.*?)["\']', self.html, re.IGNORECASE)
        gen     = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\'](.*?)["\']', self.html, re.IGNORECASE)
        og_site = re.search(r'<meta[^>]+property=["\']og:site_name["\'][^>]+content=["\'](.*?)["\']', self.html, re.IGNORECASE)
        return {
            "title"      : title.group(1).strip()[:100] if title else "N/A",
            "description": desc.group(1).strip()[:200] if desc else "N/A",
            "generator"  : gen.group(1).strip() if gen else "N/A",
            "og_site"    : og_site.group(1).strip() if og_site else "N/A",
        }

    def _find_exposed_paths(self):
        """Use HEAD-only probes and report candidates without downloading contents."""
        sensitive_paths = [
            "/.git/HEAD", "/.env", "/robots.txt", "/sitemap.xml",
            "/.htaccess", "/web.config", "/phpinfo.php", "/info.php",
            "/wp-login.php", "/phpmyadmin", "/cpanel", "/.well-known/security.txt",
            "/api/v1", "/api/v2", "/swagger", "/swagger-ui.html",
            "/actuator", "/actuator/health", "/debug", "/console",
            "/.DS_Store", "/backup.zip", "/dump.sql",
        ]
        found = []
        scheme = urlsplit(self.url).scheme or "https"
        for path in sensitive_paths:
            try:
                with self.session.head(
                    f"{scheme}://{self.domain}{path}", timeout=3,
                    allow_redirects=False
                ) as r:
                    if r.status_code == 200:
                        found.append({
                            "path": path,
                            "status": r.status_code,
                            "risk": "Review",
                            "finding_status": "candidate_only",
                            "method": "HEAD",
                            "content_type": r.headers.get("Content-Type", ""),
                            "content_length": r.headers.get("Content-Length"),
                        })
            except Exception:
                pass
        logger.info(f"[TECH] Exposed paths found: {len(found)}")
        return found

    def _extract_emails(self):
        pattern = r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}"
        return list(set(re.findall(pattern, self.html)))[:10]

    def _extract_internal_links(self):
        """Find in-scope API-like paths without retaining query-string secrets."""
        pattern = r'(?:href|src|action|data-url)[=\s]+["\']([^"\']+)["\']'
        links   = re.findall(pattern, self.html, re.IGNORECASE)
        target_host = (urlsplit(self.url).hostname or self.domain).lower()
        api_endpoints = set()
        for link in links:
            try:
                parsed = urlsplit(urljoin(self.url, link.strip()))
                if parsed.scheme not in {"http", "https"} or (parsed.hostname or "").lower() != target_host:
                    continue
                path = parsed.path or "/"
                if any(marker in path.lower() for marker in ("/api", "/v1", "/v2", "graphql", "swagger", "openapi")):
                    api_endpoints.add(path[:300])
            except ValueError:
                continue
        return sorted(api_endpoints)[:30]

    def _check_content_type(self):
        ct = self._header("Content-Type")
        return {
            "content_type"  : ct,
            "charset_set"   : "charset" in ct.lower(),
            "json_api"      : "application/json" in ct.lower(),
        }

    def analyze(self):
        logger.info(f"[TECH] Starting tech fingerprinting for: {self.domain}")
        status = self._fetch()

        if status is None:
            self.results = {"error": "Could not connect to target"}
            return self.results

        self.results = {
            "status_code"      : status,
            "final_url"        : self.url,
            "server"           : self._detect_server(),
            "cms_detected"     : self._detect_cms(),
            "js_libraries"     : self._detect_js_libraries(),
            "security_headers" : self._detect_security_headers(),
            "meta_info"        : self._extract_meta_info(),
            "exposed_paths"    : self._find_exposed_paths(),
            "emails_found"     : self._extract_emails(),
            "api_endpoints"    : self._extract_internal_links(),
            "content_type"     : self._check_content_type(),
            "observed_signals" : self._observed_signals(),
            "collection"       : self.collection,
            "response_headers" : {
                key: value for key, value in self.headers.items()
                if key.lower() not in {"set-cookie", "authorization", "proxy-authorization"}
            },
        }

        logger.info(f"[TECH] Done. CMS: {self.results['cms_detected']}, Exposed paths: {len(self.results['exposed_paths'])}")
        return self.results
