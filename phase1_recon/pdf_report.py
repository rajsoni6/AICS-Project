import os
import re
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    BaseDocTemplate, CondPageBreak, Flowable, Frame, NextPageTemplate,
    KeepTogether, PageBreak, PageTemplate, Paragraph, Spacer, Table, TableStyle,
)

from config.config import REPORTS_DIR, AI_NAME, VERSION
from config.logger import logger

# ── Palette: monochrome base + one semantic colour system ─────────────
INK    = colors.HexColor("#111318")
INK2   = colors.HexColor("#2b2f38")
GRAY1  = colors.HexColor("#f4f5f7")
GRAY2  = colors.HexColor("#e1e4e8")
GRAY3  = colors.HexColor("#6b7280")
GRAY4  = colors.HexColor("#a8aeb8")
WHITE  = colors.white

SEV_COLOR = {
    "CRITICAL": colors.HexColor("#111318"),
    "HIGH":     colors.HexColor("#2b2f38"),
    "MEDIUM":   colors.HexColor("#6b7280"),
    "LOW":      colors.HexColor("#a8aeb8"),
}
SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
OK_COLOR  = colors.HexColor("#2b2f38")
RED       = colors.HexColor("#111318")
LEVEL_COLOR = {"bad": INK, "warn": INK2, "ok": INK2}

RISKY_PORTS = {
    21: "FTP", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB",
    1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 9200: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB",
}

# ── Page geometry ─────────────────────────────────────────────────────
PW, PH   = A4
MX       = 1.8 * cm              # left / right margin
BM       = 1.9 * cm              # bottom margin
W        = PW - 2 * MX           # content width
COVER_H  = 4.8 * cm


def esc(value):
    """XML-escape untrusted text (banners, WHOIS, headers) for Paragraph."""
    return escape(str(value))


class StackedBar(Flowable):
    """Thin proportional bar showing the severity distribution."""

    def __init__(self, segments, width, height=7):
        super().__init__()
        self.segments, self.width, self.height = segments, width, height

    def wrap(self, aw, ah):
        return self.width, self.height

    def draw(self):
        total = sum(n for _, n in self.segments)
        if total == 0:
            self.canv.setFillColor(INK2)
            self.canv.rect(0, 0, self.width, self.height, fill=1, stroke=0)
            return
        x = 0
        for color, n in self.segments:
            if not n:
                continue
            w = self.width * n / total
            self.canv.setFillColor(color)
            self.canv.rect(x, 0, w, self.height, fill=1, stroke=0)
            x += w


class NumberedCanvas(canvas.Canvas):
    """Two-pass canvas so the footer can say 'Page X of Y'."""

    def __init__(self, *args, report=None, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved = []
        self._report = report

    def showPage(self):
        self._saved.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved)
        for state in self._saved:
            self.__dict__.update(state)
            self._report._chrome(self, self._pageNumber, total)
            super().showPage()
        super().save()


class PDFReportGenerator:

    def __init__(self, recon_data: dict):
        self.data   = recon_data
        self.domain = recon_data.get("meta", {}).get("domain", "unknown")
        self._n     = 0                      # section counter
        self._val_cache = {}
        self._setup_styles()

    # ══════════════════════════════════════════════════════════════
    #  Styles
    # ══════════════════════════════════════════════════════════════
    def _setup_styles(self):
        P = ParagraphStyle
        self.s_h1    = P("h1",  fontName="Helvetica-Bold", fontSize=15, leading=18, textColor=INK)
        self.s_num   = P("num", fontName="Helvetica-Bold", fontSize=10, leading=12, textColor=WHITE, alignment=TA_CENTER)
        self.s_h2    = P("h2",  fontName="Helvetica-Bold", fontSize=9.5, leading=12, textColor=INK2,
                         spaceBefore=14, spaceAfter=5)
        self.s_body  = P("body", fontName="Helvetica", fontSize=9, leading=13, textColor=INK2)
        self.s_small = P("small", fontName="Helvetica", fontSize=8, leading=11, textColor=GRAY3)
        self.s_key   = P("key", fontName="Helvetica-Bold", fontSize=8, leading=12, textColor=GRAY3)
        self.s_val   = P("val", fontName="Helvetica", fontSize=9, leading=12.5, textColor=INK)
        self.s_valm  = P("valm", parent=self.s_val, fontName="Courier", fontSize=8.5, wordWrap="CJK")
        self.s_th    = P("th", fontName="Helvetica-Bold", fontSize=7.5, leading=10, textColor=WHITE)
        self.s_td    = P("td", fontName="Helvetica", fontSize=8.5, leading=12, textColor=INK2)
        self.s_tdm   = P("tdm", parent=self.s_td, fontName="Courier", fontSize=8, wordWrap="CJK")
        self.s_tds   = P("tds", fontName="Helvetica", fontSize=7.5, leading=10, textColor=GRAY3)
        self.s_pill  = P("pill", fontName="Helvetica-Bold", fontSize=7, leading=9, textColor=WHITE, alignment=TA_CENTER)
        self.s_issue = P("issue", fontName="Helvetica", fontSize=8.5, leading=12, textColor=INK2, leftIndent=10)
        self.s_para  = P("para", fontName="Helvetica", fontSize=9, leading=14, textColor=INK2, spaceBefore=4, spaceAfter=4)
        self.s_kpi   = P("kpi", fontName="Helvetica-Bold", fontSize=22, leading=25, textColor=INK)
        self.s_kpil  = P("kpil", fontName="Helvetica-Bold", fontSize=7, leading=9, textColor=GRAY3)

    def _val_style(self, level, mono):
        key = (level, mono)
        if key not in self._val_cache:
            base = self.s_valm if mono else self.s_val
            if level:
                self._val_cache[key] = ParagraphStyle(
                    f"v_{level}_{mono}", parent=base,
                    fontName="Courier-Bold" if mono else "Helvetica-Bold",
                    textColor=LEVEL_COLOR[level])
            else:
                self._val_cache[key] = base
        return self._val_cache[key]

    # ══════════════════════════════════════════════════════════════
    #  Small helpers
    # ══════════════════════════════════════════════════════════════
    @staticmethod
    def _s(v, empty="N/A"):
        return empty if v is None or v == "" else str(v)

    @staticmethod
    def _join(items, empty="None"):
        return ", ".join(str(i) for i in items) if items else empty

    @staticmethod
    def _int(v):
        try:
            return int(v)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _flag(cond, bad, good, level="bad"):
        """(text, level) pair for kv rows — monochrome, no red/green."""
        return (bad, None) if cond else (good, None)

    # ══════════════════════════════════════════════════════════════
    #  Building blocks
    # ══════════════════════════════════════════════════════════════
    def _section(self, title):
        self._n += 1
        t = Table([[Paragraph(f"{self._n:02d}", self.s_num), Paragraph(esc(title), self.s_h1)]],
                  colWidths=[1.0 * cm, W - 1.0 * cm])
        t.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (0, 0), INK),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
            ("LINEBELOW",     (0, 0), (-1, 0), 1.2, INK),
            ("LEFTPADDING",   (0, 0), (0, 0), 0),
            ("RIGHTPADDING",  (0, 0), (0, 0), 0),
            ("LEFTPADDING",   (1, 0), (1, 0), 10),
            ("TOPPADDING",    (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ]))
        return [CondPageBreak(6 * cm), t, Spacer(1, 0.2 * cm)]

    def _h2(self, text):
        return [CondPageBreak(3.5 * cm), Paragraph(esc(text), self.s_h2)]

    def _kv(self, rows, key_w=4.4 * cm):
        """Rows: [key, value, level=None, mono=False]; level in bad/warn/ok colours the value."""
        data = []
        for row in rows:
            k, v, *rest = row
            level = rest[0] if rest else None
            mono  = rest[1] if len(rest) > 1 else False
            data.append([Paragraph(esc(str(k).upper()), self.s_key),
                         Paragraph(esc(self._s(v)), self._val_style(level, mono))])
        t = Table(data, colWidths=[key_w, W - key_w])
        t.setStyle(TableStyle([
            ("LINEABOVE",     (0, 0), (-1, 0), 0.8, INK),
            ("LINEBELOW",     (0, 0), (-1, -1), 0.4, GRAY2),
            ("VALIGN",        (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING",   (0, 0), (0, -1), 0),
            ("LEFTPADDING",   (1, 0), (1, -1), 6),
            ("RIGHTPADDING",  (0, 0), (-1, -1), 4),
            ("TOPPADDING",    (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        return t

    def _table(self, headers, rows, ratios, mono=(), extra=None):
        data = [[Paragraph(esc(str(h).upper()), self.s_th) for h in headers]]
        for r in rows:
            line = []
            for i, c in enumerate(r):
                if isinstance(c, (Paragraph, list)):
                    line.append(c)
                else:
                    line.append(Paragraph(esc(self._s(c, "—")), self.s_tdm if i in mono else self.s_td))
            data.append(line)
        t = Table(data, colWidths=[W * r for r in ratios], repeatRows=1)
        style = [
            ("BACKGROUND",     (0, 0), (-1, 0), INK),
            ("VALIGN",         (0, 0), (-1, 0), "MIDDLE"),
            ("VALIGN",         (0, 1), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, GRAY1]),
            ("LINEBELOW",      (0, 1), (-1, -1), 0.4, GRAY2),
            ("LINEBELOW",      (0, -1), (-1, -1), 0.8, INK),
            ("LEFTPADDING",    (0, 0), (-1, -1), 7),
            ("RIGHTPADDING",   (0, 0), (-1, -1), 7),
            ("TOPPADDING",     (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING",  (0, 0), (-1, -1), 5),
        ]
        t.setStyle(TableStyle(style + (extra or [])))
        return t

    def _kpis(self, items):
        gap = 0.3 * cm
        cw  = (W - gap * (len(items) - 1)) / len(items)
        cols, row, style = [], [], [
            ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
        ]
        for i, (value, label) in enumerate(items):
            if i:
                cols.append(gap)
                row.append("")
            c = len(cols)
            cols.append(cw)
            row.append([Paragraph(esc(value), self.s_kpi), Paragraph(esc(label.upper()), self.s_kpil)])
            style += [
                ("BACKGROUND",    (c, 0), (c, 0), GRAY1),
                ("LINEABOVE",     (c, 0), (c, 0), 2.2, INK),
                ("LEFTPADDING",   (c, 0), (c, 0), 10),
                ("TOPPADDING",    (c, 0), (c, 0), 9),
                ("BOTTOMPADDING", (c, 0), (c, 0), 10),
            ]
        t = Table([row], colWidths=cols)
        t.setStyle(TableStyle(style))
        return t

    def _posture(self, counts):
        total  = sum(counts.values())
        rating = next((s for s in SEV_ORDER if counts[s]), None)
        rcolor = SEV_COLOR[rating] if rating else OK_COLOR
        rlabel = rating or "MINIMAL"

        def cell(num_style, label, color):
            return [Paragraph(str(num_style), ParagraphStyle("pn", parent=self.s_kpi, textColor=color)),
                    Paragraph(label, self.s_kpil)]

        soft = ParagraphStyle("soft", parent=self.s_kpil, textColor=GRAY2)
        row = [[
            [Paragraph("OVERALL RISK", soft),
             Paragraph(rlabel, ParagraphStyle("rl", parent=self.s_kpi, fontSize=20, textColor=WHITE)),
             Paragraph(f"{total} finding{'s' if total != 1 else ''}", soft)],
            *[cell(counts[s], s, SEV_COLOR[s]) for s in SEV_ORDER],
        ]]
        t = Table(row, colWidths=[W * 0.32] + [W * 0.17] * 4)
        style = [
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
            ("BACKGROUND",    (0, 0), (0, 0), rcolor),
            ("BACKGROUND",    (1, 0), (-1, 0), GRAY1),
            ("LINEBEFORE",    (1, 0), (-1, 0), 3, WHITE),
            ("LEFTPADDING",   (0, 0), (-1, -1), 12),
            ("TOPPADDING",    (0, 0), (-1, -1), 10),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
        ]
        for i, s in enumerate(SEV_ORDER, start=1):
            style.append(("LINEABOVE", (i, 0), (i, 0), 2.2, SEV_COLOR[s]))
        t.setStyle(TableStyle(style))
        bar = StackedBar([(SEV_COLOR[s], counts[s]) for s in SEV_ORDER], W)
        return [t, Spacer(1, 0.15 * cm), bar]

    # ══════════════════════════════════════════════════════════════
    #  Analysis → checklist + findings
    # ══════════════════════════════════════════════════════════════
    def _analyze(self):
        dns, ssl   = self.data.get("dns", {}), self.data.get("ssl", {})
        ports, tech = self.data.get("ports", {}), self.data.get("tech", {})
        adv        = self.data.get("advanced", {})
        es         = dns.get("email_security", {}) or {}
        checks, findings = [], []

        def add(label, status, detail, sev="MEDIUM", rec="", title=None):
            if status in ("fail", "warn"):
                color = SEV_COLOR[sev]
                findings.append((sev, title or label, detail, rec))
            else:
                color = OK_COLOR if status == "pass" else GRAY3
            checks.append((label, status.upper(), color, detail))

        zt = dns.get("zone_transfer") or {}
        if zt:
            if zt.get("vulnerable"):
                add("DNS Zone Transfer", "fail", "AXFR permitted by a nameserver", "CRITICAL",
                    "Restrict zone transfers to authorised secondary nameservers.",
                    "DNS zone transfer is allowed")
            else:
                add("DNS Zone Transfer", "pass", f"Refused by {zt.get('attempted', 0)} nameserver(s)")

        if ssl:
            days = self._int(ssl.get("days_remaining"))
            if not ssl.get("has_ssl"):
                add("SSL/TLS Certificate", "fail", "No valid certificate detected", "HIGH",
                    "Serve all traffic over HTTPS with a valid certificate.")
            else:
                if ssl.get("is_expired"):
                    add("SSL/TLS Certificate", "fail", "Certificate has expired", "CRITICAL",
                        "Renew the certificate immediately and automate renewal.")
                elif days is not None and days < 30:
                    add("SSL/TLS Certificate", "warn", f"Expires in {days} days", "MEDIUM",
                        "Renew the certificate and automate renewal.")
                else:
                    add("SSL/TLS Certificate", "pass",
                        f"Valid — {days} days remaining" if days is not None else "Valid")
                if ssl.get("old_tls_enabled"):
                    add("Legacy TLS", "fail", "TLS 1.0 / 1.1 still enabled", "HIGH",
                        "Disable TLS 1.0/1.1; allow TLS 1.2 and above only.")
                else:
                    add("Legacy TLS", "pass", "TLS 1.0 / 1.1 disabled")
                if ssl.get("weak_cipher"):
                    add("Cipher Suites", "fail", self._s(ssl.get("cipher_suite")), "MEDIUM",
                        "Remove weak ciphers and prefer AEAD suites (AES-GCM, ChaCha20).",
                        "Weak cipher suite negotiated")
                else:
                    add("Cipher Suites", "pass", "No weak cipher detected")

        if es:
            issues = (es.get("spf_issues") or []) + (es.get("dmarc_issues") or [])
            if es.get("email_spoofable"):
                add("Email Spoofing", "fail", "; ".join(map(str, issues[:2])) or "SPF/DMARC allow spoofing",
                    "HIGH", "Publish a strict SPF record and a DMARC policy of quarantine or reject.",
                    "Domain can be spoofed by email")
            elif issues:
                add("Email Spoofing", "warn", "; ".join(map(str, issues[:2])), "LOW",
                    "Tighten SPF/DMARC policy.", "SPF / DMARC weaknesses")
            else:
                add("Email Spoofing", "pass", "SPF and DMARC present")

        if ports:
            op = ports.get("open_ports", []) or []
            risky = [f"{p.get('port')} ({RISKY_PORTS[self._int(p.get('port'))]})"
                     for p in op if self._int(p.get("port")) in RISKY_PORTS]
            if risky:
                add("Open Ports", "warn", f"{len(op)} open — sensitive: {', '.join(risky)}", "MEDIUM",
                    "Close or firewall administrative and database services from the internet.",
                    "Sensitive services exposed")
            else:
                add("Open Ports", "info", f"{len(op)} open port(s)")

        paths = tech.get("exposed_paths", []) or []
        if tech:
            if paths:
                add("Exposed Paths", "fail", f"{len(paths)} sensitive path(s) reachable", "HIGH",
                    "Remove or restrict access to these paths.", "Sensitive paths exposed")
            else:
                add("Exposed Paths", "pass", "None found")
            missing = (tech.get("security_headers", {}) or {}).get("missing", []) or []
            if missing:
                add("Security Headers", "warn", f"{len(missing)} missing: {self._join(missing[:4])}"
                    + ("…" if len(missing) > 4 else ""),
                    "MEDIUM" if len(missing) >= 3 else "LOW",
                    "Add the missing headers (CSP, HSTS, X-Content-Type-Options, …).",
                    "Security headers missing")
            else:
                add("Security Headers", "pass", "All checked headers present")
            if tech.get("cms_detected"):
                add("CMS / Frameworks", "info", self._join(tech.get("cms_detected")))

        if adv:
            waf = adv.get("waf", {}) or {}
            if waf.get("waf_detected"):
                add("WAF", "pass", self._join(waf.get("waf_names"), "Detected"))
            else:
                add("WAF", "warn", "No WAF fingerprinted", "LOW",
                    "Consider a WAF / reverse proxy in front of the application.", "No WAF detected")
            cors = adv.get("cors", {}) or {}
            if cors.get("misconfigured"):
                add("CORS", "fail", self._s(cors.get("details")), "MEDIUM",
                    "Restrict Access-Control-Allow-Origin to trusted origins.", "CORS misconfigured")
            else:
                add("CORS", "pass", "No misconfiguration found")
            cj = adv.get("clickjacking", {}) or {}
            if cj.get("vulnerable"):
                add("Clickjacking", "fail", self._s(cj.get("details")), "MEDIUM",
                    "Set X-Frame-Options or CSP frame-ancestors.", "Clickjacking possible")
            else:
                add("Clickjacking", "pass", "Framing protection present")
            if (adv.get("open_redirect", {}) or {}).get("vulnerable"):
                add("Open Redirect", "fail", "Unvalidated redirect parameter", "MEDIUM",
                    "Validate redirect targets against an allow-list.")
            else:
                add("Open Redirect", "pass", "Not detected")
            dm = (adv.get("http_methods", {}) or {}).get("dangerous_methods", []) or []
            if dm:
                add("HTTP Methods", "fail", self._join(dm), "MEDIUM",
                    "Disable unneeded HTTP methods (TRACE, PUT, DELETE…).", "Dangerous HTTP methods enabled")
            else:
                add("HTTP Methods", "pass", "No dangerous methods")
            ci = (adv.get("cookie_analysis", {}) or {}).get("issue_count", 0) or 0
            if ci:
                add("Cookies", "warn", f"{ci} issue(s)", "LOW",
                    "Set Secure, HttpOnly and SameSite on all cookies.", "Insecure cookie attributes")
            else:
                add("Cookies", "pass", "No issues")
            if "redirects" in adv:
                if (adv.get("redirects", {}) or {}).get("http_to_https"):
                    add("HTTP → HTTPS", "pass", "Redirect in place")
                else:
                    add("HTTP → HTTPS", "warn", "No redirect to HTTPS", "MEDIUM",
                        "Redirect all HTTP traffic to HTTPS and enable HSTS.", "HTTP not redirected to HTTPS")

        findings.sort(key=lambda f: SEV_ORDER.index(f[0]))
        return checks, findings

    # ══════════════════════════════════════════════════════════════
    #  Sections
    # ══════════════════════════════════════════════════════════════
    def _summary(self):
        dns, ports, tech, adv = (self.data.get(k, {}) for k in ("dns", "ports", "tech", "advanced"))
        ssl = self.data.get("ssl", {})
        counts = {s: sum(1 for f in self.findings if f[0] == s) for s in SEV_ORDER}
        intel = adv.get("ip_intel", {}) or {}

        el = self._section("Executive Summary")
        el.append(Paragraph(
            f"This report presents the findings of an automated security reconnaissance assessment conducted "
            f"against the target domain <b>{esc(self.domain)}</b>. The engagement was performed using the "
            f"AIRECON AI Cybersecurity Intelligence System, which executes a structured, multi-phase "
            f"reconnaissance methodology aligned with industry-standard penetration testing frameworks "
            f"including OWASP, PTES (Penetration Testing Execution Standard), and NIST SP 800-115.",
            self.s_para))
        el.append(Spacer(1, 0.1 * cm))
        el.append(Paragraph(
            f"The assessment encompasses passive and semi-passive information gathering across the following "
            f"domains: DNS infrastructure enumeration, WHOIS registration analysis, SSL/TLS certificate "
            f"and cipher suite evaluation, network port exposure mapping, web technology stack "
            f"fingerprinting, HTTP security header audit, and a suite of advanced application-layer "
            f"checks including WAF detection, CORS policy analysis, clickjacking, open redirect, cookie "
            f"security, and email spoofing susceptibility.",
            self.s_para))
        el.append(Spacer(1, 0.1 * cm))
        el.append(Paragraph(
            f"All findings have been classified by severity — Critical, High, Medium, and Low — in "
            f"accordance with the CVSS v3.1 scoring framework. The executive summary below provides a "
            f"high-level risk posture overview, followed by a prioritised findings table and a full "
            f"security checklist. Detailed technical evidence and remediation guidance are provided in "
            f"the subsequent sections of this report.",
            self.s_para))
        el.append(Spacer(1, 0.25 * cm))
        el.append(self._kpis([
            (str(len(dns.get("subdomains", []) or [])), "Subdomains"),
            (str(len(ports.get("open_ports", []) or [])), "Open ports"),
            (str(len(tech.get("exposed_paths", []) or [])), "Exposed paths"),
            (str(len((tech.get("security_headers", {}) or {}).get("missing", []) or [])), "Missing headers"),
        ]))
        el.append(Spacer(1, 0.3 * cm))
        el += self._posture(counts)

        el += self._h2("Target Overview")
        el.append(self._kv([
            ["IP Address",   dns.get("IP"), None, True],
            ["Hosting / ASN", intel.get("isp") or intel.get("org")],
            ["Server",       (tech.get("server", {}) or {}).get("server")],
            ["CMS",          self._join(tech.get("cms_detected"))],
            ["WAF",          self._join((adv.get("waf", {}) or {}).get("waf_names"))],
            ["TLS",          "Secured" if ssl.get("has_ssl") else "Not secured",
                             "ok" if ssl.get("has_ssl") else "bad"],
        ]))

        el += self._h2("Key Findings")
        if self.findings:
            rows, extra = [], []
            for i, (sev, title, detail, rec) in enumerate(self.findings, start=1):
                rows.append([
                    Paragraph(sev, self.s_pill),
                    [Paragraph(f"<b>{esc(title)}</b>", self.s_td),
                     Paragraph(esc(detail), self.s_tds)],
                    Paragraph(esc(rec), self.s_td),
                ])
                extra += [("BACKGROUND", (0, i), (0, i), SEV_COLOR[sev]),
                          ("VALIGN", (0, i), (0, i), "MIDDLE")]
            el.append(self._table(["Severity", "Finding", "Recommendation"], rows,
                                  [0.13, 0.45, 0.42], extra=extra))
        else:
            el.append(Paragraph("No issues were identified by the automated checks.", self.s_body))

        el += self._h2("Security Checklist")
        rows, extra = [], []
        for i, (label, status, color, detail) in enumerate(self.checks, start=1):
            rows.append([Paragraph(f"<b>{esc(label)}</b>", self.s_td),
                         Paragraph(status, self.s_pill),
                         Paragraph(esc(detail), self.s_td)])
            extra += [("BACKGROUND", (1, i), (1, i), color), ("VALIGN", (1, i), (1, i), "MIDDLE")]
        el.append(self._table(["Check", "Status", "Detail"], rows, [0.27, 0.11, 0.62], extra=extra))
        return el

    def _dns(self):
        dns = self.data.get("dns", {})
        el  = self._section("DNS Enumeration")
        el.append(Paragraph(
            "DNS enumeration is a foundational phase of any security assessment. By querying all publicly "
            "available DNS record types, the assessor builds a comprehensive map of the target's internet-facing "
            "infrastructure. Address records (A and AAAA) reveal the IP addresses hosting the domain. Mail "
            "exchanger records (MX) identify email infrastructure, which is a common vector for phishing and "
            "spoofing attacks. Name server records (NS) indicate the authoritative DNS providers, and any "
            "misconfiguration at this level can result in full domain hijacking.",
            self.s_para))
        el.append(Spacer(1, 0.08 * cm))
        el.append(Paragraph(
            "Subdomain enumeration was performed using a curated security wordlist combined with passive "
            "certificate transparency log queries via crt.sh. Certificate transparency logs record every "
            "TLS certificate issued for a domain, making them a highly reliable source of subdomain "
            "intelligence without generating any active traffic to the target. Each discovered subdomain "
            "represents an additional attack surface that must be independently assessed for vulnerabilities.",
            self.s_para))
        el.append(Spacer(1, 0.08 * cm))
        el.append(Paragraph(
            "Email security records (SPF, DMARC, and DKIM) were analysed to determine whether the domain "
            "is susceptible to email spoofing. A missing or permissive SPF record allows any server to send "
            "email on behalf of the domain. Without a DMARC policy set to quarantine or reject, spoofed "
            "emails will be delivered to recipients, enabling highly convincing phishing campaigns that "
            "impersonate the target organisation. DNS zone transfer was also attempted against all "
            "nameservers; a successful transfer would expose the complete internal DNS map of the organisation.",
            self.s_para))
        el.append(Spacer(1, 0.2 * cm))
        el.append(self._kv([
            ["IP Address",   dns.get("IP"), None, True],
            ["A Records",    self._join(dns.get("A")), None, True],
            ["AAAA Records", self._join(dns.get("AAAA")), None, True],
            ["NS Records",   self._join(dns.get("NS")), None, True],
            ["MX Records",   self._join(dns.get("MX")), None, True],
            ["SOA",          self._join(dns.get("SOA")), None, True],
            ["CAA",          self._join(dns.get("CAA")), None, True],
            ["CNAME",        self._join(dns.get("CNAME")), None, True],
            ["TXT Records",  f"{len(dns.get('TXT', []) or [])} records found"],
        ]))
        subs = dns.get("subdomains", []) or []
        if subs:
            el += self._h2(f"Subdomains ({len(subs)}) — wordlist + crt.sh")
            rows = [[s.get("subdomain", ""), s.get("ip", ""), s.get("source", "wordlist")] for s in subs]
            el.append(self._table(["Subdomain", "IP", "Source"], rows, [0.5, 0.3, 0.2], mono=(0, 1)))

        es = dns.get("email_security", {}) or {}
        el += self._h2("Email Security — SPF / DMARC / DKIM")
        el.append(self._kv([
            ["SPF Record",     str(es.get("spf", "Not found"))[:160], None, True],
            ["DMARC Record",   str(es.get("dmarc", "Not found"))[:160], None, True],
            ["DKIM Selectors", self._join(d.get("selector") for d in es.get("dkim_selectors", []) or [])],
            ["Email Spoofable", *self._flag(es.get("email_spoofable"), "YES — High Risk", "No")],
        ]))
        bullets = [Paragraph("• " + esc(i), self.s_issue)
                   for i in (es.get("spf_issues") or []) + (es.get("dmarc_issues") or [])]
        if bullets:
            el.append(KeepTogether([Spacer(1, 0.15 * cm)] + bullets))

        zt = dns.get("zone_transfer", {}) or {}
        el += self._h2("DNS Zone Transfer Attempt")
        el.append(self._kv([
            ["Attempted",  f"{zt.get('attempted', 0)} nameservers"],
            ["Vulnerable", *self._flag(zt.get("vulnerable"), "YES — CRITICAL", "No — Secured")],
        ]))
        return el

    def _whois(self):
        w  = self.data.get("whois", {}) or {}
        el = self._section("WHOIS Information")
        el.append(Paragraph(
            "WHOIS registration data provides publicly available metadata about the domain's ownership and "
            "administrative history. This information is routinely used during the reconnaissance phase of "
            "a penetration test to identify the registrar, registration and expiry dates, registrant "
            "organisation, and DNSSEC configuration status.",
            self.s_para))
        el.append(Spacer(1, 0.08 * cm))
        el.append(Paragraph(
            "Domain expiry dates are of particular interest from a security perspective. A domain that is "
            "approaching its expiry date is at risk of being allowed to lapse, after which an attacker "
            "could register it and intercept email, impersonate the organisation, or conduct credential "
            "harvesting attacks against users who trust the domain. Organisations should ensure that "
            "domain renewals are automated and that registrar account credentials are protected with "
            "multi-factor authentication to prevent unauthorised transfer or modification.",
            self.s_para))
        el.append(Spacer(1, 0.2 * cm))
        rows = [[k.replace("_", " ").title(), v] for k, v in w.items() if k != "error" and v]
        el.append(self._kv(rows) if rows else Paragraph("No WHOIS data available.", self.s_small))
        return el

    def _ssl(self):
        s  = self.data.get("ssl", {}) or {}
        el = self._section("SSL / TLS Certificate Analysis")
        el.append(Paragraph(
            "Transport Layer Security (TLS) is the cryptographic protocol that protects data in transit "
            "between the client browser and the web server. A valid, properly configured TLS certificate "
            "issued by a trusted Certificate Authority (CA) is a baseline security requirement for any "
            "internet-facing service. This section evaluates the certificate's validity period, issuer "
            "chain, Subject Alternative Names (SANs), and the negotiated cipher suites and protocol versions.",
            self.s_para))
        el.append(Spacer(1, 0.08 * cm))
        el.append(Paragraph(
            "Legacy protocol versions TLS 1.0 and TLS 1.1 are formally deprecated by RFC 8996 and are "
            "vulnerable to known downgrade attacks including POODLE and BEAST. These versions must be "
            "disabled on all production servers. Only TLS 1.2 and TLS 1.3 should be supported, with "
            "TLS 1.3 preferred due to its improved handshake performance and elimination of legacy "
            "cipher suites. Weak cipher suites such as RC4, DES, 3DES, and export-grade ciphers must "
            "be removed in favour of AEAD suites (AES-256-GCM, ChaCha20-Poly1305).",
            self.s_para))
        el.append(Spacer(1, 0.08 * cm))
        el.append(Paragraph(
            "Certificate expiry monitoring is critical. An expired certificate causes browser warnings "
            "that erode user trust and may break automated integrations. Organisations should implement "
            "automated certificate renewal using ACME-compatible tools such as Let's Encrypt Certbot or "
            "AWS Certificate Manager, and configure alerting for certificates expiring within 30 days.",
            self.s_para))
        el.append(Spacer(1, 0.2 * cm))
        el.append(self._kv([
            ["Has SSL",        *self._flag(not s.get("has_ssl"), "No", "Yes")],
            ["Subject",        s.get("subject")],
            ["Issuer",         s.get("issuer")],
            ["Issued On",      s.get("issued_on")],
            ["Expires On",     s.get("expires_on")],
            ["Days Remaining", s.get("days_remaining")],
            ["Is Expired",     *self._flag(s.get("is_expired"), "YES — CRITICAL", "No")],
            ["Cipher Suite",   s.get("cipher_suite"), None, True],
            ["Weak Cipher",    *self._flag(s.get("weak_cipher"), "YES — Vulnerable", "No")],
            ["Supported TLS",  self._join(s.get("supported_tls"), "N/A")],
            ["Old TLS Enabled", *self._flag(s.get("old_tls_enabled"), "YES — Downgrade Risk", "No")],
            ["TLS Risk Level", s.get("tls_risk")],
            ["SAN Domains",    self._join(s.get("san_domains")), None, True],
        ]))
        return el

    def _ports(self):
        ports  = self.data.get("ports", {}) or {}
        open_p = ports.get("open_ports", []) or []
        el = self._section("Port Scan Results")
        el.append(Paragraph(
            "Network port scanning identifies TCP services listening on the target host. Each open port "
            "represents a potential entry point for an attacker and must be justified by a legitimate "
            "business requirement. The principle of least exposure dictates that only services required "
            "for the application's intended function should be accessible from the public internet; all "
            "other ports should be blocked at the network perimeter firewall.",
            self.s_para))
        el.append(Spacer(1, 0.08 * cm))
        el.append(Paragraph(
            "Administrative and database services are of particular concern when exposed publicly. "
            "Remote Desktop Protocol (RDP, port 3389) is a frequent target for brute-force and "
            "credential-stuffing attacks. Database ports such as MySQL (3306), PostgreSQL (5432), "
            "Microsoft SQL Server (1433), MongoDB (27017), and Redis (6379) should never be directly "
            "accessible from the internet, as they are routinely scanned by automated attack tools. "
            "Legacy protocols including FTP (21) and Telnet (23) transmit credentials in plaintext "
            "and must be replaced with their encrypted equivalents (SFTP, SSH).",
            self.s_para))
        el.append(Spacer(1, 0.08 * cm))
        el.append(Paragraph(
            "Service version information disclosed in banner responses enables targeted exploitation "
            "by allowing attackers to identify known CVEs for the specific software version in use. "
            "Server banners should be suppressed or genericised in production environments to reduce "
            "the intelligence available to an attacker during the reconnaissance phase.",
            self.s_para))
        el.append(Spacer(1, 0.2 * cm))
        el.append(self._kv([["Target IP", ports.get("ip"), None, True]]))
        if open_p:
            el.append(Spacer(1, 0.25 * cm))
            rows = [[p.get("port", ""), p.get("protocol", ""), p.get("service", ""),
                     p.get("product", "—"), p.get("version", "—")] for p in open_p]
            el.append(self._table(["Port", "Protocol", "Service", "Product", "Version"], rows,
                                  [0.1, 0.13, 0.17, 0.3, 0.3], mono=(0,)))
        else:
            el.append(Spacer(1, 0.2 * cm))
            el.append(Paragraph("No open ports found.", self.s_small))
        return el

    def _tech(self):
        tech = self.data.get("tech", {}) or {}
        meta = tech.get("meta_info", {}) or {}
        srv  = tech.get("server", {}) or {}
        el   = self._section("Technology Fingerprinting")
        el.append(Paragraph(
            "Technology fingerprinting identifies the software components that constitute the target "
            "application's stack, including the web server, content management system (CMS), JavaScript "
            "libraries, and backend frameworks. This intelligence is critical because each identified "
            "component may carry known vulnerabilities documented in the National Vulnerability Database "
            "(NVD) and exploitable via publicly available proof-of-concept code.",
            self.s_para))
        el.append(Spacer(1, 0.08 * cm))
        el.append(Paragraph(
            "The use of outdated or unpatched third-party components is classified as OWASP Top 10 "
            "category A06:2021 — Vulnerable and Outdated Components, and is one of the most prevalent "
            "root causes of successful web application breaches. Version information disclosed in HTTP "
            "response headers (Server, X-Powered-By, X-Generator) should be suppressed in production "
            "to reduce the attack surface available during reconnaissance.",
            self.s_para))
        el.append(Spacer(1, 0.08 * cm))
        el.append(Paragraph(
            "HTTP security headers form a critical layer of defence-in-depth for web applications. "
            "Headers such as Content-Security-Policy (CSP) mitigate cross-site scripting (XSS) attacks "
            "by restricting the sources from which scripts may be loaded. Strict-Transport-Security "
            "(HSTS) enforces HTTPS connections and prevents SSL stripping attacks. X-Frame-Options and "
            "the CSP frame-ancestors directive prevent clickjacking. X-Content-Type-Options prevents "
            "MIME-type sniffing attacks. Each missing header represents a measurable increase in the "
            "application's attack surface.",
            self.s_para))
        el.append(Spacer(1, 0.2 * cm))
        el.append(self._kv([
            ["Page Title",       meta.get("title")],
            ["Generator",        meta.get("generator")],
            ["Server",           srv.get("server")],
            ["Powered By",       srv.get("powered_by")],
            ["CMS / Frameworks", self._join(tech.get("cms_detected"))],
            ["Final URL",        tech.get("final_url"), None, True],
        ]))
        observed = tech.get("observed_signals", {}) or {}
        collection = tech.get("collection", {}) or {}
        login = observed.get("login_page_marker", {}) or {}
        default_page = observed.get("default_page_marker", {}) or {}
        api_surface = observed.get("api_surface_marker", {}) or {}
        el += self._h2("Evidence-backed Homepage Signals")
        el.append(self._kv([
            ["Login marker", "Observed: " + self._join(login.get("evidence")) if login.get("value") else "Not observed"],
            ["Default-page marker", "Observed: " + self._join(default_page.get("evidence")) if default_page.get("value") else "Not observed"],
            ["API-like paths", str(api_surface.get("count", 0)) + (": " + self._join(api_surface.get("evidence")) if api_surface.get("evidence") else "")],
            ["Homepage sample", f"{collection.get('response_bytes_observed', 0)} bytes; {collection.get('duration_ms', 'N/A')} ms"],
            ["Redirect hops", collection.get("redirect_hops", "N/A")],
            ["Collection checked (UTC)", collection.get("checked_at_utc", "N/A")],
        ]))
        el.append(Paragraph("These are homepage observations for prioritization, not confirmed vulnerabilities.", self.s_small))

        # Expanded Phase 2 recon inputs; uses the report's existing key/value table style.
        headers = {str(k).lower(): v for k, v in (tech.get("response_headers", {}) or {}).items()}
        cookie_stats = collection.get("cookie_security", {}) or {}
        content_info = tech.get("content_type", {}) or {}
        ports = self.data.get("ports", {}) or {}
        el += self._h2("Expanded Recon Feature Snapshot")
        feature_rows = [
            ["HTTP status", tech.get("status_code", "N/A")],
            ["Network error", "Yes" if tech.get("error") else "No"],
            ["Response bytes sampled", collection.get("response_bytes_observed", "N/A")],
            ["Redirect hops", collection.get("redirect_hops", "N/A")],
            ["Server / Powered-By headers", f"{'Present' if headers.get('server') else 'Absent'} / {'Present' if headers.get('x-powered-by') else 'Absent'}"],
            ["HTML response", "Yes" if "html" in str(content_info.get("content_type", "")).lower() else "No / unknown"],
            ["Login / password-field marker", f"{'Yes' if login.get('value') else 'No'} / {'Yes' if 'password_input' in (login.get('evidence', []) or []) else 'No'}"],
            ["Default-page marker", "Yes" if default_page.get("value") else "No"],
            ["API-path marker count", api_surface.get("count", 0)],
            ["Cookie flags (Secure / HttpOnly / SameSite)", f"{cookie_stats.get('secure', 0)} / {cookie_stats.get('httponly', 0)} / {cookie_stats.get('samesite', 0)} of {cookie_stats.get('count', 0)}"],
            ["Security headers present", self._join([name for name in ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy", "cross-origin-opener-policy", "cross-origin-resource-policy", "cross-origin-embedder-policy") if name in headers])],
            ["Exposed-path candidates", len(tech.get("exposed_paths", []) or [])],
            ["Port scan completed", "Yes" if ports.get("scan_completed") else "No"],
        ]
        el.append(self._kv(feature_rows))
        el.append(Paragraph("Cookie attribute totals are reported without storing cookie values. These observations are model inputs and require human interpretation.", self.s_small))
        js = tech.get("js_libraries", {}) or {}
        if js:
            el += self._h2("JavaScript Libraries")
            el.append(self._kv([[lib, f"v{ver}"] for lib, ver in js.items()]))

        sec     = tech.get("security_headers", {}) or {}
        missing = sec.get("missing", []) or []
        present = sec.get("present", []) or []
        mwr     = sec.get("missing_with_risk", []) or []
        el += self._h2(f"Security Headers — Score: {self._s(sec.get('score'))}")
        if present:
            el.append(self._kv([["Present", self._join(present), "ok"]]))
        if mwr:
            el.append(Spacer(1, 0.2 * cm))
            el.append(Paragraph(
                "The following HTTP security headers are absent from the server response. Missing headers increase "
                "the attack surface by allowing clickjacking, MIME-sniffing, cross-site scripting, and other "
                "client-side attacks. Each header should be added to the web server or application configuration.",
                self.s_para))
            dark = ParagraphStyle("hdr_dark", parent=self.s_tdm, textColor=INK)
            rows = [[Paragraph(esc(h.get("header", "")), dark), h.get("risk", "")] for h in mwr]
            el.append(self._table([f"Missing header ({len(missing)})", "Risk"], rows, [0.4, 0.6],
                                  extra=[("ROWBACKGROUNDS", (0, 1), (-1, -1), [GRAY1, WHITE])]))
        paths = tech.get("exposed_paths", []) or []
        if paths:
            el += self._h2(f"Sensitive-path Review Candidates ({len(paths)})")
            el.append(Paragraph("HEAD-only response signals; these candidates require manual review and are not confirmed exposures.", self.s_small))
            rows = [[p.get("path", ""), p.get("status", ""), "Review candidate"] for p in paths]
            el.append(self._table(["Path", "Status", "Assessment"], rows, [0.55, 0.15, 0.3], mono=(0,)))
        return el

    def _scan_provenance(self):
        meta = self.data.get("meta", {}) or {}
        modules = meta.get("module_observability", {}) or {}
        el = self._section("Scan Provenance and Module Status")
        el.append(self._kv([
            ["Scan ID", meta.get("scan_id")],
            ["Recon schema / tool version", f"{meta.get('recon_schema_version', 'N/A')} / {meta.get('tool_version', 'N/A')}"],
            ["Started (UTC)", meta.get("scan_started_at_utc")],
            ["Completed (UTC)", meta.get("scan_completed_at_utc", meta.get("scan_time_utc"))],
            ["Duration", f"{meta.get('duration_ms', 'N/A')} ms"],
            ["Authorization acknowledgement", "Operator confirmed" if meta.get("authorization_acknowledged") else "Not recorded"],
            ["Modules with data", " · ".join(f"{name}: {'available' if ok else 'unavailable'}" for name, ok in modules.items()) or "Status not recorded"],
        ]))
        el.append(Paragraph("Authorization acknowledgement is an operator assertion, not independent proof of permission.", self.s_small))
        return el

    def _advanced(self):
        adv = self.data.get("advanced", {}) or {}
        el  = self._section("Advanced Reconnaissance")
        el.append(Paragraph(
            "Advanced reconnaissance extends the assessment beyond passive DNS and port enumeration to "
            "gather actionable intelligence about the target's hosting infrastructure, network topology, "
            "and application-layer security controls. This phase is designed to identify misconfigurations "
            "and weaknesses that are not detectable through basic scanning alone.",
            self.s_para))
        el.append(Spacer(1, 0.08 * cm))
        el.append(Paragraph(
            "IP intelligence and ASN analysis reveals the hosting provider, geographic location, and "
            "network ownership of the target. Reverse IP lookup identifies other domains co-hosted on "
            "the same server, which may share vulnerabilities or provide a pivot point if one of the "
            "co-hosted applications is compromised. Service banner grabbing captures version strings "
            "from open ports, enabling targeted CVE research.",
            self.s_para))
        el.append(Spacer(1, 0.08 * cm))
        el.append(Paragraph(
            "Web Application Firewall (WAF) detection determines whether a protective layer exists "
            "between the internet and the application. The absence of a WAF means that malicious "
            "requests reach the application directly, increasing the risk of successful injection, "
            "XSS, and automated scanning attacks. CORS misconfiguration can allow malicious websites "
            "to make authenticated cross-origin requests on behalf of a victim user, potentially "
            "leading to account takeover or data exfiltration.",
            self.s_para))
        el.append(Spacer(1, 0.08 * cm))
        el.append(Paragraph(
            "Clickjacking vulnerabilities arise when a page can be embedded in an iframe on an "
            "attacker-controlled site, tricking users into performing unintended actions. Open redirect "
            "vulnerabilities allow attackers to craft URLs that appear to originate from the trusted "
            "domain but redirect victims to malicious sites, facilitating phishing and credential "
            "harvesting. Cookie security attributes (Secure, HttpOnly, SameSite) protect session tokens "
            "from interception and cross-site request forgery (CSRF) attacks.",
            self.s_para))
        el.append(Spacer(1, 0.2 * cm))

        intel = adv.get("ip_intel", {}) or {}
        if intel:
            el += self._h2("IP Intelligence — ASN / Hosting")
            el.append(self._kv([
                ["IP",        intel.get("ip"), None, True],
                ["Hostname",  intel.get("hostname"), None, True],
                ["ASN",       intel.get("asn")],
                ["ISP / Org", intel.get("isp") or intel.get("org")],
                ["City",      intel.get("city")],
                ["Country",   intel.get("country")],
                ["Timezone",  intel.get("timezone")],
            ]))
        rev = adv.get("reverse_ip", []) or []
        if rev:
            el += self._h2(f"Co-hosted Domains ({len(rev)})")
            el.append(Paragraph(esc(", ".join(rev)), self.s_body))
        banners = adv.get("banners", []) or []
        if banners:
            el += self._h2(f"Service Banner Grabbing ({len(banners)})")
            rows = [[b.get("port", ""), str(b.get("banner", ""))[:160]] for b in banners]
            el.append(self._table(["Port", "Banner"], rows, [0.12, 0.88], mono=(0, 1)))

        waf = adv.get("waf", {}) or {}
        el += self._h2("WAF Detection")
        el.append(self._kv([[
            "WAF Detected",
            "Yes — " + self._join(waf.get("waf_names")) if waf.get("waf_detected") else "No WAF detected",
            "ok" if waf.get("waf_detected") else "warn"]]))

        methods   = adv.get("http_methods", {}) or {}
        dangerous = methods.get("dangerous_methods", []) or []
        el += self._h2("HTTP Methods")
        el.append(self._kv([
            ["Allowed Methods",   self._join(methods.get("allowed_methods"), "N/A")],
            ["Dangerous Methods", self._join(dangerous), "bad" if dangerous else "ok"],
            ["Risk",              methods.get("risk")],
        ]))

        cors = adv.get("cors", {}) or {}
        el += self._h2("CORS Configuration")
        el.append(self._kv([
            ["CORS Enabled",  "Yes" if cors.get("cors_enabled") else "No"],
            ["Misconfigured", *self._flag(cors.get("misconfigured"),
                                          "YES — " + self._s(cors.get("details"), ""), "No")],
            ["ACAO Header",   cors.get("acao_header"), None, True],
        ]))

        cj, orr = adv.get("clickjacking", {}) or {}, adv.get("open_redirect", {}) or {}
        el += self._h2("Clickjacking & Open Redirect")
        el.append(self._kv([
            ["Clickjacking", *self._flag(cj.get("vulnerable"),
                                         "VULNERABLE — " + self._s(cj.get("details"), ""),
                                         "Protected — " + self._s(cj.get("details"), ""))],
            ["Open Redirect", *self._flag(orr.get("vulnerable"), "VULNERABLE", "Not detected")],
        ]))

        ck = adv.get("cookie_analysis", {}) or {}
        el += self._h2(f"Cookie Security ({ck.get('total', 0)} cookies, {ck.get('issue_count', 0)} issues)")
        if ck.get("issues"):
            el.append(KeepTogether([Paragraph("• " + esc(i), self.s_issue) for i in ck["issues"]]))
        else:
            el.append(Paragraph("No cookie security issues.", self.s_body))

        rd = adv.get("redirects", {}) or {}
        el += self._h2("HTTP Redirect Chain")
        el.append(self._kv([
            ["HTTP to HTTPS", *self._flag(not rd.get("http_to_https"), "No — Missing redirect", "Yes", "warn")],
            ["Total Hops",    rd.get("hops", 0)],
            ["Final URL",     rd.get("final_url"), None, True],
        ]))

        emails = adv.get("harvested_emails", []) or []
        if emails:
            el += self._h2(f"Harvested Email Addresses ({len(emails)})")
            el.append(Paragraph(esc(", ".join(emails)), self.s_body))
        return el

    def _legal(self):
        el = self._section("Legal Notice")
        el.append(Paragraph(
            "This report was produced exclusively by the AIRECON AI Cybersecurity Intelligence System "
            "and is classified as CONFIDENTIAL. It is intended solely for the use of the authorised "
            "recipient and the organisation that commissioned this assessment. The contents of this "
            "report must not be reproduced, distributed, or disclosed to any third party without the "
            "prior written consent of the commissioning organisation.",
            self.s_para))
        el.append(Spacer(1, 0.08 * cm))
        el.append(Paragraph(
            "All reconnaissance, scanning, and analysis activities documented in this report were "
            "conducted under explicit written authorisation from the owner or designated representative "
            "of the target system. The scope of this engagement was limited to the domain and "
            "infrastructure specified in the authorisation agreement. No exploitation of identified "
            "vulnerabilities was performed beyond what was explicitly authorised.",
            self.s_para))
        el.append(Spacer(1, 0.08 * cm))
        el.append(Paragraph(
            "Unauthorised use of the techniques, tools, methodologies, or findings described in this "
            "report against systems for which you do not hold explicit written permission constitutes "
            "a criminal offence under the Computer Fraud and Abuse Act (CFAA, 18 U.S.C. § 1030), the "
            "Computer Misuse Act 1990 (CMA, United Kingdom), the Information Technology Act 2000 "
            "(India), and equivalent cybercrime legislation in most jurisdictions worldwide. "
            "Penalties may include significant fines and custodial sentences.",
            self.s_para))
        el.append(Spacer(1, 0.08 * cm))
        el.append(Paragraph(
            "The findings in this report reflect the security posture of the target at the specific "
            "point in time at which the assessment was conducted. The security landscape evolves "
            "continuously; new vulnerabilities are disclosed daily. This report should be treated as "
            "a point-in-time snapshot and does not constitute a guarantee that the target is free from "
            "vulnerabilities not identified herein. Regular reassessment is strongly recommended. "
            "The authors and operators of AIRECON accept no liability for any damages arising from "
            "the misuse of this report or the tools and techniques described herein.",
            self.s_para))
        el.append(Spacer(1, 0.3 * cm))
        el.append(self._kv([
            ["Classification", "CONFIDENTIAL"],
            ["Scope",          "Authorized penetration testing and security research only"],
            ["Legal",          "Unauthorized use is illegal under applicable cybercrime laws"],
            ["Generated By",   f"{AI_NAME} AI Cybersecurity Intelligence System v{VERSION}"],
        ]))
        return el

    # ══════════════════════════════════════════════════════════════
    #  Page chrome (cover band, running header, footer)
    # ══════════════════════════════════════════════════════════════
    def _chrome(self, c, page, total):
        c.saveState()
        if page == 1:
            self._draw_cover(c)
        else:
            c.setFont("Helvetica", 7.5)
            c.setFillColor(GRAY3)
            c.drawString(MX, PH - 1.0 * cm, f"{AI_NAME}  ·  Penetration Test Report")
            c.drawRightString(PW - MX, PH - 1.0 * cm, self.domain)
            c.setStrokeColor(GRAY2)
            c.setLineWidth(0.5)
            c.line(MX, PH - 1.25 * cm, PW - MX, PH - 1.25 * cm)

        c.setStrokeColor(GRAY2)
        c.setLineWidth(0.5)
        c.line(MX, 1.4 * cm, PW - MX, 1.4 * cm)
        c.setFont("Helvetica", 7.5)
        c.setFillColor(GRAY3)
        c.drawString(MX, 0.9 * cm, f"{AI_NAME} v{VERSION}  ·  CONFIDENTIAL — Authorized Testing Only")
        c.setFillColor(INK)
        c.drawRightString(PW - MX, 0.9 * cm, f"Page {page} of {total}")
        c.restoreState()

    def _draw_cover(self, c):
        meta = self.data.get("meta", {}) or {}
        c.setFillColor(INK)
        c.rect(0, PH - COVER_H, PW, COVER_H, fill=1, stroke=0)
        c.setFillColor(INK)
        c.rect(0, PH - COVER_H - 0.15 * cm, PW, 0.15 * cm, fill=1, stroke=0)

        # left block
        c.setFont("Helvetica-Bold", 7.5)
        c.setFillColor(GRAY4)
        c.drawString(MX, PH - 1.6 * cm, f"PENETRATION TEST REPORT  ·  v{VERSION}")
        c.setFillColor(WHITE)
        c.setFont("Helvetica-Bold", 28)
        c.drawString(MX, PH - 2.75 * cm, str(AI_NAME))
        c.setFont("Helvetica", 10)
        c.setFillColor(GRAY4)
        c.drawString(MX, PH - 3.45 * cm, "AI Cybersecurity Intelligence System")

        # right block
        x = PW - MX
        c.setFont("Helvetica-Bold", 7.5)
        c.setFillColor(GRAY4)
        c.drawRightString(x, PH - 1.6 * cm, "TARGET")
        size = 17
        while stringWidth(self.domain, "Helvetica-Bold", size) > 8 * cm and size > 9:
            size -= 1
        c.setFont("Helvetica-Bold", size)
        c.setFillColor(WHITE)
        c.drawRightString(x, PH - 2.4 * cm, self.domain)
        c.setFont("Helvetica", 8.5)
        c.setFillColor(GRAY4)
        c.drawRightString(x, PH - 3.0 * cm, f"Scan date  {meta.get('scan_time', '')}")
        pill_w, pill_h = 2.5 * cm, 0.55 * cm
        c.setFillColor(INK)
        c.roundRect(x - pill_w, PH - 4.0 * cm, pill_w, pill_h, 2, fill=1, stroke=0)
        c.setFillColor(WHITE)
        c.setFont("Helvetica-Bold", 7)
        c.drawCentredString(x - pill_w / 2, PH - 4.0 * cm + 0.19 * cm, "CONFIDENTIAL")

    # ══════════════════════════════════════════════════════════════
    #  Generate
    # ══════════════════════════════════════════════════════════════
    def generate(self):
        os.makedirs(REPORTS_DIR, exist_ok=True)
        ts       = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe     = re.sub(r"[^A-Za-z0-9._-]", "_", str(self.domain))
        filepath = os.path.join(REPORTS_DIR, f"{safe}_report_{ts}.pdf")

        self._n = 0
        self.checks, self.findings = self._analyze()

        doc = BaseDocTemplate(
            filepath, pagesize=A4,
            leftMargin=MX, rightMargin=MX, topMargin=1.9 * cm, bottomMargin=BM,
            title=f"Penetration Test Report — {self.domain}", author=str(AI_NAME),
        )
        first_top = COVER_H + 0.15 * cm + 0.8 * cm
        pad = dict(leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
        doc.addPageTemplates([
            PageTemplate("first", frames=[Frame(MX, BM, W, PH - BM - first_top, id="f1", **pad)]),
            PageTemplate("later", frames=[Frame(MX, BM, W, PH - BM - 1.9 * cm, id="f2", **pad)]),
        ])

        story = [NextPageTemplate("later")]
        gap = Spacer(1, 0.7 * cm)
        story += self._summary()
        story.append(PageBreak())
        for build in (self._scan_provenance, self._dns, self._whois, self._ssl, self._ports,
                      self._tech, self._advanced, self._legal):
            story += build()
            story.append(gap)

        doc.build(story, canvasmaker=lambda *a, **k: NumberedCanvas(*a, report=self, **k))
        logger.info(f"[PDF] Report generated: {filepath}")
        return filepath
