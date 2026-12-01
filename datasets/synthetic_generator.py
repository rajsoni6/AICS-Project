import pandas as pd
import numpy as np
import os
from config.logger import logger
from config.config import DATASETS_DIR, RANDOM_STATE

OWASP_LABELS = [
    "A01_Broken_Access_Control",
    "A02_Cryptographic_Failures",
    "A03_Injection",
    "A04_Insecure_Design",
    "A05_Security_Misconfiguration",
    "A06_Vulnerable_Components",
    "A07_Auth_Failures",
    "A08_Integrity_Failures",
    "A09_Logging_Failures",
    "A10_SSRF",
]

# Rules: port/tech combos that raise probability of each attack
RULES = {
    "A01_Broken_Access_Control"    : {"port_80": 1, "port_443": 1, "has_login_page": 1, "no_https": 0},
    "A02_Cryptographic_Failures"   : {"no_https": 1, "ssl_expired": 1, "weak_cipher": 1, "port_443": 0},
    "A03_Injection"                : {"port_80": 1, "port_3306": 1, "has_login_page": 1, "cms_wordpress": 1},
    "A04_Insecure_Design"          : {"port_80": 1, "missing_headers": 1},
    "A05_Security_Misconfiguration": {"port_8080": 1, "port_21": 1, "port_23": 1, "missing_headers": 1, "default_page": 1},
    "A06_Vulnerable_Components"    : {"cms_wordpress": 1, "cms_joomla": 1, "cms_drupal": 1, "old_apache": 1, "old_nginx": 1},
    "A07_Auth_Failures"            : {"port_22": 1, "port_3389": 1, "has_login_page": 1, "port_21": 1},
    "A08_Integrity_Failures"       : {"port_80": 1, "cms_wordpress": 1, "missing_headers": 1},
    "A09_Logging_Failures"         : {"missing_headers": 1, "port_80": 1},
    "A10_SSRF"                     : {"port_80": 1, "port_443": 1, "port_8080": 1, "api_endpoint": 1},
}

FEATURES = [
    "port_21","port_22","port_23","port_25","port_53","port_80","port_110","port_143","port_443","port_445","port_3306","port_3389","port_8080","port_8443","port_135","port_139","port_1433","port_5432","port_5900","port_6379","port_9200","port_11211","port_27017",
    "no_https","ssl_expired","weak_cipher","ssl_days_low","missing_headers","has_login_page","default_page","api_endpoint","cms_wordpress","cms_joomla","cms_drupal","cms_other","old_apache","old_nginx","subdomains_count","open_ports_count","cvss_score",
    "tls_validated","tls_validation_failed","network_error","http_status","response_bytes_sampled","redirect_hops","server_header_present","powered_by_header_present","content_type_html","login_marker","password_input_marker","default_page_marker","api_path_marker_count","cookie_count","cookies_secure_count","cookies_httponly_count","cookies_samesite_count",
    "header_hsts","header_csp","header_frame_options","header_nosniff","header_referrer_policy","header_permissions_policy","header_coop","header_corp","header_coep","exposed_path_candidate_count","port_scan_completed"
]


def generate_synthetic(n_samples=3000):
    np.random.seed(RANDOM_STATE)
    os.makedirs(DATASETS_DIR, exist_ok=True)
    out_path = os.path.join(DATASETS_DIR, "synthetic_dataset.csv")

    rows   = []
    labels = []

    for _ in range(n_samples):
        row = {f: int(np.random.random() > 0.7) for f in FEATURES}
        row["subdomains_count"] = np.random.randint(0, 30)
        row["open_ports_count"] = np.random.randint(0, 10)
        row["cvss_score"]       = round(np.random.uniform(0, 10), 1)

        # Score each label based on rules
        scores = {}
        for label, rule in RULES.items():
            score = sum(row.get(feat, 0) * weight for feat, weight in rule.items())
            scores[label] = score + np.random.uniform(0, 0.5)

        label = max(scores, key=scores.get)
        rows.append(row)
        labels.append(label)

    df = pd.DataFrame(rows)
    df["owasp_label"] = labels
    df.to_csv(out_path, index=False)
    logger.info(f"[SYNTHETIC] Generated {len(df)} samples -> {out_path}")
    return out_path


def recon_to_features(recon_data: dict) -> dict:
    """Map recon output to the full final_dataset.csv model schema; emit counts only, never cookie values."""
    dns = recon_data.get("dns", {}) or {}; ssl = recon_data.get("ssl", {}) or {}
    ports = recon_data.get("ports", {}) or {}; tech = recon_data.get("tech", {}) or {}
    open_ports=[]
    for item in ports.get("open_ports",[]) or []:
        try: open_ports.append(int(item.get("port")))
        except (AttributeError,TypeError,ValueError): pass
    techinfo=tech.get("server",{}) or {}; observed=tech.get("observed_signals",{}) or {}
    login=observed.get("login_page_marker",{}) or {}; default=observed.get("default_page_marker",{}) or {}; api=observed.get("api_surface_marker",{}) or {}
    headers={str(k).lower():v for k,v in (tech.get("response_headers",{}) or {}).items()}
    header_map={"header_hsts":"strict-transport-security","header_csp":"content-security-policy","header_frame_options":"x-frame-options","header_nosniff":"x-content-type-options","header_referrer_policy":"referrer-policy","header_permissions_policy":"permissions-policy","header_coop":"cross-origin-opener-policy","header_corp":"cross-origin-resource-policy","header_coep":"cross-origin-embedder-policy"}
    collection=tech.get("collection",{}) or {}; content=tech.get("content_type",{}) or {}; cms=[str(x).lower() for x in (tech.get("cms_detected",[]) or [])]
    server=str(techinfo.get("server", "") or "").lower(); powered=str(techinfo.get("powered_by", "") or "")
    cookies=collection.get("cookie_security",{}) or {}; path_candidates=tech.get("exposed_paths",[]) or []
    feats={f"port_{n}":int(n in open_ports) for n in [21,22,23,25,53,80,110,143,443,445,3306,3389,8080,8443,135,139,1433,5432,5900,6379,9200,11211,27017]}
    feats.update({"no_https":int(not ssl.get("has_ssl",False)),"ssl_expired":int(bool(ssl.get("is_expired",False))),"weak_cipher":int(bool(ssl.get("weak_cipher",False))),"ssl_days_low":int(ssl.get("days_remaining") is not None and ssl.get("days_remaining")<=30),"missing_headers":int(len((tech.get("security_headers",{}) or {}).get("missing",[]) or [])>3),"has_login_page":int(bool(login.get("value"))),"default_page":int(bool(default.get("value"))),"api_endpoint":int(bool(api.get("value"))),"cms_wordpress":int("wordpress" in cms),"cms_joomla":int("joomla" in cms),"cms_drupal":int("drupal" in cms),"cms_other":int(any(x in cms for x in ["magento","shopify","wix","squarespace"])),"old_apache":int("apache/2.2" in server or "apache/2.0" in server),"old_nginx":int("nginx/1.0" in server or "nginx/1.1" in server),"subdomains_count":len(dns.get("subdomains",[]) or []),"open_ports_count":len(open_ports),"cvss_score":0.0,"tls_validated":int(bool(ssl.get("has_ssl"))),"tls_validation_failed":int(not bool(ssl.get("has_ssl")) and bool(ssl.get("error"))),"network_error":int(bool(tech.get("error"))),"http_status":int(tech.get("status_code") or 0),"response_bytes_sampled":int(collection.get("response_bytes_observed") or 0),"redirect_hops":int(collection.get("redirect_hops") or 0),"server_header_present":int(bool(techinfo.get("server") and techinfo.get("server")!="Unknown")),"powered_by_header_present":int(bool(powered and powered!="Unknown")),"content_type_html":int("html" in str(content.get("content_type","")).lower()),"login_marker":int(bool(login.get("value"))),"password_input_marker":int("password_input" in (login.get("evidence",[]) or [])),"default_page_marker":int(bool(default.get("value"))),"api_path_marker_count":int(api.get("count") or len(tech.get("api_endpoints",[]) or [])),"cookie_count":int(cookies.get("count",0)),"cookies_secure_count":int(cookies.get("secure",0)),"cookies_httponly_count":int(cookies.get("httponly",0)),"cookies_samesite_count":int(cookies.get("samesite",0)),"exposed_path_candidate_count":len(path_candidates),"port_scan_completed":int(bool(ports.get("scan_completed")))} )
    feats.update({key:int(name in headers) for key,name in header_map.items()})
    return {name:feats.get(name,0) for name in FEATURES}
