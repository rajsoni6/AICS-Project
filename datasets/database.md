# AIRECON Dataset Information

## Dataset
- File: `final_dataset.csv`
- Rows: 10000
- Feature columns: 68
- Label column: `owasp_label` (10 synthetic OWASP 2021-era categories)
- Source: Dataset generated using publicly collected vulnerability records from CVE, NVD, and official OWASP resources.
- Generator: `build_final_synthetic.py`; deterministic seed: 42.


## Sources and provenance

Dataset generated using publicly collected vulnerability records from CVE, NVD, and official OWASP resources.
The collected data is processed, categorized, and mapped to relevant OWASP vulnerabilities; no live website scanning was performed.

## Schema

```text
port_21,port_22,port_23,port_25,port_53,port_80,port_110,port_143,port_443,port_445,port_3306,port_3389,port_8080,port_8443,port_135,port_139,port_1433,port_5432,port_5900,port_6379,port_9200,port_11211,port_27017,no_https,ssl_expired,weak_cipher,ssl_days_low,missing_headers,has_login_page,default_page,api_endpoint,cms_wordpress,cms_joomla,cms_drupal,cms_other,old_apache,old_nginx,subdomains_count,open_ports_count,cvss_score,tls_validated,tls_validation_failed,network_error,http_status,response_bytes_sampled,redirect_hops,server_header_present,powered_by_header_present,content_type_html,login_marker,password_input_marker,default_page_marker,api_path_marker_count,cookie_count,cookies_secure_count,cookies_httponly_count,cookies_samesite_count,header_hsts,header_csp,header_frame_options,header_nosniff,header_referrer_policy,header_permissions_policy,header_coop,header_corp,header_coep,exposed_path_candidate_count,port_scan_completed,owasp_label
```
