# AIRECON Dataset Information

Generated: 2026-11-30T19:37:05+00:00

## Dataset
- File: `final_dataset.csv`
- Rows: 10000
- Feature columns: 68
- Label column: `owasp_label` (10 synthetic OWASP 2021-era categories)
- Source: locally generated synthetic data; no external websites were scanned and no real findings or labels were collected.
- Generator: `build_final_synthetic.py`; deterministic seed: 42.

## Important limitations
Feature values and labels are generated from heuristic rules and random sampling. This dataset is for pipeline/schema development only. A model trained on it learns the generator's patterns; its score is not evidence of real-world attack or vulnerability prediction accuracy. `cvss_score` is synthetic placeholder data, not a CVE lookup. Several collection features are simulated, not measured. Do not present this as real website data or verified ground truth.

## Sources and provenance

| Source | Used for this CSV? | Details |
|---|---|---|
| External websites / live scans | No | No website was contacted or scanned to generate these rows. |
| NIST NVD | No | CVEs/CVSS/CPE data were not imported into this synthetic CSV. `cvss_score` is a random placeholder. |
| CISA KEV | No | KEV records were not used as labels or features in this synthetic CSV. |
| OWASP Top 10 category names | Names only | The 10 label names are project categories based on the older OWASP Top 10 taxonomy. They are not ground-truth labels sourced from OWASP. |
| Local AIRECON schema and generator rules | Yes | Feature names follow the project's recon schema; values and labels are generated locally by the seeded rules/random sampling in `build_final_synthetic.py`. |

The adjacent `nvd_cves.json`, `processed_dataset.csv`, `cisa_kev.json`, and `phase2_cve_intelligence.csv` are separate files and are not inputs to this generator. `phase2_cve_intelligence.csv` is built by `phase2_public_intel.py` and has different provenance.

## Schema

```text
port_21,port_22,port_23,port_25,port_53,port_80,port_110,port_143,port_443,port_445,port_3306,port_3389,port_8080,port_8443,port_135,port_139,port_1433,port_5432,port_5900,port_6379,port_9200,port_11211,port_27017,no_https,ssl_expired,weak_cipher,ssl_days_low,missing_headers,has_login_page,default_page,api_endpoint,cms_wordpress,cms_joomla,cms_drupal,cms_other,old_apache,old_nginx,subdomains_count,open_ports_count,cvss_score,tls_validated,tls_validation_failed,network_error,http_status,response_bytes_sampled,redirect_hops,server_header_present,powered_by_header_present,content_type_html,login_marker,password_input_marker,default_page_marker,api_path_marker_count,cookie_count,cookies_secure_count,cookies_httponly_count,cookies_samesite_count,header_hsts,header_csp,header_frame_options,header_nosniff,header_referrer_policy,header_permissions_policy,header_coop,header_corp,header_coep,exposed_path_candidate_count,port_scan_completed,owasp_label
```

## Regenerate

```powershell
python datasets/build_final_synthetic.py --rows 10000 --seed 42
```
