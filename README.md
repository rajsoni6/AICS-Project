# AIRECON

## AI-Assisted Web Reconnaissance and OWASP Risk Prioritization System

AIRECON is a college project for authorized, low-impact web reconnaissance, OWASP-category risk prioritization, and security-learning guidance. It collects observable signals, ranks risk categories, and generates a PDF report. Predictions are review priorities, not proof that a vulnerability exists.

| Project detail | Value |
|---|---|
| Application | AIRECON |
| Type | Web security reconnaissance and risk-prioritization prototype |
| Backend | Python 3.12, Flask |
| Machine learning | Scikit-learn Random Forest + Logistic Regression soft-voting ensemble |
| Frontend | Flask templates, HTML, CSS, JavaScript |
| Data | 10,000 synthetic rows; 68 recon features; one OWASP category label |
| Demo | [Watch the project demo (MP4)](demo-video.mp4) |

---

## Contents

1. [What it does](#what-it-does)
2. [Project workflow](#project-workflow)
3. [Technology](#technology)
4. [Dataset](#dataset)
5. [Prediction model](#prediction-model)
6. [Setup and run](#setup-and-run-on-windows)
7. [Pages and outputs](#pages-and-outputs)
8. [Project structure](#project-structure)
9. [Responsible use and limitations](#responsible-use-and-limitations)

## What it does

AIRECON takes a domain or IP address that the operator is authorized to assess. Phase 1 gathers selected DNS, WHOIS, TLS, port, HTTP, technology, and web-configuration signals. Phase 2 converts those signals to the model schema and ranks all ten OWASP risk categories. Phase 3 provides category-specific learning and remediation guides. A PDF report summarizes reconnaissance observations.

| Phase | Main work | Output |
|---|---|---|
| 1. Reconnaissance | DNS/WHOIS, TLS, configured port checks, HTTP headers, technology markers, selected web signals | Recon result and PDF report |
| 2. Prediction | RF + Logistic Regression predicts OWASP category probabilities; risk score sorts the results | Ranked list of ten categories |
| 3. Pentest Guidance | Top-five ranked guide cards, “View all” list, category detail pages, lab-scoped testing and remediation | Human-readable learning guidance |

## Project workflow

```text
Authorized target
      -> Reconnaissance signals
      -> 68-feature vector
      -> Saved RF + Logistic Regression model
      -> Ranked OWASP categories
      -> Category guide and PDF report
```

## Technology

| Area | Libraries / tools |
|---|---|
| Web app | Flask, Flask-CORS, Jinja templates |
| Recon | Requests, dnspython, python-whois, python-nmap; socket fallback for configured ports |
| ML | scikit-learn, NumPy, pandas, joblib |
| PDF | ReportLab |
| UI | HTML, CSS, JavaScript |

## Dataset

| Property | Value |
|---|---|
| File | [`datasets/final_dataset.csv`](datasets/final_dataset.csv) |
| Rows | 10,000 |
| Features | 68 numeric recon-schema features |
| Target | `owasp_label` |
| Classes | Ten single-label OWASP Top 10-era categories |
| Provenance | Locally generated synthetic records; no real sites were scanned to create labels |
| Dataset notes | [`datasets/database.md`](datasets/database.md) |

Feature groups include port indicators, TLS and HTTP status, headers, cookie security-attribute counts, login/API/default-page markers, CMS/server markers, redirect and response observations, exposed-path candidate counts, and scan status. The `cvss_score` column is generated placeholder data, not a live CVE lookup.

### Important dataset limitation

These are synthetic records generated from heuristic patterns. The reported accuracy measures performance on a held-out split of this synthetic dataset; it is **not real-world website vulnerability or attack-prediction accuracy**. Labels are single-category examples, while a real asset can have several risks at once.

## Prediction model

| Component | Current configuration |
|---|---|
| Random Forest | 300 trees, maximum depth 15, class-balanced |
| Logistic Regression | Class-balanced; median imputation and standard scaling |
| Combination | Soft voting with equal estimator weights |
| Split used for displayed accuracy | Stratified 80/20 train/holdout split, random state 42 |
| Recorded holdout accuracy | 78.65% on the synthetic dataset |
| Saved model | `models/airecon_model.pkl` |
| Labels / metadata | `models/labels.pkl`, `models/model_meta.json` |

The app loads the saved model at startup; it does not retrain for every scan. The accuracy shown in the UI comes from model metadata and should be presented with the synthetic-data limitation above.

To retrain manually after changing the dataset or training code:

```powershell
python -m phase2_ml.trainer
```

## Setup and run on Windows

Open PowerShell in the project folder:

```powershell
cd C:\Users\priya\Downloads\AICS-PROJECT
```

Create and activate a virtual environment, then install the pinned Python dependencies:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Install the Nmap application separately if you want the Nmap scan path. The configured port scanner can use its socket fallback when Nmap is unavailable. Then start AIRECON:

```powershell
python main.py
```

The dashboard opens at [http://127.0.0.1:5000](http://127.0.0.1:5000). If PowerShell blocks virtual-environment activation, use the environment's Python directly:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

The repository includes the dataset and trained model artifacts. With those present, startup loads the saved model rather than training again. If you train a replacement while the dashboard is running, restart the app to load it.

## Pages and outputs

| Page / file | Purpose |
|---|---|
| `/` | Project home and scan entry |
| `/scan` | Start a scan after confirming authorization |
| `/recon` | Review collected reconnaissance results |
| `/prediction` | View model probability and risk-score ranking |
| `/pentest` | See five top-ranked guides, then expand to all categories |
| `/pentest/guide/<category>` | Read a category-specific guide, evidence notes, remediation, and references |
| `reports/` | Generated JSON reconnaissance records and PDF reports |
| `demo-video.mp4` | Project walkthrough video |

## Project structure

| Path | Contents |
|---|---|
| `main.py` | Startup checks and Flask app launch |
| `config/` | Paths, ports, model settings, logging configuration |
| `phase1_recon/` | DNS, WHOIS, TLS, port, technology and PDF report code |
| `phase2_ml/` | Model training and prediction code |
| `phase3_pentest/` | Guidance generation and category learning material |
| `dashboard/` | Flask routes, templates, styles and browser scripts |
| `datasets/` | Synthetic dataset, schema notes and local dataset utilities |
| `models/` | Saved model, label encoder, scaler placeholder and metadata |
| `reports/` | Generated scan JSON and PDF artifacts |
| `demo-video.mp4` | Recorded app demonstration |

## Responsible use and limitations

- Scan only assets you own or have explicit written permission to assess; honor the approved scope.
- Recon output and model predictions are observations and priorities, not verified findings.
- Phase 3 guides are for isolated labs or explicitly authorized testing. AIRECON does not execute attacks from the guide pages.
- Do not present the synthetic holdout score as accuracy on real websites.
- Review the generated report and evidence before making security decisions.

---

**Project title for academic submission:** *AIRECON — AI-Assisted Web Reconnaissance and OWASP Risk Prioritization System*.
