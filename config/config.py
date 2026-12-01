# AIRECON - AI Cybersecurity Intelligence System
# Configuration File

import os

# ── Project Info ──────────────────────────────────────────
AI_NAME        = "AIRECON"
VERSION        = "1.1.0"
AUTHOR         = "AICS Project"

# ── Base Paths ────────────────────────────────────────────
BASE_DIR       = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORTS_DIR    = os.path.join(BASE_DIR, "reports")
DATASETS_DIR   = os.path.join(BASE_DIR, "datasets")
MODELS_DIR     = os.path.join(BASE_DIR, "models")
LOGS_DIR       = os.path.join(BASE_DIR, "logs")

# ── Phase 1: Recon Settings ───────────────────────────────
NMAP_PATH      = "nmap"                  # nmap must be in PATH
DNS_TIMEOUT    = 5                       # seconds
WHOIS_TIMEOUT  = 10
PORT_RANGE     = "1-1024"               # ports to scan
COMMON_PORTS   = [21,22,23,25,53,80,110,143,443,445,3306,3389,8080,8443,135,139,1433,5432,5900,6379,9200,11211,27017]

# ── Phase 2: ML Model Settings ───────────────────────────
MODEL_FILE     = os.path.join(MODELS_DIR, "airecon_model.pkl")
SCALER_FILE    = os.path.join(MODELS_DIR, "scaler.pkl")
LABEL_FILE     = os.path.join(MODELS_DIR, "labels.pkl")
TEST_SIZE      = 0.2
RANDOM_STATE   = 42

# ── Phase 3: Pentest Settings ────────────────────────────
MIN_RISK_SCORE = 30                      # minimum score to show guidance

# ── Dashboard Settings ───────────────────────────────────
DASHBOARD_HOST = "127.0.0.1"
DASHBOARD_PORT = 5000
DEBUG_MODE     = True

# ── Report Settings ──────────────────────────────────────
REPORT_FORMAT  = "pdf"
REPORT_LOGO    = os.path.join(BASE_DIR, "dashboard", "static", "logo.png")

# ── Theme Colors ─────────────────────────────────────────
COLOR_PRIMARY  = "#2ecc71"              # light green
COLOR_DARK     = "#1a1a2e"
COLOR_WHITE    = "#ffffff"
COLOR_ACCENT   = "#27ae60"
