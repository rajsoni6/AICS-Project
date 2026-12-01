import os
import json
import numpy as np
import joblib
from config.logger import logger
from config.config import MODEL_FILE, SCALER_FILE, LABEL_FILE, MODELS_DIR, MIN_RISK_SCORE
from datasets.synthetic_generator import recon_to_features, FEATURES

# ── OWASP metadata ────────────────────────────────────────
OWASP_INFO = {
    "A01_Broken_Access_Control": {
        "title"      : "Broken Access Control",
        "description": "Users can act outside their intended permissions. Attackers can access unauthorized data or functions.",
        "cwe"        : "CWE-284, CWE-285, CWE-639",
        "severity"   : "Critical",
    },
    "A02_Cryptographic_Failures": {
        "title"      : "Cryptographic Failures",
        "description": "Weak or missing encryption exposes sensitive data in transit or at rest.",
        "cwe"        : "CWE-259, CWE-327, CWE-331",
        "severity"   : "High",
    },
    "A03_Injection": {
        "title"      : "Injection (SQLi / XSS / Command)",
        "description": "Untrusted data sent to interpreter as command or query. SQL, NoSQL, OS, LDAP injection.",
        "cwe"        : "CWE-79, CWE-89, CWE-73",
        "severity"   : "Critical",
    },
    "A04_Insecure_Design": {
        "title"      : "Insecure Design",
        "description": "Missing or ineffective security controls due to flawed design patterns.",
        "cwe"        : "CWE-209, CWE-256, CWE-501",
        "severity"   : "High",
    },
    "A05_Security_Misconfiguration": {
        "title"      : "Security Misconfiguration",
        "description": "Insecure default configs, open cloud storage, verbose errors, unnecessary features enabled.",
        "cwe"        : "CWE-16, CWE-611",
        "severity"   : "High",
    },
    "A06_Vulnerable_Components": {
        "title"      : "Vulnerable & Outdated Components",
        "description": "Using components with known vulnerabilities. Outdated CMS, libraries, frameworks.",
        "cwe"        : "CWE-1104",
        "severity"   : "High",
    },
    "A07_Auth_Failures": {
        "title"      : "Identification & Authentication Failures",
        "description": "Weak authentication allows brute force, credential stuffing, session hijacking.",
        "cwe"        : "CWE-287, CWE-384, CWE-521",
        "severity"   : "Critical",
    },
    "A08_Integrity_Failures": {
        "title"      : "Software & Data Integrity Failures",
        "description": "Code and infrastructure without integrity verification. Insecure deserialization.",
        "cwe"        : "CWE-502, CWE-345, CWE-494",
        "severity"   : "High",
    },
    "A09_Logging_Failures": {
        "title"      : "Security Logging & Monitoring Failures",
        "description": "Insufficient logging allows attacks to go undetected. No alerting on breaches.",
        "cwe"        : "CWE-117, CWE-223, CWE-778",
        "severity"   : "Medium",
    },
    "A10_SSRF": {
        "title"      : "Server-Side Request Forgery (SSRF)",
        "description": "Server fetches remote resource without validating URL. Attacker can reach internal services.",
        "cwe"        : "CWE-918",
        "severity"   : "High",
    },
}

SEVERITY_SCORE = {"Critical": 90, "High": 70, "Medium": 50, "Low": 30}


class AttackPredictor:

    def __init__(self):
        self.model   = None
        self.scaler  = None
        self.encoder = None
        self.meta    = {}
        self._load()

    def _load(self):
        if not os.path.exists(MODEL_FILE):
            raise FileNotFoundError("Model not found. Run train_model.py first.")
        self.model   = joblib.load(MODEL_FILE)
        self.scaler  = joblib.load(SCALER_FILE)
        self.encoder = joblib.load(LABEL_FILE)
        meta_path    = os.path.join(MODELS_DIR, "model_meta.json")
        if os.path.exists(meta_path):
            with open(meta_path) as f:
                self.meta = json.load(f)
        logger.info("[PREDICT] Model loaded successfully.")

    def predict(self, recon_data: dict) -> dict:
        logger.info(f"[PREDICT] Running attack prediction for: {recon_data.get('meta',{}).get('domain','unknown')}")

        # Convert recon to feature vector
        features    = recon_to_features(recon_data)
        feature_vec = np.array([[features.get(f, 0) for f in FEATURES]])
        if self.scaler is not None:
            feature_vec = self.scaler.transform(feature_vec)

        # Get probabilities for all classes
        proba       = self.model.predict_proba(feature_vec)[0]
        labels      = self.encoder.classes_

        # Build predictions list
        predictions = []
        for label, prob in zip(labels, proba):
            info     = OWASP_INFO.get(label, {})
            severity = info.get("severity", "Medium")
            base     = SEVERITY_SCORE.get(severity, 50)

            # Blend model probability with severity base score
            score = round((prob * 60) + (base * 0.4), 1)
            score = min(score, 99.0)

            predictions.append({
                "label"      : label,
                "title"      : info.get("title", label),
                "probability": round(float(prob) * 100, 1),
                "risk_score" : score,
                "severity"   : severity,
                "description": info.get("description", ""),
                "cwe"        : info.get("cwe", ""),
            })

        # Sort by risk score descending
        predictions.sort(key=lambda x: (x["risk_score"], x["probability"]), reverse=True)
        for rank, prediction in enumerate(predictions, start=1):
            prediction["rank"] = rank

        # Top prediction
        top = predictions[0]

        # Filter only above threshold
        above_threshold = [p for p in predictions if p["risk_score"] >= MIN_RISK_SCORE]

        result = {
            "domain"          : recon_data.get("meta", {}).get("domain", "unknown"),
            "top_attack"      : top["label"],
            "top_title"       : top["title"],
            "top_risk_score"  : top["risk_score"],
            "top_severity"    : top["severity"],
            "predictions"     : predictions,
            "above_threshold" : above_threshold,
            "model_accuracy"  : self.meta.get("accuracy", 0),
            "features_used"   : features,
        }

        logger.info(f"[PREDICT] Top attack: {top['title']} (score: {top['risk_score']})")
        return result
