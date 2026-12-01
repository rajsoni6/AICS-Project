import sys
import io
import os
import threading
import webbrowser

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config.config import DASHBOARD_HOST, DASHBOARD_PORT, REPORTS_DIR, MODELS_DIR, DATASETS_DIR, MODEL_FILE, SCALER_FILE, LABEL_FILE

BANNER = """
╔══════════════════════════════════════════════════════╗
║         AIRECON - AI Cybersecurity Intelligence      ║
║              AI Engine v1.0.0                        ║
╠══════════════════════════════════════════════════════╣
║  Phase 1 : Recon  (DNS, WHOIS, SSL, Ports, Tech)     ║
║  Phase 2 : AI Attack Prediction (OWASP Top 10)       ║
║  Phase 3 : Pentest Guidance Engine                   ║
╠══════════════════════════════════════════════════════╣
║  For authorized penetration testing only             ║
╚══════════════════════════════════════════════════════╝
"""


def check_requirements():
    missing = []
    required = ["flask", "sklearn", "xgboost", "reportlab", "dns", "whois", "nmap", "requests", "pandas", "joblib"]
    for pkg in required:
        try:
            __import__(pkg)
        except ImportError:
            missing.append(pkg)
    return missing


def check_model():
    required_artifacts = [MODEL_FILE, SCALER_FILE, LABEL_FILE, os.path.join(MODELS_DIR, "model_meta.json")]
    return all(os.path.exists(path) for path in required_artifacts)


def check_dataset():
    dataset_file = os.path.join(DATASETS_DIR, "final_dataset.csv")
    return os.path.exists(dataset_file)


def setup_dirs():
    for d in [REPORTS_DIR, MODELS_DIR, DATASETS_DIR, "logs"]:
        os.makedirs(d, exist_ok=True)


def open_browser():
    import time
    time.sleep(1.8)
    webbrowser.open(f"http://{DASHBOARD_HOST}:{DASHBOARD_PORT}")


def run_setup():
    print("\n[SETUP] Dataset not found. so not run posssible Generating...")
    # from datasets.recon import generate_synthetic
    # from datasets.merger import build_final_dataset
    # generate_synthetic(n_samples=3000)
    # build_final_dataset()
    # print("[SETUP] Dataset ready.")


def run_training():
    print("\n[SETUP] Model not found. Training now...")
    from phase2_ml.trainer import ModelTrainer
    trainer = ModelTrainer()
    accuracy = trainer.train()
    print(f"[SETUP] Model trained. Holdout accuracy: {accuracy*100:.1f}%")


def main():
    print(BANNER)
    setup_dirs()

    # Check dependencies
    missing = check_requirements()
    if missing:
        print(f"[ERROR] Missing packages: {', '.join(missing)}")
        print("        Run: pip install -r requirements.txt")
        sys.exit(1)
    print("[OK] All dependencies found.")

    # Auto-setup dataset if missing
    if not check_dataset():
        run_setup()
    else:
        print("[OK] Dataset found.")

    # Auto-train model if missing
    if not check_model():
        run_training()
    else:
        print("[OK] Trained model found.")

    print(f"\n[OK] Starting AIRECON Dashboard...")
    print(f"     URL : http://{DASHBOARD_HOST}:{DASHBOARD_PORT}")
    print(f"     Press Ctrl+C to stop\n")

    # Open browser in background
    t = threading.Thread(target=open_browser)
    t.daemon = True
    t.start()

    # Start Flask app
    from dashboard.app import app
    app.run(host=DASHBOARD_HOST, port=DASHBOARD_PORT, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
