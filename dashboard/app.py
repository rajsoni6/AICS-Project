from flask import Flask, render_template, request, jsonify, send_file, redirect, url_for
from flask_cors import CORS
import os, json, threading
from config.config import DASHBOARD_HOST, DASHBOARD_PORT, DEBUG_MODE, REPORTS_DIR
from phase1_recon.recon_manager   import ReconManager
from phase2_ml.predictor          import AttackPredictor
from phase3_pentest.pentest_guide import PentestGuide
from phase1_recon.target import normalize_target

app          = Flask(__name__, template_folder="templates", static_folder="static")
CORS(app)
scan_status  = {}

try:
    predictor     = AttackPredictor()
    pentest_guide = PentestGuide()
except Exception as e:
    predictor     = None
    pentest_guide = PentestGuide()
    print(f"[WARNING] Predictor not loaded: {e}")

# ── Pages ──────────────────────────────────────────────────
@app.route("/")
def page_home():
    return render_template("index.html")

@app.route("/scan")
def page_scan():
    return render_template("scan.html")

@app.route("/recon")
def page_recon():
    return render_template("recon.html")

@app.route("/prediction")
def page_prediction():
    return render_template("prediction.html")

@app.route("/pentest")
def page_pentest():
    return render_template("pentest.html")

@app.route("/pentest/guide/<label>")
def page_attack_guide(label):
    from phase3_pentest.guide_content import GUIDE_DETAILS
    if label not in GUIDE_DETAILS:
        return render_template("pentest.html"), 404
    return render_template("attack_guide.html", label=label, guide=GUIDE_DETAILS[label])

@app.route("/about")
def page_about():
    return render_template("about.html")

# ── API ────────────────────────────────────────────────────
@app.route("/api/scan", methods=["POST"])
def start_scan():
    data   = request.get_json(silent=True) or {}
    domain = data.get("domain", "")
    if not isinstance(domain, str):
        return jsonify({"error": "Enter a domain or IP address as text."}), 400
    domain = domain.strip()
    if not domain:
        return jsonify({"error": "Domain is required"}), 400

    if data.get("authorized") is not True:
        return jsonify({"error": "Confirm that you are authorized to assess this target."}), 403
    try:
        domain = normalize_target(domain)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    scan_status[domain] = {"status": "running"}

    def run_scan():
        try:
            manager              = ReconManager(domain, authorized=True)
            result, json_path, pdf_path = manager.run()
            predictions          = predictor.predict(result) if predictor else None
            guidance             = pentest_guide.generate(predictions, result) if predictions else None
            scan_status[domain]  = {
                "status"     : "done",
                "result"     : result,
                "predictions": predictions,
                "guidance"   : guidance,
                "json_path"  : json_path,
                "pdf_path"   : pdf_path,
                "pdf_name"   : os.path.basename(pdf_path),
            }
        except Exception as e:
            scan_status[domain] = {"status": "error", "error": str(e)}

    threading.Thread(target=run_scan, daemon=True).start()
    return jsonify({"message": f"Scan started for {domain}", "domain": domain})

@app.route("/api/status/<domain>")
def get_status(domain):
    return jsonify(scan_status.get(domain, {"status": "not_found"}))

@app.route("/api/reports")
def list_reports():
    reports = {"json": [], "pdf": []}
    if os.path.exists(REPORTS_DIR):
        for f in sorted(os.listdir(REPORTS_DIR), reverse=True):
            if f.endswith(".json"):   reports["json"].append(f)
            elif f.endswith(".pdf"):  reports["pdf"].append(f)
    return jsonify(reports)

@app.route("/api/report/<filename>")
def get_report(filename):
    fp = os.path.join(REPORTS_DIR, filename)
    if not os.path.exists(fp):
        return jsonify({"error": "Not found"}), 404
    with open(fp, "r", encoding="utf-8") as f:
        return jsonify(json.load(f))

@app.route("/api/download/<filename>")
def download_pdf(filename):
    fp = os.path.join(REPORTS_DIR, filename)
    if not os.path.exists(fp):
        return jsonify({"error": "Not found"}), 404
    return send_file(fp, as_attachment=True, download_name=filename)

if __name__ == "__main__":
    app.run(host=DASHBOARD_HOST, port=DASHBOARD_PORT, debug=DEBUG_MODE)
