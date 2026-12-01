import json
from phase2_ml.predictor import AttackPredictor

with open("reports/google.com_recon_20261118_162009.json", "r", encoding="utf-8") as f:
    data = json.load(f)

p      = AttackPredictor()
result = p.predict(data)

print("Domain       :", result["domain"])
print("Top Attack   :", result["top_title"])
print("Risk Score   :", result["top_risk_score"])
print("Severity     :", result["top_severity"])
print()
print("All Predictions:")
for pred in result["predictions"]:
    print(f"  [{pred['severity']:8}] {pred['title']:45} Prob:{pred['probability']:5}%  Score:{pred['risk_score']}")
