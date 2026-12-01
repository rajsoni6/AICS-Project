import json
import os

with open("reports/google.com_recon_20261118_162009.json", "r", encoding="utf-8") as f:
    data = json.load(f)

from phase1_recon.pdf_report import PDFReportGenerator
pdf  = PDFReportGenerator(data)
path = pdf.generate()
print(f"PDF generated: {path}")
print(f"File exists: {os.path.exists(path)}")
print(f"File size: {os.path.getsize(path)} bytes")
