# reporter.py

import os
import json
import csv
from datetime import datetime
from jinja2 import Environment, FileSystemLoader
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet

class ReportGenerator:
    def __init__(self, output_dir="reports"):
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)
        self.env = Environment(loader=FileSystemLoader("templates"))

    def generate(self, vulnerabilities: list, target: str):
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_name = f"{target.replace('://', '_').replace('/', '_')}_{timestamp}"

        json_path = os.path.join(self.output_dir, f"{base_name}.json")
        csv_path = os.path.join(self.output_dir, f"{base_name}.csv")
        html_path = os.path.join(self.output_dir, f"{base_name}.html")
        pdf_path = os.path.join(self.output_dir, f"{base_name}.pdf")

        self._save_json(vulnerabilities, json_path)
        self._save_csv(vulnerabilities, csv_path)
        self._save_html(vulnerabilities, html_path, target, timestamp)
        self._save_pdf(vulnerabilities, pdf_path, target, timestamp)

        print(f"\n[✓] Reports generated:")
        print(f"    ├── JSON → {json_path}")
        print(f"    ├── CSV  → {csv_path}")
        print(f"    ├── HTML → {html_path}")
        print(f"    └── PDF  → {pdf_path}")

    def _save_json(self, data, path):
        with open(path, "w") as f:
            json.dump(data, f, indent=4)

    def _save_csv(self, data, path):
        if not data:
            return
        keys = ["type", "url", "method", "parameter", "payload"]
        with open(path, "w", newline='', encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=keys)
            writer.writeheader()
            for row in data:
                row_copy = row.copy()
                row_copy["parameter"] = ", ".join(row["parameter"])
                writer.writerow(row_copy)

    def _save_html(self, data, path, target, timestamp):
        template = self.env.get_template("report_template.html")
        rendered = template.render(vulnerabilities=data, target=target, timestamp=timestamp)
        with open(path, "w", encoding="utf-8") as f:
            f.write(rendered)

    def _save_pdf(self, data, path, target, timestamp):
        doc = SimpleDocTemplate(path, pagesize=A4)
        styles = getSampleStyleSheet()
        elements = []

        elements.append(Paragraph(f"Web Vulnerability Scan Report", styles["Title"]))
        elements.append(Paragraph(f"Target: {target}", styles["Normal"]))
        elements.append(Paragraph(f"Timestamp: {timestamp}", styles["Normal"]))
        elements.append(Spacer(1, 12))

        if not data:
            elements.append(Paragraph("No vulnerabilities found.", styles["Normal"]))
        else:
            table_data = [["Type", "URL", "Method", "Parameter(s)", "Payload"]]
            for vuln in data:
                params = ", ".join(vuln["parameter"]) if isinstance(vuln["parameter"], list) else vuln["parameter"]
                table_data.append([vuln["type"], vuln["url"], vuln["method"], params, vuln["payload"]])

            table = Table(table_data, repeatRows=1)
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.darkblue),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.whitesmoke, colors.lightgrey]),
            ]))
            elements.append(table)

        doc.build(elements)
