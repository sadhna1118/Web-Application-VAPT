# Phase 8: Final VAPT Security Assessment Report

This directory stores the final compiled PDF report (`VAPT-Final-Report.pdf`), CVSS v3.1 guide, and structured JSON report generator.

## Files

- `VAPT-Final-Report.pdf` — Final executive & technical VAPT report.
- `findings-data.json` — Structured data source (metadata, Before/After comparison, and findings).
- `generate_pdf.py` — Python (`reportlab`) script to compile `VAPT-Final-Report.pdf`.
- `cvss-assessment-guide.md` — CVSS v3.1 scoring reference.

## Regenerate `VAPT-Final-Report.pdf`

After completing ZAP Baseline (`03-ZAP-Scanning`), Burp Manual Validation (`04-Manual-Testing`, `05-Burp-Suite`), Remediation (`06-Remediation`), and Re-scanning (`07-Rescanning`):

1. Update `08-Final-Report/findings-data.json` with confirmed CVSS scores, PoC evidence paths, and After-Remediation statuses.
2. Run:
   ```powershell
   python 08-Final-Report/generate_pdf.py
   ```
