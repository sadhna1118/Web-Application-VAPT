# Phase 3: OWASP ZAP Automated Scanning (Before Remediation)

This folder preserves the **baseline ("Before Remediation") automated scan** generated prior to applying any security fixes.

> **Preservation Rule:** Never overwrite `Before-Remediation-Report.html`. After applying security fixes in Phase 6, save the new verification scan inside `07-Rescanning/After-Remediation-Report.html` so both reports can be compared side-by-side.

---

## 1. Scan Metadata

| Field | Details |
| :--- | :--- |
| **Scanner** | OWASP ZAP `2.17.1` |
| **Scan Type** | Baseline Automated Scan |
| **Target URL** | `http://localhost:42000` |
| **Scan Date & Time** | `Tue 1 Dec 2026, 15:33:09` |
| **Preserved Report File** | [`Before-Remediation-Report.html`](Before-Remediation-Report.html) |
| **Screenshots Folder** | [`screenshots/`](screenshots/README.md) |

---

## 2. Baseline Alert Triage Log (Observed from `Before-Remediation-Report.html`)

| Alert Name | ZAP Risk | Confidence | Count | Affected URL / Detail | Triage / Linked Finding |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Vulnerable JS Library** | **High** | Medium | 1 | `GET http://localhost:42000/vendor.js` (`@angular/core` `20.3.21`, CWE-1395) | Confirmed (`VAPT-01`) |
| **Content Security Policy (CSP) Header Not Set** | **Medium** | High | 5 | `GET http://localhost:42000` (CWE-693) | Confirmed (`VAPT-02`) |
| **CSP: Failure to Define Directive with No Fallback** | **Medium** | High | 2 | `GET http://localhost:42000/assets` (`frame-ancestors`, `form-action`, `base-uri`) | Confirmed (`VAPT-02`) |
| **Cross-Domain Misconfiguration** | **Medium** | Medium | 5 | `GET http://localhost:42000/runtime.js` (CORS `*`, CWE-264) | Confirmed (`VAPT-03`) |
| **Cross-Domain JavaScript Source File Inclusion** | **Low** | Medium | 5 | `GET http://localhost:42000` (CWE-829) | Confirmed (`VAPT-04`) |
| **Timestamp Disclosure - Unix** | **Low** | Low | 5 | `GET http://localhost:42000` (CWE-497) | Informational / Low (`VAPT-05`) |
| **Modern Web Application** | **Informational** | Medium | 5 | `http://localhost:42000` | Informational |
