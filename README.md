# Web Application VAPT – Security Assessment & Penetration Testing

[![Live Preview](https://img.shields.io/badge/Live%20Preview-Open%20Web%20VAPT-06b6d4?style=for-the-badge&logo=github&logoColor=white)](https://sadhna1118.github.io/Web-Application-VAPT/)

> **Live Demo:** [**Launch Web-Application-VAPT Dashboard**](https://sadhna1118.github.io/Web-Application-VAPT/)
An end-to-end, 8-phase **Vulnerability Assessment and Penetration Testing (VAPT)** portfolio project targeting **OWASP Juice Shop** (`http://localhost:42000`) inside an authorized local lab environment, featuring **Before vs. After Remediation** verification.

> **Authorization & Ethics:** All automated scanning and manual testing is conducted strictly against an authorized local OWASP Juice Shop lab instance. Never perform active scanning or exploitation against public systems without written permission.

---

## 1. 8-Phase VAPT Project Lifecycle

| Phase | Folder | Task | Primary Tools |
| :--- | :--- | :--- | :--- |
| **1. Scope** | [`01-Scope/`](01-Scope/scope.md) | Target identification, rules of engagement, lab accounts | Browser, Terminal |
| **2. Reconnaissance** | [`02-Reconnaissance/`](02-Reconnaissance/endpoints.md) | Port discovery, HTTP headers, endpoint mapping | Nmap `7.99`, DevTools |
| **3. Baseline Scanning** | [`03-ZAP-Scanning/`](03-ZAP-Scanning/README.md) | Automated scan & preservation of `Before-Remediation-Report.html` | OWASP ZAP `2.17.1` |
| **4. Manual Testing** | [`04-Manual-Testing/`](04-Manual-Testing/vulnerability-validation.md) | Practical validation of SQLi, XSS, IDOR, CORS, CSP, BAC | Burp Suite, DevTools |
| **5. Burp Suite Analysis** | [`05-Burp-Suite/`](05-Burp-Suite/testing-notes.md) | Proxy interception, HTTP History, Repeater testing log | Burp Suite |
| **6. Remediation** | [`06-Remediation/`](06-Remediation/security-fixes.md) | Code-level & configuration fixes (`P0`–`P3`) | Node.js / Express |
| **7. Re-Scanning** | [`07-Rescanning/`](07-Rescanning/README.md) | Post-fix verification (`After-Remediation-Report.html`) | OWASP ZAP `2.17.1` |
| **8. Final Report** | [`08-Final-Report/`](08-Final-Report/README.md) | CVSS v3.1 scoring & compiled `VAPT-Final-Report.pdf` | Python (`reportlab`) |

---

## 2. Summary of Findings & Assessment Status

> **Confirmed Findings (`VAPT-01` to `VAPT-07`)** are backed by real evidence from [`03-ZAP-Scanning/Before-Remediation-Report.html`](03-ZAP-Scanning/Before-Remediation-Report.html) (OWASP ZAP `2.17.1`), [`02-Reconnaissance/juice-shop-targeted.nmap`](02-Reconnaissance/juice-shop-targeted.nmap), and **Burp Suite Repeater** captures in [`04-Manual-Testing/evidence/`](04-Manual-Testing/evidence/README.md).

| ID | Finding / Assessment Check | OWASP Top 10 (2021) | Severity | CVSS v3.1 | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `VAPT-01` | Horizontal IDOR in Basket API (`GET /rest/basket/{id}`) | A01:2021 – Broken Access Control | **High** | `7.1` | **Confirmed (Burp Repeater)** |
| `VAPT-02` | Vulnerable JS Library (`@angular/core 20.3.21`) | A06:2021 – Vulnerable Components | **High** | `7.5` | **Confirmed (ZAP Baseline)** |
| `VAPT-03` | Broken Access Control (`/rest/admin/application-configuration`) | A01:2021 – Broken Access Control | **Medium** | `5.3` | **Confirmed (Burp Repeater)** |
| `VAPT-04` | Content Security Policy (CSP) Not Set / Incomplete | A05:2021 – Security Misconfiguration | **Medium** | `5.3` | **Confirmed (ZAP + Nmap + Burp)** |
| `VAPT-05` | Cross-Domain Misconfiguration (Wildcard CORS `*`) | A05:2021 – Security Misconfiguration | **Medium** | `5.3` | **Confirmed (ZAP + Nmap + Burp)** |
| `VAPT-06` | Cross-Domain JS Inclusion & Legacy/Timestamp Headers | A08 / A05:2021 – Misconfiguration | **Low** | `3.1` | **Confirmed (ZAP + Nmap + Burp)** |
| `VAPT-07` | SQLi Boundary Test (`GET /rest/products/search?q='`) | A03:2021 – Injection | **Informational** | `0.0` | **Tested (No SQL Error)** |

---

## 3. Repository Structure

```text
Web-Application-VAPT/
├── README.md
├── .gitignore
├── 01-Scope/
│   └── scope.md
├── 02-Reconnaissance/
│   ├── endpoints.md
│   └── juice-shop-targeted.nmap
├── 03-ZAP-Scanning/
│   ├── README.md
│   ├── Before-Remediation-Report.html   (Save from OWASP ZAP 2.17.1)
│   └── screenshots/
├── 04-Manual-Testing/
│   ├── vulnerability-validation.md
│   └── evidence/
├── 05-Burp-Suite/
│   └── testing-notes.md
├── 06-Remediation/
│   └── security-fixes.md
├── 07-Rescanning/
│   ├── README.md
│   └── After-Remediation-Report.html    (Save after Phase 6 fixes)
└── 08-Final-Report/
    ├── README.md
    ├── cvss-assessment-guide.md
    ├── findings-data.json
    ├── generate_pdf.py
    └── VAPT-Final-Report.pdf
```

---

## 4. Resume Highlights

- Executed a structured 8-phase **Web Application VAPT** assessment on **OWASP Juice Shop** following **OWASP WSTG** and **OWASP Top 10 (2021)** standards.
- Performed service/header enumeration with **Nmap**, baseline automated scanning with **OWASP ZAP 2.17.1**, and manual request validation using **Burp Suite** and **Browser DevTools**.
- Assessed **SQLi, XSS, IDOR, CORS/CSP Misconfigurations, and Broken Access Control**, scoring confirmed risks via **CVSS v3.1** and automating final PDF reporting (`VAPT-Final-Report.pdf`) with **Before vs. After Remediation** tracking.
