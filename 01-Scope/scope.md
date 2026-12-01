# Phase 1: Target Identification & Testing Scope

## 1. Engagement Overview

| Field | Details |
| :--- | :--- |
| **Project Name** | Web Application VAPT – Security Assessment & Penetration Testing |
| **Target Application** | OWASP Juice Shop (Authorized Local Lab Target) |
| **Target URL** | `http://localhost:42000` (Kali Linux WSL `juice-shop.service`) |
| **Assessment Lifecycle** | 8-Phase VAPT (Scope -> Recon -> Baseline ZAP -> Manual Validation -> Burp -> Remediation -> Re-Scan -> Final Report) |
| **Standards & Frameworks** | OWASP WSTG v4.2, OWASP Top 10 (2021), CVSS v3.1 |
| **Assessor** | Sadhna |
| **Assessment Start Date** | `2026-12-01` |

---

## 2. Authorization & Ethics Statement

All automated scanning and manual security testing documented in this repository is performed **strictly against a locally hosted, intentionally vulnerable lab instance of OWASP Juice Shop** (`http://localhost:42000`). No public, production, or unauthorized third-party systems are targeted.

---

## 3. In-Scope Functionality & Vulnerability Classes

### In-Scope Application Modules
- User Registration & Login (`/api/Users`, `/rest/user/login`)
- User Profile & Session Handling (`/profile`, `/rest/user/whoami`)
- Product Catalog & Search (`/rest/products/search`, `/api/Products`)
- Shopping Basket & Orders (`/rest/basket/:id`, `/rest/order-history`)
- Customer Feedback & Reviews (`/api/Feedbacks`, `/rest/products/:id/reviews`)
- Administrative Dashboard & Restricted Endpoints (`/#/administration`, `/rest/admin/...`)

### Vulnerability Testing Scope
1. **SQL Injection (SQLi)** – Authentication and search query parameter handling
2. **Cross-Site Scripting (XSS)** – Reflected, Stored, and DOM-based script injection checks
3. **Insecure Direct Object Reference (IDOR)** – Cross-user object authorization (baskets, orders, profiles)
4. **CORS Misconfiguration** – Wildcard origin (`*`) and allowed methods review
5. **CSP Misconfiguration & Security Headers** – Missing or weak `Content-Security-Policy` and defensive headers
6. **Broken Access Control** – Vertical privilege escalation and restricted admin routes

---

## 4. Out-of-Scope Activities

- Denial of Service (DoS / DDoS) or traffic flooding
- Testing external domains, CDNs, or third-party links outside `http://localhost:42000`
- Social engineering or physical security testing

---

## 5. Controlled Lab Test Accounts

| Account Label | Role | Email / Username | Purpose |
| :--- | :--- | :--- | :--- |
| `User-A` | Standard Customer | `testuserA@lab.local` | Primary test user (owns Basket/Order A) |
| `User-B` | Standard Customer | `testuserB@lab.local` | Secondary test user to verify cross-account IDOR |
| `Admin` | Administrator | *(Authorized lab admin)* | Compare privileged vs. non-privileged access boundaries |
