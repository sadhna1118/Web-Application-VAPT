# Phase 2: Reconnaissance & Endpoint Discovery

**Target:** `http://localhost:42000` (OWASP Juice Shop)  
**Tools Used:** Nmap `7.99`, Browser DevTools, OWASP ZAP `2.17.1`

---

## 1. Network & Port Discovery (Observed via Nmap)

Saved scan artifact: [`juice-shop-targeted.nmap`](juice-shop-targeted.nmap)

| Scan Date | Command Executed | Open Port | Service Observed |
| :--- | :--- | :--- | :--- |
| `2026-12-01` | `nmap -sV -sC -p 42000 localhost -oN juice-shop-targeted.nmap` | `42000/tcp` | HTTP (`<title>OWASP Juice Shop</title>`, `200 OK`) |

---

## 2. Technology Stack Fingerprinting

| Component | Observed Value | Evidence Source |
| :--- | :--- | :--- |
| **Frontend Framework** | Angular SPA (`<html lang="en" data-beasties-container>`, `main.js`, `vendor.js`, `runtime.js`) | `juice-shop-targeted.nmap` / Startup logs |
| **Backend Runtime** | Node.js / Express (`node build/app`) | `systemctl status juice-shop.service` |
| **API Architecture** | REST JSON (`/api/*`, `/rest/*`) | Browser Network Tab / ZAP Spider |

---

## 3. Initial HTTP Security Headers Observed

Captured from `GET /` and `OPTIONS` probes in [`juice-shop-targeted.nmap`](juice-shop-targeted.nmap):

| Header | Status | Observed Value | Security Assessment |
| :--- | :--- | :--- | :--- |
| `Access-Control-Allow-Origin` | Present | `*` (`GET,HEAD,PUT,PATCH,POST,DELETE`) | **CORS Misconfiguration** – Wildcard origin allows cross-origin reads |
| `Content-Security-Policy` | **Missing** | *Not Set* | **CSP Misconfiguration** – Missing script/frame restriction |
| `X-Content-Type-Options` | Present | `nosniff` | Properly prevents MIME sniffing |
| `X-Frame-Options` | Present | `SAMEORIGIN` | Properly mitigates basic clickjacking |
| `Feature-Policy` | Present | `payment 'self'` | Deprecated header; migrate to `Permissions-Policy` |
| `X-Recruiting` | Present | `/#/jobs` | Informational custom header exposing route clue |
| `Strict-Transport-Security` | Missing | *Not Set* | HTTP-only local lab (required in production HTTPS) |

---

## 4. Application Endpoint Inventory (Attack Surface Map)

| Feature | Method & Endpoint | User Inputs / Parameters | Testing Focus |
| :--- | :--- | :--- | :--- |
| **User Login** | `POST /rest/user/login` | `email`, `password` (JSON) | SQL Injection, Auth Bypass |
| **User Registration** | `POST /api/Users` | `email`, `password`, `role` | Mass Assignment, Input Validation |
| **Product Search** | `GET /rest/products/search?q=` | `q` query parameter | SQL Injection, DOM/Reflected XSS |
| **Customer Feedback** | `POST /api/Feedbacks` | `comment`, `rating` | Stored XSS, Input Sanitization |
| **Product Reviews** | `PUT /rest/products/:id/reviews` | `message`, `author` | Stored XSS, Forged Author / IDOR |
| **Shopping Basket** | `GET /rest/basket/:id` | `:id` path parameter | IDOR (Cross-user access) |
| **Order History** | `GET /rest/order-history` | Order / User context | IDOR, Sensitive Data Exposure |
| **Admin Dashboard** | `GET /#/administration` / `/rest/admin/...` | JWT / Role verification | Broken Access Control |
| **Admin Configuration (Observed in Burp #16)** | `GET /rest/admin/application-configuration` | None (returned `200 OK`, `22,126` bytes pre-login) | Broken Access Control / Info Disclosure |
| **Admin Version (Observed in Burp #19)** | `GET /rest/admin/application-version` | None (returned `200 OK`, `404` bytes pre-login) | Version / Config Exposure |
| **Current User Session (Observed in Burp #92)** | `GET /rest/user/whoami` | Session / JWT | Auth & Session Verification |
| **Quantity / Inventory (Observed in Burp #20)** | `GET /api/Quantitys/` | None (`200 OK`, `6,646` bytes) | API Data Exposure |
| **Exposed Paths** | `GET /ftp`, `/#/jobs` | File / Route paths | Directory Listing / Info Disclosure |
