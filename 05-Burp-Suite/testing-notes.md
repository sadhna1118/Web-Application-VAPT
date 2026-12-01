# Phase 5: Burp Suite Manual Testing Notes

**Tool:** Burp Suite Community Edition `v2026.11.3`  
**Proxy Listener:** `127.0.0.1:8081` (Burp Built-in Browser)  
**Target URL:** `http://[::1]:42000` (OWASP Juice Shop on Kali WSL)

---

## 1. Traffic Capture Summary

- Captured full proxy session in [`01-burp-http-history.jpg`](../04-Manual-Testing/evidence/01-burp-http-history.jpg), covering initial page load (`200 OK`, `75,524` bytes), admin endpoints (`/rest/admin/application-configuration`, `/rest/admin/application-version`), product search, authentication (`POST /rest/user/login`), user context (`GET /rest/user/whoami`), and basket API (`GET /rest/basket/6`).

---

## 2. Repeater Test Log (Observed Results)

| Test ID | Method & Endpoint | Modification Tested | Observed Response | Validation Result | Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `BURP-01` | `GET /rest/admin/application-configuration` | Sent with **no Auth/Cookies** | `200 OK` (`21,737` bytes JSON config) | **Confirmed Broken Access Control** | [`bac-admin-config-poc.jpg`](../04-Manual-Testing/evidence/bac-admin-config-poc.jpg) |
| `BURP-02` | `GET /rest/basket/1` | Changed basket ID `6` -> `1` using `UserId: 23` JWT | `200 OK` (`1,310` bytes, returned `UserId: 1` basket) | **Confirmed Horizontal IDOR** | [`idor-basket-poc.jpg`](../04-Manual-Testing/evidence/idor-basket-poc.jpg) |
| `BURP-03` | `GET /rest/products/search?q='` | Added single quote `'` to `q` parameter | `200 OK` (`30` bytes, `{"status":"success","data":[]}`) | **No SQL error disclosed** | [`sqli-search-validation.jpg`](../04-Manual-Testing/evidence/sqli-search-validation.jpg) |
| `BURP-04` | Response Headers (`GET` across tabs) | Inspected CORS & CSP headers | `Access-Control-Allow-Origin: *`, no `Content-Security-Policy` | **Confirmed Misconfiguration** | [`bac-admin-config-poc.jpg`](../04-Manual-Testing/evidence/bac-admin-config-poc.jpg) |
