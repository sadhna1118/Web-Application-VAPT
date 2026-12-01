# Phase 6: Security Remediation & Fixes

This guide provides prioritized, code-level fixes for the confirmed configuration findings and the OWASP Top 10 vulnerability classes assessed during this project.

---

## Remediation Priority Matrix

| Priority | SLA | Vulnerability / Misconfiguration | Recommended Fix |
| :--- | :--- | :--- | :--- |
| **P0 – Critical** | 24–48 hrs | SQL Injection (SQLi) | Parameterized queries / ORM bind parameters |
| **P1 – High** | 7 days | Broken Access Control & IDOR | Server-side RBAC + object ownership enforcement |
| **P2 – Medium** | 14–30 days | Cross-Site Scripting (XSS) | Output encoding, DOMPurify, strict CSP |
| **P2 – Medium** | 14–30 days | CORS & CSP Misconfigurations | Origin allowlist (remove `*`), enforce `Content-Security-Policy` |
| **P3 – Low** | Ongoing | Legacy / Informational Headers | Replace `Feature-Policy` with `Permissions-Policy`, remove `X-Recruiting` |

---

## 1. CORS & CSP Misconfiguration Fixes (`VAPT-01`, `VAPT-02`, `VAPT-03`)

### CORS Allowlist (Replace Wildcard `*`)
```javascript
const cors = require('cors');
app.use(cors({
  origin: ['https://app.example.com'], // Explicit allowlist; never '*' for sensitive APIs
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  credentials: true
}));
```

### Content Security Policy & Defensive Headers (`helmet`)
```javascript
const helmet = require('helmet');
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        objectSrc: ["'none'"],
        frameAncestors: ["'self'"],
      },
    },
  })
);
// Replace deprecated Feature-Policy with Permissions-Policy
app.use((req, res, next) => {
  res.setHeader('Permissions-Policy', 'payment=(self)');
  res.removeHeader('X-Recruiting');
  next();
});
```

---

## 2. SQL Injection Remediation (`VAPT-04`)

Use parameterized queries / ORM replacements instead of string concatenation:
```javascript
// Secure parameterized query
const user = await sequelize.query(
  'SELECT id, email, role FROM Users WHERE email = :email AND password = :password',
  { replacements: { email: req.body.email, password: hashedPassword }, type: QueryTypes.SELECT }
);
```

---

## 3. Cross-Site Scripting (XSS) Remediation (`VAPT-05`)

- Rely on framework auto-escaping (`{{ value }}` in Angular) and avoid `bypassSecurityTrustHtml` / `innerHTML`.
- Sanitize rich HTML content on both client and server using **DOMPurify**.
- Mark session cookies `HttpOnly`, `Secure`, and `SameSite=Strict`.

---

## 4. IDOR & Broken Access Control Remediation (`VAPT-06`, `VAPT-07`)

- **Object Ownership (IDOR):** Derive `userId` from the verified JWT/session, never solely from URL/body parameters:
  ```javascript
  const basket = await Basket.findOne({ where: { id: req.params.id, UserId: req.user.id } });
  if (!basket) return res.status(403).json({ error: 'Access denied' });
  ```
- **Role-Based Access Control (BAC):** Enforce deny-by-default server-side middleware on every administrative route (`req.user.role === 'admin'`) and allowlist editable fields to prevent mass assignment.
