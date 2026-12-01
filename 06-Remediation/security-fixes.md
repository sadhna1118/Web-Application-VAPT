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

## 1. CORS & CSP Misconfiguration Fixes (`VAPT-04`, `VAPT-05`, `VAPT-06`)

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
        baseUri: ["'self'"],
        formAction: ["'self'"],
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

## 2. SQL Injection Remediation (`VAPT-07`)

Use parameterized queries / ORM replacements instead of string concatenation, and verify passwords using a constant-time hash check (`bcrypt.compare`):
```javascript
// Secure parameterized query + constant-time hash verification
const [user] = await sequelize.query(
  'SELECT id, email, role, passwordHash FROM Users WHERE email = :email LIMIT 1',
  { replacements: { email: String(req.body.email || '') }, type: QueryTypes.SELECT }
);
if (!user || !(await bcrypt.compare(String(req.body.password || ''), user.passwordHash))) {
  return res.status(401).json({ error: 'Invalid credentials' });
}
```

---

## 3. Cross-Site Scripting (XSS) & Vulnerable Component Remediation (`VAPT-02`, `VAPT-04`)

- Upgrade `@angular/core` to a patched release (`>= 20.3.28`) and rebuild frontend assets (`VAPT-02`).
- Rely on framework auto-escaping (`{{ value }}` in Angular) and avoid `bypassSecurityTrustHtml` / `innerHTML`.
- Sanitize rich HTML content on both client and server using **DOMPurify**.
- Mark session cookies `HttpOnly`, `Secure`, and `SameSite=Strict`.

---

## 4. IDOR & Broken Access Control Remediation (`VAPT-01`, `VAPT-03`)

- **Object Ownership (IDOR — `VAPT-01`):** Derive `userId` from the verified JWT/session, validate path parameters, and enforce server-side ownership:
  ```javascript
  const basketId = Number.parseInt(req.params.id, 10);
  if (!Number.isInteger(basketId) || basketId <= 0 || !req.user?.id) {
    return res.status(400).json({ error: 'Invalid request' });
  }
  const basket = await Basket.findOne({ where: { id: basketId, UserId: req.user.id } });
  if (!basket) return res.status(403).json({ error: 'Access denied' });
  ```
- **Role-Based Access Control (BAC — `VAPT-03`):** Enforce deny-by-default server-side authentication and role checks on every administrative route (`req.user?.role === 'admin'`) and allowlist editable fields to prevent mass assignment.
