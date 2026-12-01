# Manual Validation Evidence & Sanitization Checklist

Store sanitized proof-of-concept (PoC) screenshots and HTTP request/response excerpts collected during Phase 4 (Manual Testing) and Phase 5 (Browser DevTools Verification).

## Recommended Filenames

- `sqli-poc.png` — Burp Repeater request/response demonstrating SQLi behavior
- `xss-poc.png` — Browser DevTools DOM / rendered proof demonstrating XSS
- `idor-poc.png` — Burp Repeater two-account (`User-A` vs `User-B`) object access proof
- `cors-devtools.png` — Browser DevTools / Burp Repeater showing `Access-Control-Allow-Origin` response
- `bac-poc.png` — Restricted endpoint access proof without admin privileges

## Sanitization Rules (Before Committing to GitHub)

- [ ] Redact full `Authorization: Bearer ...` JWT strings (`[REDACTED]`).
- [ ] Redact `Cookie` / `Set-Cookie` session values.
- [ ] Use only controlled lab accounts (`testuserA@lab.local`, `testuserB@lab.local`).
