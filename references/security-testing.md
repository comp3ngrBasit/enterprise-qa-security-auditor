# Application Security Audit (Authorized, Non-Destructive)

Aligned to OWASP Top 10 (2021, and 2025 where categories changed), OWASP API Security Top 10
(2023), OWASP WSTG and ASVS 4.0 Level 2.

## Contents
1. Rules of engagement
2. Static (source) review
3. Dependency & secret checks
4. Dynamic checks by category (with safe probes)
5. Severity, CWE & CVSS
6. Security finding record

---

## 1. Rules of engagement (confirm before any active test)

Record in the report:
- Target(s): exact URLs/hosts/apps in scope; explicitly out-of-scope items
- Owner/authorization: who authorized, and that the user owns or may test it
- Environment: local / staging / production. Production → only passive checks unless explicitly approved
- Test accounts supplied (one per role) and test data that may be created
- Rate limits for any automated scanning

Hard limits — never, even if asked within this skill:
- Destructive payloads (`DROP`, `DELETE FROM`, `TRUNCATE`, `rm`, file overwrite)
- Reading/exporting real users' data beyond the minimal proof (e.g. show that record ID 2 is readable — don't dump the table)
- Denial of service, resource exhaustion, fork/zip bombs
- Persistence, shells, pivoting to other systems, credential harvesting
- Attacking third-party services (payment gateways, OAuth providers, CDNs) — test only your integration with them

Proof of concept is the **minimum** that demonstrates impact. Prefer a harmless marker
(`qa-audit-7f3c`) over real exploitation. Stop and report CRITICALs immediately.

## 2. Static review (source available)

Run `scripts/security_scan.py --src <project>` first, then review manually:

| Look for | Where |
|----------|-------|
| String-built SQL/NoSQL/LDAP/OS commands | Data access layer, raw queries, `exec`, `eval`, `subprocess(shell=True)`, `child_process.exec` |
| Unescaped output into HTML | `innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `|safe`, `{!! !!}`, `html_safe`, `Markup()` |
| Missing auth middleware | Route files: every route has auth + authorization, especially admin/debug |
| Object lookup without owner check | `findById(req.params.id)` without `where user_id = current_user` |
| Mass assignment | `Model.create(req.body)`, `**request.json`, `fill($request->all())` |
| Weak crypto | MD5/SHA1 for passwords, ECB, static IVs, `Math.random()` for tokens |
| Password hashing | Must be bcrypt/scrypt/argon2/PBKDF2 with proper cost |
| SSRF sinks | Server fetches a user-supplied URL (`requests.get(url)`, `axios(url)`, webhooks, image import) |
| File upload | Type check by content not extension; stored outside webroot; random names; size limit |
| Deserialization | `pickle.loads`, `yaml.load` (unsafe), Java `ObjectInputStream`, PHP `unserialize` on user input |
| Debug/config | `DEBUG=True`, verbose errors, default credentials, open admin consoles, permissive CORS |
| Logging | Secrets/PII/tokens written to logs |

## 3. Dependencies & secrets

```bash
pip-audit -r requirements.txt -f json -o security/pip-audit.json      # Python
npm audit --json > security/npm-audit.json                            # Node (run in a copy if lockfile may change)
# others: bundle audit, composer audit, mvn org.owasp:dependency-check-maven:check, govulncheck ./...
```
`security_scan.py` runs a regex secret scan (AWS keys, private keys, generic API keys, JWTs,
DB URLs with passwords, Slack/GitHub/Stripe tokens) and wraps `pip-audit`/`npm audit` if present.
Also check git history if `.git` exists: `git log -p | grep -E '...'` or gitleaks. Treat any
real secret found as at least HIGH; tell the user to rotate it — do not use it.

Report secrets **masked** (first 4 chars + `****`), never in full.

## 4. Dynamic checks by category

Use a test account and a test environment. "Probe" = what to send; "Vulnerable if" = what proves it.

### A01 Broken Access Control / IDOR / BOLA
- Probe: as user A, request user B's resource IDs (sequential, UUID from B's session); change `user_id` in bodies; call admin endpoints as normal user; use `X-Original-URL`/method override headers; access pages after logout.
- Vulnerable if: data of B returned or modified; admin function executes.
- CWE-639, CWE-284, CWE-862.

### A02 Cryptographic failures / sensitive data exposure
- HTTPS enforced (HTTP → 301 to HTTPS), HSTS present, TLS ≥ 1.2 (`testssl.sh`/`sslyze` on non-prod or with approval), no sensitive data in URLs, `Cache-Control: no-store` on sensitive pages, passwords never returned by APIs.
- CWE-319, CWE-311, CWE-326.

### A03 Injection (SQL / NoSQL / command / template)
- Safe SQLi probes in a single parameter: `'` , `"` , `1' AND '1'='1` vs `1' AND '1'='2` (boolean difference), `1 AND SLEEP(2)` **only** on a test env with a single request. Look for DB error messages or behavior differences.
- NoSQL: `{"$ne": null}` in JSON login fields (test env).
- Command: `;echo qa-audit-7f3c` style markers only where a shell sink is suspected from code.
- SSTI: `{{7*7}}` / `${7*7}` → `49` in output.
- Do not use sqlmap beyond `--level 1 --risk 1 --batch --technique=B` and only on test env with approval.
- CWE-89, CWE-943, CWE-78, CWE-1336.

### XSS (reflected, stored, DOM)
- Probe: `qa"'<qa-7f3c>` in every input; then check whether it is reflected unescaped (view source / DOM). Escalate only to `<img src=x onerror=console.log('qa-7f3c')>` on test env to confirm execution. Stored: submit in a test record, view as another test user.
- Check CSP effectiveness.
- CWE-79.

### CSRF
- State-changing requests with cookie auth: is there an anti-CSRF token or `SameSite=Lax/Strict` cookie + Origin check? Replay a request from a different origin (simple HTML form on localhost) against the test env.
- CWE-352.

### A04/A07 Authentication & session (Broken Authentication)
- Password policy: min length ≥ 8 (ASVS: 12 recommended), breached-password check, no max < 64.
- User enumeration via messages, timing, or registration/reset responses.
- Brute force: 10–20 wrong logins on a **test account** → lockout, throttling or CAPTCHA? (Don't exceed what's needed to prove absence of a limit.)
- Session cookie flags: `Secure`, `HttpOnly`, `SameSite`; rotation on login; invalidation on logout and password change; idle/absolute timeout.
- JWT: `alg:none`, weak HMAC secret (test against a small wordlist offline), missing `exp`.
- CWE-287, CWE-307, CWE-384, CWE-521, CWE-613.

### A05 Security misconfiguration / headers / CORS
`security_scan.py --url` checks these passively:
- Headers: `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options` or CSP `frame-ancestors`, `Referrer-Policy`, `Permissions-Policy`; absence of `Server`/`X-Powered-By` version strings.
- CORS: send `Origin: https://evil.example` → reflected in `Access-Control-Allow-Origin` together with `Access-Control-Allow-Credentials: true` = HIGH. `*` with credentials is invalid; `null` origin allowed = MEDIUM.
- Exposed files: `/.git/HEAD`, `/.env`, `/server-status`, `/actuator/env`, `/phpinfo.php`, `/swagger-ui` in prod, directory listing, backup files (`.bak`, `~`).
- Verbose errors / stack traces, default pages, debug toolbars.
- CWE-16, CWE-942, CWE-548, CWE-209.

### A06 Vulnerable & outdated components
From dependency audit. Severity follows the advisory, adjusted for reachability (is the
vulnerable function used?). Also: outdated framework/runtime versions that are EOL.

### A08 Software & data integrity
- Unsafe deserialization (from code), unsigned updates, CI secrets, SRI on third-party scripts, webhook signature verification.

### A09 Logging & monitoring
- Failed logins, access-control failures and input-validation failures logged with context, no secrets in logs, logs not user-injectable (CRLF).

### A10 SSRF
- Where the server fetches a user-supplied URL: try `http://127.0.0.1:<port>/`, `http://169.254.169.254/` (cloud metadata — **only observe whether a request is attempted/blocked**, use a canary such as a local listener you control; do not retrieve real credentials), `file:///etc/hostname`, redirects to internal hosts.
- CWE-918.

### Insecure file upload
- Upload a harmless `.txt` renamed to `.php`/`.jsp`/`.svg` with a marker; check: accepted? served with executable/HTML content type? path predictable? size limit enforced? SVG with script executes? Never upload a working web shell.
- CWE-434.

### Rate limiting & resource controls (API4)
- Login, OTP, password-reset, signup, expensive search: bounded attempts per IP/account? `429` + `Retry-After`? Prove with a small burst (e.g. 30 requests), not a flood.

### API-specific (OWASP API Top 10 2023)
API1 BOLA, API2 Broken Auth, API3 Broken Object Property Level Auth (excessive data exposure + mass assignment), API4 Unrestricted Resource Consumption, API5 BFLA, API6 Unrestricted Access to Sensitive Business Flows, API7 SSRF, API8 Misconfiguration, API9 Improper Inventory (old `/v1` still live, undocumented endpoints), API10 Unsafe Consumption of 3rd-party APIs.

### Encryption & data protection
- Data at rest: DB/storage encryption configured? PII fields encrypted where required? Backups protected?
- Passwords hashed with adaptive algorithm; secrets from env/secret manager, not code.
- PII minimization, retention, and exposure in API responses.

## 5. Severity, CWE & CVSS

Compute CVSS v3.1 base score when enough is known (calculator: first.org/cvss/calculator/3.1).
Map to severity: 9.0–10 CRITICAL, 7.0–8.9 HIGH, 4.0–6.9 MEDIUM, 0.1–3.9 LOW, 0 INFO.
Adjust with context (exposure, data sensitivity) and explain any adjustment.

Typical defaults (confirm per case):
| Finding | Default |
|---------|---------|
| SQLi / RCE / auth bypass / exposed prod secret | CRITICAL |
| IDOR on sensitive data, stored XSS, CORS reflect + credentials, SSRF to internal | HIGH |
| Reflected XSS, CSRF on state change, no brute-force protection, weak password policy, missing HSTS on auth site | MEDIUM |
| Missing hardening headers, version disclosure, verbose errors without secrets | LOW |
| Best-practice suggestions | INFO |

## 6. Security finding record

```json
{
  "id": "VULN-001",
  "title": "IDOR on GET /api/orders/{id} exposes other users' orders",
  "module": "Orders API",
  "category": "Security",
  "owasp": "A01:2021 Broken Access Control / API1:2023 BOLA",
  "cwe": "CWE-639",
  "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N (6.5)",
  "severity": "HIGH",
  "priority": "P1",
  "description": "...",
  "steps": ["Log in as qa_user_a", "GET /api/orders/1002 (owned by qa_user_b)"],
  "expected": "403 or 404",
  "actual": "200 with qa_user_b's order including address",
  "evidence": "evidence/VULN-001.txt",
  "fix": "Scope the query by the authenticated user: Order.find({id, userId: req.user.id}); add an authorization test.",
  "status": "Open",
  "source": "dynamic"
}
```
`source` is `dynamic` (proven by a request), `static` (code review) or `scanner` (tool output,
verified or marked `unverified`). Unverified scanner output is never reported above MEDIUM
without confirmation.
