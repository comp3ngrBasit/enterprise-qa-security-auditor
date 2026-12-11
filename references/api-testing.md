# Backend & API Testing

## Contents
1. Building the endpoint inventory
2. Per-endpoint checklist
3. Auth, tokens & permissions
4. Data integrity, concurrency & transactions
5. Contract / schema validation
6. run_tests.py case format
7. Postman/Newman & schemathesis

---

## 1. Endpoint inventory

Sources, in order of trust: OpenAPI/Swagger spec → route definitions in code (Express `app.get`,
FastAPI/Flask decorators, Django `urls.py`, Spring `@RequestMapping`, Rails `routes.rb`,
Laravel `routes/*.php`) → frontend network calls (browser network log / HAR) → GraphQL schema
introspection (test env only).

Record per endpoint: method, path, auth required, roles allowed, request schema, response
schema, side effects. Endpoints found in code but missing from docs are a finding (INFO or
higher if they're sensitive — e.g. undocumented admin/debug routes).

## 2. Per-endpoint checklist

| Check | Expected |
|-------|----------|
| Happy path | Correct status (200/201/204), body matches schema |
| Wrong method (e.g. DELETE on a GET route) | 405, not 500 / not executing |
| Missing required field | 400/422 with clear error |
| Wrong type / out-of-range / oversized | 400/422/413, never 500 |
| Extra unknown fields | Ignored or rejected — never bound to model (mass assignment) |
| Non-existent resource | 404 |
| No auth | 401 |
| Valid auth, wrong role/owner | 403 (or 404 to hide existence) |
| Content-Type mismatch | 415 or graceful 400 |
| Pagination limits | `limit=100000` capped; negative/zero handled |
| Headers | `Content-Type` correct, security headers present, no `X-Powered-By`/version leaks |
| Error format | Consistent, no stack traces, no SQL/ORM messages, no internal paths |
| Idempotency | PUT/DELETE repeated → same result; POST with idempotency key if supported |
| Response time | Record p50/p95 for each endpoint during functional run |

Status code semantics to verify: 200 OK, 201 Created (+ `Location`), 204 No Content, 400, 401,
403, 404, 405, 409 Conflict, 413, 415, 422, 429 (with `Retry-After`), 500 must never be
reachable by client input.

## 3. Auth, tokens & permissions

- Token missing / malformed / expired / signed with wrong key / `alg: none` (JWT) → 401
- Token expiry actually enforced (use a short-lived test token or adjust test clock)
- Refresh token: rotation, reuse detection, revocation on logout/password change
- JWT: check `exp`, `aud`, `iss` validated; no sensitive data in payload; strong secret (not `secret`, not committed to repo)
- API keys: not accepted in query string if avoidable (logged in proxies); scoped; revocable
- Per-object authorization on **every** endpoint that takes an ID (BOLA/IDOR) — test with user A's token on user B's resource
- Function-level authorization: lower role calling admin endpoints
- CORS: see security-testing.md

## 4. Data integrity, concurrency & transactions

- Create via API → read back via API **and** DB → values identical (precision, time zone, encoding)
- Parallel requests: fire N identical requests concurrently (e.g. redeem coupon, withdraw balance, book last seat) → invariants hold (no double spend, stock never negative). Use `concurrent.futures` or k6 with a small VU count on a test env.
- Partial failure: force an error in step 2 of a multi-step write → step 1 rolled back
- Integration failures: mock or stop 3rd-party → timeout handled, retries bounded, no duplicate side effects

## 5. Contract validation

If an OpenAPI spec exists, validate every response against it (`openapi-core`, `schemathesis`,
or `jsonschema`). Any mismatch between spec and reality is a defect (MEDIUM for type changes
that break clients, LOW for doc drift).

## 6. `scripts/run_tests.py` case format

JSON (or YAML if PyYAML is installed) list of cases:

```json
[
  {
    "id": "TC-API-001",
    "module": "Auth",
    "title": "Login with valid test credentials returns token",
    "type": "Positive",
    "method": "POST",
    "path": "/api/login",
    "headers": {"Content-Type": "application/json"},
    "json": {"email": "qa_user@example.test", "password": "${QA_USER_PASSWORD}"},
    "expect": {
      "status": 200,
      "json_has": ["token"],
      "headers_present": ["Content-Type"],
      "max_ms": 1500
    },
    "save": {"TOKEN": "token"}
  },
  {
    "id": "TC-API-002",
    "module": "Orders",
    "title": "Other user's order is not readable (IDOR)",
    "type": "Security",
    "method": "GET",
    "path": "/api/orders/${OTHER_USER_ORDER_ID}",
    "headers": {"Authorization": "Bearer ${TOKEN}"},
    "expect": {"status_in": [403, 404]}
  }
]
```

- `${VAR}` is replaced from environment variables, `--var KEY=VALUE`, or values saved by earlier cases (`save` maps a variable to a dotted JSON path in the response).
- Expectation keys: `status`, `status_in`, `json_has` (dotted paths must exist), `json_equals` (`{path: value}`), `body_contains`, `body_not_contains`, `headers_present`, `headers_absent`, `header_equals`, `max_ms`.
- `"skip": "reason"` marks a case SKIPPED; a case whose `${VAR}` cannot be resolved is BLOCKED.
- Output: `results.json` (one record per case with status, actual vs expected, timing) plus `evidence/<id>.txt` holding the full request and response.
- Secrets in evidence: the runner redacts `Authorization`, `Cookie`, `Set-Cookie` and `password`-like JSON fields.

## 7. Postman/Newman & schemathesis

```bash
npx newman run collection.json -e env.json --reporters cli,json \
    --reporter-json-export qa-audit-X/results/newman.json
# OpenAPI fuzzing — keep to safe methods on shared envs
pip install schemathesis
st run http://localhost:8000/openapi.json --checks all --method GET --hypothesis-max-examples 50 \
   --junit-xml qa-audit-X/results/schemathesis.xml
```
Only allow `--method POST/PUT/DELETE` fuzzing against a disposable test environment.
