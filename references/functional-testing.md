# Functional, UI/UX, Database, Compatibility & Regression Testing

## Contents
1. Test design techniques
2. Functional checklist
3. Authentication & session checklist
4. Role-based access checklist
5. UI/UX & accessibility checklist
6. Responsive / compatibility matrix
7. Database testing
8. Reliability & error recovery
9. Regression & integration
10. Automation patterns (Playwright)

---

## 1. Test design techniques

Apply these to every input and workflow; name the technique in the test case.

| Technique | Use for | Example |
|-----------|---------|---------|
| Equivalence partitioning | Any input field | Age: <0, 0–17, 18–120, >120, non-numeric |
| Boundary value analysis | Ranges, lengths, limits | Password min 8 → test 7, 8, 9; max 64 → 63, 64, 65 |
| Decision table | Business rules with combined conditions | Discount = member × cart total × coupon |
| State transition | Workflows with states | Order: draft → paid → shipped → delivered / cancelled; test illegal transitions |
| Error guessing | Known weak spots | Empty, whitespace-only, unicode, emoji, RTL text, 10k chars, leading zeros, null, duplicate submit |
| Use-case / scenario | End-to-end journeys | Register → verify email → login → purchase → logout |
| Pairwise | Many config combinations | Browser × OS × role × locale |

Test-case ID format: `TC-<MODULE>-<NNN>` (e.g. `TC-AUTH-001`, `TC-CART-014`).

## 2. Functional checklist (per feature)

- [ ] Every button, link, menu item does what its label says; no dead links (crawl and check status codes)
- [ ] Every form: required fields enforced client **and** server side; correct validation messages; success path persists data
- [ ] Positive case, negative case, boundaries, empty, max length, special characters, unicode
- [ ] Double-submit / rapid clicking does not create duplicates
- [ ] Browser back/forward/refresh mid-workflow behaves sensibly (no resubmission, no broken state)
- [ ] Calculations (totals, tax, discounts, currency rounding, dates/time zones) match the business rule
- [ ] Search, filter, sort, pagination: correct results, empty state, last page, page size changes
- [ ] File upload/download: allowed types, size limit, filename with spaces/unicode, corrupt file
- [ ] Notifications/emails triggered at the right time with correct content (use a test mailbox / mail catcher)
- [ ] Expected vs actual recorded for every executed case

## 3. Authentication & session

- [ ] Registration: valid, duplicate email/username (case-insensitive?), weak password rejected, email verification flow
- [ ] Login: valid, wrong password, unknown user (same generic message for both — no user enumeration), locked/disabled account
- [ ] Logout invalidates the session server-side (reuse old cookie/token after logout → must fail)
- [ ] Password reset: token single-use, expires, not leaked in URL referrers/logs, old sessions invalidated after reset
- [ ] Session timeout (idle and absolute); "remember me" behavior
- [ ] Session ID rotated after login (session fixation)
- [ ] Concurrent sessions policy (if defined)
- [ ] MFA flow if present: bypass by skipping step, code reuse, brute force limits

## 4. Role-based access

Build a **role × action matrix** (rows = actions/endpoints/pages, columns = roles incl. anonymous).
For each cell: expected (allow/deny) vs actual. Test by:
- Direct URL navigation to pages of a higher role
- Calling the API directly with a lower-role token (UI hiding a button is not access control)
- Changing IDs in URLs/bodies to another user's object (IDOR — see security-testing.md)
- Changing role/`isAdmin` fields in profile-update requests (mass assignment)

## 5. UI/UX & accessibility

- [ ] Layout: no overlap, clipping, overflow, misalignment, broken images, horizontal scroll on mobile
- [ ] Consistency: fonts, colors, spacing, button styles, terminology across pages
- [ ] States: loading, empty, error, success, disabled — all present and understandable
- [ ] Error messages are specific, human, and do not leak stack traces
- [ ] Navigation: current location obvious; breadcrumbs/back work; 404 page exists
- [ ] Accessibility (WCAG 2.2 AA): run axe-core; keyboard-only navigation, visible focus, labels on inputs, alt text, color contrast ≥ 4.5:1, headings in order, ARIA used correctly, form errors announced
- [ ] Console: no JS errors/warnings during normal use (capture with Playwright `page.on("console")`)

## 6. Responsive / compatibility matrix

| Viewport | Width × height |
|----------|----------------|
| Mobile S | 360 × 640 |
| Mobile L | 414 × 896 |
| Tablet | 768 × 1024 |
| Laptop | 1366 × 768 |
| Desktop | 1920 × 1080 |

Browsers: Chromium, Firefox, WebKit (Playwright covers all three). Record which were actually
run; real Safari/iOS/Android devices are NOT TESTED unless a device or cloud farm was available.
Desktop apps: list the OS versions actually tested. Mobile apps: emulator vs real device, OS versions.

## 7. Database testing

Use a **test database** only. Read schema from migrations/ORM models first.

- [ ] CRUD through the app matches DB state (query the DB after each operation)
- [ ] Constraints: NOT NULL, UNIQUE, FK, CHECK enforced at DB level, not only in the app
- [ ] Referential integrity: deleting a parent — cascade, restrict or orphan? Matches the rule?
- [ ] Indexes exist for columns used in WHERE/JOIN/ORDER BY of hot queries (`EXPLAIN`)
- [ ] Duplicates, orphans, nulls in required business fields (write SELECT checks; report counts)
- [ ] Transactions: a failure mid-operation rolls back fully (e.g. kill request mid-checkout)
- [ ] Concurrency: two simultaneous updates to the same row — lost update? Use optimistic locking?
- [ ] Migrations: run up and down on a clean DB and on a copy with data; idempotent?
- [ ] Least privilege: app DB user is not superuser/owner; no DDL rights in production config
- [ ] All queries parameterized (grep for string-built SQL — cross-check with security_scan.py)
- [ ] Sensitive columns (passwords, tokens, PII) hashed/encrypted as appropriate

## 8. Reliability & error recovery

- [ ] Network interruption mid-request (Playwright `context.set_offline(True)`): UI recovers, no data corruption
- [ ] Slow network (throttling): timeouts, spinners, no duplicate submissions on retry
- [ ] Backend dependency down (stop the DB/cache/3rd-party mock): graceful error, no stack trace, health endpoint reflects it
- [ ] Unexpected input to every endpoint (wrong types, extra fields, huge payloads) → 4xx, never 5xx
- [ ] Restart the service: state persists, sessions behave as designed
- [ ] Long-running use: memory stable (see performance-testing.md)

## 9. Regression & integration

- Run the project's existing test suite first; record pass/fail counts and coverage if available.
- Keep the automated suite you write in `automation/` so it can be re-run after fixes (= regression pack).
- Integrations: auth providers (OAuth/SSO), payment (sandbox/test mode **only**), email/SMS (sandbox/mail catcher), storage, external APIs — test success, failure, timeout and webhook replay/signature verification.
- Frontend ↔ backend: contract matches (field names, types, nullability, error format).

## 10. Automation pattern (Playwright, Python)

```python
# automation/test_ui_smoke.py  — run: pytest automation -q --base-url http://localhost:3000
import pytest
from playwright.sync_api import Page, expect

VIEWPORTS = [(360, 640), (768, 1024), (1920, 1080)]

@pytest.fixture
def errors(page: Page):
    errs = []
    page.on("console", lambda m: errs.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errs.append(str(e)))
    return errs

@pytest.mark.parametrize("w,h", VIEWPORTS)
def test_home_renders(page: Page, base_url, errors, w, h):
    page.set_viewport_size({"width": w, "height": h})
    resp = page.goto(base_url)
    assert resp.status < 400
    page.screenshot(path=f"evidence/home_{w}x{h}.png", full_page=True)
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"), "horizontal overflow"
    assert not errors, f"console errors: {errors}"

def test_login_invalid(page: Page, base_url):
    page.goto(f"{base_url}/login")
    page.fill("input[name=email]", "nobody@example.test")
    page.fill("input[name=password]", "wrong-password")
    page.click("button[type=submit]")
    expect(page.locator("body")).not_to_contain_text("Traceback")
    page.screenshot(path="evidence/TC-AUTH-002.png")
```

Accessibility with axe: `pip install axe-playwright-python`, then `Axe().run(page)` and record violations by impact.
Always save a screenshot named after the test-case ID for every failure.
