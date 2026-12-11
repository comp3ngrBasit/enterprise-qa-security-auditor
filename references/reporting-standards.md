# Reporting Standards

## Contents
1. Output folder layout
2. Test-case record & statuses
3. Defect record, severity & priority
4. Quality score
5. Security risk rating
6. Production readiness verdict
7. Writing style
8. generate_report.py inputs

---

## 1. Output folder layout

```
qa-audit-<YYYYMMDD-HHMM>/
├── QA_QC_Report.md / .pdf
├── Security_Audit_Report.md
├── Production_Readiness_Checklist.md
├── test_cases.xlsx / .csv
├── bug_register.xlsx / .csv
├── meta.json               # project info, scope, environment, authorization
├── test_cases.json         # all test cases (manual + automated) with status
├── findings.json           # all bugs & vulnerabilities
├── results/                # raw runner outputs (results.json, junit, newman, …)
├── security/               # security_scan.py output, audit tool JSON
├── performance/            # k6/locust/lighthouse output
├── automation/             # reusable test scripts + README
└── evidence/               # screenshots, request/response dumps, logs
```

## 2. Test-case record

```json
{"id": "TC-AUTH-001", "module": "Authentication", "title": "Login with valid credentials",
 "type": "Positive", "priority": "High", "preconditions": "Test user exists",
 "steps": "1. Open /login 2. Enter valid creds 3. Submit",
 "expected": "Redirect to dashboard", "actual": "Redirected to /dashboard",
 "status": "PASS", "evidence": "evidence/TC-AUTH-001.png", "bug_id": "", "automated": true,
 "notes": ""}
```
`type`: Positive | Negative | Boundary | Edge | Security | Performance | UI | Compatibility | Regression | Integration | Database | Accessibility.
`status`: PASS | FAIL | BLOCKED | SKIPPED | NOT TESTED. A FAIL must reference a `bug_id`.
`results.json` from `run_tests.py` is merged automatically by `generate_report.py`.

## 3. Defect record, severity & priority

Fields: `id, title, module, category (Functional|UI|API|Database|Security|Performance|Compatibility|Accessibility), severity, priority, description, steps (list), expected, actual, evidence, fix, status, retest`. Security adds `owasp, cwe, cvss, source`.

Priority (fix order — business urgency):
| Priority | Meaning |
|----------|---------|
| P1 | Fix before release / immediately |
| P2 | Fix in current cycle |
| P3 | Fix in a following release |
| P4 | Backlog / nice to have |

Severity and priority are independent (a typo on the home page can be LOW severity / P2).

Retest status values: `Not Retested`, `Retest Pass`, `Retest Fail`.

## 4. Quality score (0–100)

Computed by `generate_report.py`; explain it in the report.

```
pass_rate      = passed / executed                     (executed = PASS + FAIL)
coverage       = executed / total_cases
defect_penalty = 25*CRITICAL + 10*HIGH + 4*MEDIUM + 1*LOW   (open defects only, capped at 60)
score = round( 60*pass_rate + 20*coverage + 20 ) - defect_penalty, clamped to 0..100
```
Grades: 90–100 Excellent · 75–89 Good · 60–74 Fair · 40–59 Poor · <40 Critical.
If coverage < 50%, state that the score has low confidence.

## 5. Security risk rating

| Rating | Condition (open security findings) |
|--------|------------------------------------|
| CRITICAL | ≥ 1 CRITICAL |
| HIGH | ≥ 1 HIGH |
| MEDIUM | ≥ 1 MEDIUM |
| LOW | only LOW/INFO |
| NOT ASSESSED | security testing not performed |

## 6. Production readiness verdict

| Verdict | Rule |
|---------|------|
| **NOT READY** | Any open CRITICAL, or any open HIGH security finding, or core workflow FAIL, or coverage < 50% of P1/high-priority cases |
| **CONDITIONALLY READY** | No CRITICAL; open HIGH functional defects ≤ 2 with workarounds and an agreed fix plan; all P1 cases executed |
| **READY** | No open CRITICAL/HIGH; pass rate ≥ 95%; all P1 cases executed and passed; security risk LOW or MEDIUM with accepted risks |

The verdict is the auditor's recommendation; the release decision belongs to the owner.

## 7. Writing style

- Executive summary first: verdict, score, risk, counts, top risks — readable by a manager in 1 minute.
- Facts with evidence; separate *observed* from *inferred*. Use "Not tested — reason" rather than silence.
- Reproduction steps numbered and complete enough for a developer who wasn't there.
- Recommended fixes concrete (what to change, where), not "improve security".
- Never include real secrets or real user PII in the report; mask them.

## 8. `generate_report.py` inputs

Place in the audit dir:
- `meta.json` — `{"project","version","url","stack":[],"scope":"","out_of_scope":"","environment":"","authorization":"","tester":"","start","end","methodology":"","overview":""}`. Any missing key renders as "Not provided".
- `test_cases.json` — list of test-case records (section 2)
- `findings.json` — list of defect records (section 3)
- Optional: `results/results.json` (run_tests.py), `security/security_scan.json` (security_scan.py), `performance/summary.json` (`{"scenarios":[{"name","vus","duration","p50_ms","p95_ms","p99_ms","rps","error_rate","notes"}]}`), `sections.json` (`{"Functional Testing Results": "markdown…", ...}` free text per section), `retest.json`.

Scanner findings from `security_scan.json` are included in the security section; they are only
added to the bug register if copied into `findings.json` after verification.
