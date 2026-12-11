# QA/QC & Security Audit Report — {{PROJECT_NAME}}

| | |
|---|---|
| Version / build | {{VERSION}} |
| Report date | {{DATE}} |
| Auditor | {{AUDITOR}} |
| Audit window | {{START}} → {{END}} |
| Report status | Draft / Final |

> Fill every section. If a section was not tested, write **Not tested — reason**. Never leave a
> section silently empty and never estimate results that were not measured.

## 1. Executive Summary
| Metric | Value |
|---|---|
| **Final verdict** | READY / CONDITIONALLY READY / NOT READY |
| Overall quality score | {{SCORE}}/100 ({{GRADE}}) |
| Security risk | CRITICAL / HIGH / MEDIUM / LOW / NOT ASSESSED |
| Test cases (total / executed) | {{TOTAL}} / {{EXECUTED}} |
| Pass rate (of executed) | {{PASS_RATE}} |
| Open defects | C {{n}} · H {{n}} · M {{n}} · L {{n}} · I {{n}} |

**Top risks:** 1–5 bullets, most severe first.
**Key recommendation:** one or two sentences.

## 2. Application Overview
Purpose, users, main workflows, user roles.

## 3. Technology Stack
Frontend · Backend · Database · Infrastructure/hosting · Auth provider · Third-party integrations.

## 4. Testing Scope
- **In scope:** modules, platforms, environments
- **Out of scope:** and why
- **Authorization for security testing:** who authorized, what is permitted, date

## 5. Testing Methodology
Approach (risk-based), techniques (EP, BVA, decision tables, state transitions, error guessing),
standards (OWASP Top 10, OWASP API Top 10, WSTG, ASVS L2, WCAG 2.2 AA), tools used with versions.

## 6. Test Environment
| Item | Value |
|---|---|
| Environment | local / staging / production (read-only) |
| URL / build | |
| Browsers / devices / OS | (only those actually tested) |
| Test accounts / roles | (names only — no passwords) |
| Test data | |

## 7. Test Execution Summary
| Status | Count | % |
|---|---|---|
| PASS | | |
| FAIL | | |
| BLOCKED | | |
| SKIPPED | | |
| NOT TESTED | | |
| **Total** | | 100% |

By-module breakdown, and a table of every BLOCKED / SKIPPED / NOT TESTED case with its reason.

## 8. Functional Testing Results
## 9. UI/UX Testing Results
## 10. API Testing Results
## 11. Database Testing Results
## 12. Cybersecurity Audit Results
Rules of engagement · OWASP category coverage (Tested / Not tested) · verified findings · scanner leads (marked unverified).
## 13. Performance Testing Results
Scenario table (VUs, duration, p50/p95/p99, RPS, error rate) · bottlenecks · resource usage.
## 14. Compatibility Testing Results
Browser × OS × device matrix actually executed.
## 15. Regression & Integration Testing Results

## 16. Bug & Vulnerability Register
| ID | Title | Module | Severity | Priority | Status | Retest |
|---|---|---|---|---|---|---|

Severity: CRITICAL · HIGH · MEDIUM · LOW · INFO. Priority: P1 · P2 · P3 · P4.

## 17. Defect Details
For each defect:

### {{BUG_ID}} — {{TITLE}}
| Field | Value |
|---|---|
| Module | |
| Category | |
| Severity / Priority | |
| OWASP / CWE / CVSS | (security only) |
| Testing status | |

**Description:**
**Steps to reproduce:** 1. … 2. … 3. …
**Expected result:**
**Actual result:**
**Evidence:** `evidence/...`
**Recommended fix:**

## 18. Screenshots & Supporting Evidence
List of evidence files with the test/bug they support.

## 19. Retesting Results
| ID | Fix version | Retest date | Result | Notes |
|---|---|---|---|---|

## 20. Overall Quality Score
Score, grade, and the formula inputs (pass rate, coverage, defect penalty). State confidence.

## 21. Security Risk Assessment
Rating, rationale, most likely attack paths, business impact.

## 22. Production Readiness Assessment
Checklist results (see `Production_Readiness_Checklist.md`).

## 23. Recommendations
Prioritized, concrete actions (P1 first).

## 24. Final QA/QC Verdict
**READY / CONDITIONALLY READY / NOT READY** — one paragraph rationale.

_The verdict reflects only the tests executed and evidence listed. Blocked, skipped and not-tested
items were not verified. The release decision rests with the product owner._
