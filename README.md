<div align="center">

# Enterprise Application QA & Security Auditor

**An AI agent skill that runs an evidence-based QA, test-automation, performance and security audit, and delivers a report with a production-readiness verdict.**

![Agent Skill](https://img.shields.io/badge/Agent-Skill-6D28D9)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)
![OWASP](https://img.shields.io/badge/OWASP-Top%2010%20%C2%B7%20API%20Top%2010-000000?logo=owasp&logoColor=white)
[![License: MIT](https://img.shields.io/badge/License-MIT-lightgrey.svg)](LICENSE)

</div>

## Overview

A reusable agent skill that makes your AI assistant behave like an independent senior QA/QC, test-automation,
performance and application-security audit team. It runs an evidence-based, end-to-end
assessment of a web, mobile, desktop or API application and produces a professional report
package with a production-readiness verdict.

## What it does
- Follows a fixed 12-step QA/QC workflow (recon → plan → test design → execution → security →
  performance → evidence → classification → retest → assessment → report).
- Functional, UI/UX, accessibility, API, database, security (OWASP Top 10 / API Top 10),
  performance, compatibility, reliability and regression testing.
- Strict honesty rules: five distinct statuses (PASS / FAIL / BLOCKED / SKIPPED / NOT TESTED),
  no fabricated results, every defect backed by evidence.
- Safety rules: asks for authorization before active security tests, uses only
  non-destructive probes, never load-tests production without approval, never modifies the
  application's source during the audit.

## Folder layout
```
enterprise-qa-security-auditor/
├── SKILL.md                       # entry point: role, rules, workflow, deliverables
├── references/
│   ├── functional-testing.md      # functional, UI/UX, a11y, DB, compatibility, regression
│   ├── security-testing.md        # rules of engagement, OWASP checks with safe probes, CWE/CVSS
│   ├── api-testing.md             # endpoint checklist, auth/tokens, concurrency, case format
│   ├── performance-testing.md     # k6/Locust templates, thresholds, profiling
│   └── reporting-standards.md     # records, severity/priority, score, verdict rules
├── scripts/
│   ├── run_tests.py               # data-driven HTTP/API test runner with evidence capture
│   ├── security_scan.py           # passive secret/code/dependency/header/CORS/cookie scan
│   └── generate_report.py         # MD + PDF report, test-case & bug sheets, checklist
├── templates/
│   ├── test_cases.xlsx            # dropdowns, colour-coded status, formula summary sheet
│   ├── bug_report.xlsx            # bug & vulnerability register with severity summary
│   └── qa_report_template.md      # full report outline (all mandatory sections)
└── README.md
```

## Install
Copy this folder into your AI assistant's skills directory (the folder where it loads `SKILL.md`-based skills), or zip the folder with `SKILL.md` at its top level and upload it wherever your assistant accepts skill packages.

```bash
git clone https://github.com/comp3ngrBasit/enterprise-qa-security-auditor.git
```

**Excel templates:** `templates/test_cases.xlsx` and `templates/bug_report.xlsx` are included. To rebuild them:

```bash
pip install openpyxl reportlab
python scripts/generate_report.py --templates-only --out templates
```

## Requirements
Python 3.9+. Scripts use the standard library, plus `openpyxl` (Excel) and `reportlab` (PDF)
for `generate_report.py`: `pip install openpyxl reportlab`. Optional: `pyyaml`, `pip-audit`,
`npm`, Playwright, k6/Locust, Lighthouse.

## Quick start
```bash
AUDIT=qa-audit-$(date +%Y%m%d-%H%M); mkdir -p $AUDIT
python scripts/security_scan.py --src ./my-app --url http://localhost:3000 --out $AUDIT/security
python scripts/run_tests.py --cases $AUDIT/api_cases.json --base-url http://localhost:3000 --out $AUDIT/results
# add meta.json, test_cases.json, findings.json (formats in references/reporting-standards.md)
python scripts/generate_report.py --audit-dir $AUDIT --project "My App"
```

Example prompt once the skill is installed:
> Run a full QA and security audit of the app in this folder. It's our staging build; I own it
> and authorize non-destructive security testing. Test accounts: admin / user (passwords in .env.test).

## Limits
- Static and scanner findings are leads until verified; the skill labels them that way.
- Real devices, real Safari/iOS, and production load are only covered when access is provided.
- The verdict is a recommendation; the release decision belongs to the product owner.

## License

Released under the [MIT License](LICENSE).

## Author

**Abdul Basit**, AI/ML Engineer · [LinkedIn](https://www.linkedin.com/in/basit26) · [GitHub](https://github.com/comp3ngrBasit)
