#!/usr/bin/env python3
"""
generate_report.py - build the QA/QC deliverables from an audit folder.

Reads (from --audit-dir; all optional except at least one data source):
  meta.json                  project/scope/environment/authorization info
  test_cases.json            manual + automated test-case records
  findings.json              verified bugs & vulnerabilities
  results/results.json       output of run_tests.py (merged into test cases by id)
  security/security_scan.json output of security_scan.py (listed as scanner leads)
  performance/summary.json   {"scenarios": [...]} measured performance results
  sections.json              {"<Report section title>": "markdown text", ...}
  retest.json                [{"id": "BUG-001", "result": "Retest Pass", "date": "...", "notes": "..."}]

Writes into --audit-dir:
  QA_QC_Report.md, QA_QC_Report.pdf, Security_Audit_Report.md, Production_Readiness_Checklist.md,
  test_cases.xlsx/.csv, bug_register.xlsx/.csv

Never invents data: anything missing is rendered as "Not provided" / "Not tested".

Usage:
  python generate_report.py --audit-dir qa-audit-20261211-1700 [--project "Name"] [--no-pdf]
  python generate_report.py --templates-only --out templates/   (rebuild the blank Excel templates)
"""
import argparse
import csv
import json
import os
import re
import sys
from datetime import datetime

STATUSES = ["PASS", "FAIL", "BLOCKED", "SKIPPED", "NOT TESTED"]
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
PRIORITIES = ["P1", "P2", "P3", "P4"]
BUG_STATUSES = ["Open", "In Progress", "Fixed - Retest Pass", "Fixed - Retest Fail", "Won't Fix", "Duplicate", "Closed"]
NP = "Not provided"

TC_COLS = [("id", "Test Case ID", 14), ("module", "Module", 16), ("title", "Title", 40), ("type", "Type", 13),
           ("priority", "Priority", 10), ("preconditions", "Preconditions", 26), ("steps", "Test Steps", 40),
           ("expected", "Expected Result", 34), ("actual", "Actual Result", 34), ("status", "Status", 12),
           ("bug_id", "Bug ID", 11), ("evidence", "Evidence", 26), ("automated", "Automated", 11),
           ("executed_at", "Executed At", 20), ("notes", "Notes / Reason", 30)]
BUG_COLS = [("id", "Bug ID", 11), ("title", "Title", 40), ("module", "Module", 16), ("category", "Category", 13),
            ("severity", "Severity", 11), ("priority", "Priority", 9), ("description", "Description", 40),
            ("steps", "Steps to Reproduce", 44), ("expected", "Expected Result", 30), ("actual", "Actual Result", 30),
            ("evidence", "Evidence", 26), ("fix", "Recommended Fix", 40), ("owasp", "OWASP", 22), ("cwe", "CWE", 11),
            ("cvss", "CVSS", 18), ("status", "Testing Status", 18), ("retest", "Retest Result", 15),
            ("reported", "Date Reported", 13)]


# ----------------------------------------------------------------------------- loading

def jload(path, default):
    if not os.path.isfile(path):
        return default
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def norm_status(s):
    s = (s or "NOT TESTED").strip().upper().replace("_", " ")
    return {"PASSED": "PASS", "FAILED": "FAIL", "SKIP": "SKIPPED", "NOT RUN": "NOT TESTED"}.get(s, s if s in STATUSES else "NOT TESTED")


def load_all(d):
    meta = jload(os.path.join(d, "meta.json"), {})
    cases = jload(os.path.join(d, "test_cases.json"), [])
    by_id = {c.get("id"): c for c in cases}
    for r in jload(os.path.join(d, "results", "results.json"), []):
        if r.get("id") in by_id:
            by_id[r["id"]].update({k: v for k, v in r.items() if v not in (None, "")})
        else:
            cases.append(r)
            by_id[r.get("id")] = r
    for c in cases:
        c["status"] = norm_status(c.get("status"))
    findings = jload(os.path.join(d, "findings.json"), [])
    for retest in jload(os.path.join(d, "retest.json"), []):
        for f in findings:
            if f.get("id") == retest.get("id"):
                f["retest"] = retest.get("result", "")
                f["retest_notes"] = f"{retest.get('date', '')} {retest.get('notes', '')}".strip()
    for f in findings:
        f["severity"] = (f.get("severity") or "INFO").upper()
        f.setdefault("status", "Open")
        f.setdefault("retest", "Not Retested")
    # link failed cases to findings that cite them (evidence path or explicit test_case field)
    for f in findings:
        refs = " ".join(str(f.get(k, "")) for k in ("evidence", "test_case", "test_cases"))
        for c in cases:
            if c.get("id") and not c.get("bug_id") and re.search(rf"\b{re.escape(c['id'])}\b", refs):
                c["bug_id"] = f.get("id")
    scan = jload(os.path.join(d, "security", "security_scan.json"), None)
    perf = jload(os.path.join(d, "performance", "summary.json"), None)
    sections = jload(os.path.join(d, "sections.json"), {})
    return meta, cases, findings, scan, perf, sections


# ----------------------------------------------------------------------------- metrics

def is_open(f):
    s = (f.get("status") or "Open").lower()
    return not (s.startswith("fixed - retest pass") or s in ("closed", "won't fix", "duplicate"))


def metrics(cases, findings, security_tested):
    counts = {s: sum(c["status"] == s for c in cases) for s in STATUSES}
    total = len(cases)
    executed = counts["PASS"] + counts["FAIL"]
    pass_rate = counts["PASS"] / executed if executed else 0.0
    coverage = executed / total if total else 0.0
    open_f = [f for f in findings if is_open(f)]
    sev = {s: sum(f["severity"] == s for f in open_f) for s in SEVERITIES}
    sev_all = {s: sum(f["severity"] == s for f in findings) for s in SEVERITIES}
    penalty = min(60, 25 * sev["CRITICAL"] + 10 * sev["HIGH"] + 4 * sev["MEDIUM"] + 1 * sev["LOW"])
    score = None
    if executed:
        score = max(0, min(100, round(60 * pass_rate + 20 * coverage + 20) - penalty))
    grade = ("N/A" if score is None else "Excellent" if score >= 90 else "Good" if score >= 75 else
             "Fair" if score >= 60 else "Poor" if score >= 40 else "Critical")
    sec_open = [f for f in open_f if (f.get("category") or "").lower() == "security" or f.get("id", "").startswith("VULN")]
    if not security_tested and not sec_open:
        risk = "NOT ASSESSED"
    else:
        risk = next((s for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"] if any(f["severity"] == s for f in sec_open)), "LOW")
    p1 = [c for c in cases if str(c.get("priority", "")).lower() in ("p1", "high", "critical")]
    p1_exec = [c for c in p1 if c["status"] in ("PASS", "FAIL")]
    p1_pass = [c for c in p1 if c["status"] == "PASS"]
    sec_high = any(f["severity"] in ("CRITICAL", "HIGH") for f in sec_open)
    if total == 0:
        verdict, why = "NOT ASSESSED", "No test cases were recorded."
    elif sev["CRITICAL"] or sec_high or coverage < 0.5 or (p1 and len(p1_exec) / len(p1) < 0.5):
        reasons = []
        if sev["CRITICAL"]:
            reasons.append(f"{sev['CRITICAL']} open CRITICAL defect(s)")
        if sec_high:
            reasons.append("open HIGH/CRITICAL security finding(s)")
        if coverage < 0.5:
            reasons.append(f"execution coverage only {coverage:.0%}")
        if p1 and len(p1_exec) / len(p1) < 0.5:
            reasons.append("fewer than half of high-priority cases executed")
        verdict, why = "NOT READY", "; ".join(reasons) + "."
    elif sev["HIGH"] <= 2 and (not p1 or len(p1_exec) == len(p1)) and (sev["HIGH"] or pass_rate < 0.95 or len(p1_pass) < len(p1)):
        verdict, why = "CONDITIONALLY READY", f"No CRITICAL issues; {sev['HIGH']} open HIGH defect(s); pass rate {pass_rate:.0%}. Release only with an agreed fix plan."
    elif sev["HIGH"] == 0 and pass_rate >= 0.95 and len(p1_pass) == len(p1) and risk in ("LOW", "MEDIUM", "NOT ASSESSED"):
        verdict, why = "READY", f"No open CRITICAL/HIGH defects; pass rate {pass_rate:.0%}; all high-priority cases passed."
        if risk == "NOT ASSESSED":
            verdict, why = "CONDITIONALLY READY", why + " Security was not assessed, so readiness is conditional on a security review."
    else:
        verdict, why = "NOT READY", f"{sev['HIGH']} open HIGH defects and/or high-priority cases not executed."
    return dict(counts=counts, total=total, executed=executed, pass_rate=pass_rate, coverage=coverage,
                sev_open=sev, sev_all=sev_all, penalty=penalty, score=score, grade=grade, risk=risk,
                verdict=verdict, verdict_reason=why, open=len(open_f))


# ----------------------------------------------------------------------------- markdown

def cell(v):
    if isinstance(v, list):
        v = " ".join(f"{i}. {s}" for i, s in enumerate(v, 1))
    if isinstance(v, bool):
        v = "Yes" if v else "No"
    return str(v if v not in (None, "") else "-").replace("|", "\\|").replace("\n", " ")


def table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(cell(x) for x in r) + " |" for r in rows]
    return "\n".join(out)


def section_text(sections, key, fallback):
    return sections.get(key) or fallback


def cases_for(cases, *types):
    t = {x.lower() for x in types}
    return [c for c in cases if str(c.get("type", "")).lower() in t or str(c.get("module", "")).lower() in t]


def case_table(rows):
    if not rows:
        return "_No test cases recorded for this area — **Not tested**._"
    return table(["ID", "Title", "Status", "Actual", "Bug"],
                 [[c.get("id"), c.get("title"), c["status"], (c.get("actual") or "")[:120], c.get("bug_id")] for c in rows])


def bug_block(f):
    steps = f.get("steps") or []
    if isinstance(steps, str):
        steps = [s for s in re.split(r"\n|(?:^|\s)\d+\.\s", steps) if s.strip()]
    L = [f"### {f.get('id')} — {f.get('title', '')}", "",
         table(["Field", "Value"], [
             ["Module", f.get("module")], ["Category", f.get("category")], ["Severity", f["severity"]],
             ["Priority", f.get("priority")], ["OWASP / CWE", f"{f.get('owasp', '-')} / {f.get('cwe', '-')}"] if f.get("owasp") or f.get("cwe") else ["OWASP / CWE", "-"],
             ["CVSS", f.get("cvss")], ["Status", f.get("status")], ["Retest", f.get("retest")]]), "",
         f"**Description:** {f.get('description') or NP}", "", "**Steps to reproduce:**", ""]
    L += [f"{i}. {s.strip()}" for i, s in enumerate(steps, 1)] or ["_Not provided_"]
    L += ["", f"**Expected:** {f.get('expected') or NP}", "", f"**Actual:** {f.get('actual') or NP}", "",
          f"**Evidence:** {f.get('evidence') or 'None attached'}", "", f"**Recommended fix:** {f.get('fix') or NP}", ""]
    return "\n".join(L)


def build_md(meta, cases, findings, scan, perf, sections, m, project):
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    g = lambda k: meta.get(k) or NP
    stack = meta.get("stack") or []
    sec_findings = [f for f in findings if (f.get("category") or "").lower() == "security" or f.get("id", "").startswith("VULN")]
    top = sorted([f for f in findings if is_open(f)], key=lambda f: SEVERITIES.index(f["severity"]))[:5]
    score_txt = f"{m['score']}/100 ({m['grade']})" if m["score"] is not None else "N/A (no executed tests)"
    L = [f"# QA/QC & Security Audit Report — {project}", "",
         f"Version: {g('version')} · Generated: {now} · Auditor: {meta.get('tester') or 'Enterprise QA & Security Auditor (AI-assisted)'}", "",
         "## 1. Executive Summary", "",
         table(["Metric", "Value"], [
             ["Final verdict", f"**{m['verdict']}**"], ["Overall quality score", score_txt],
             ["Security risk", m["risk"]], ["Test cases", m["total"]], ["Executed (pass+fail)", f"{m['executed']} ({m['coverage']:.0%} coverage)"],
             ["Pass rate (of executed)", f"{m['pass_rate']:.1%}" if m["executed"] else "N/A"],
             ["Open defects", f"{m['open']} (C {m['sev_open']['CRITICAL']} · H {m['sev_open']['HIGH']} · M {m['sev_open']['MEDIUM']} · L {m['sev_open']['LOW']} · I {m['sev_open']['INFO']})"]]),
         "", f"**Verdict rationale:** {m['verdict_reason']}", ""]
    if m["coverage"] < 0.5 and m["total"]:
        L += ["> ⚠ Less than half of the test cases were executed; the quality score has low confidence.", ""]
    if top:
        L += ["**Top risks:**", ""] + [f"- **{f['severity']}** {f.get('id')}: {f.get('title')}" for f in top] + [""]
    L += [section_text(sections, "Executive Summary", ""), "",
          "## 2. Application Overview", "", section_text(sections, "Application Overview", meta.get("overview") or NP), "",
          "## 3. Technology Stack", "", ("\n".join(f"- {s}" for s in stack) if stack else NP), "",
          "## 4. Testing Scope", "", f"**In scope:** {g('scope')}", "", f"**Out of scope:** {g('out_of_scope')}", "",
          f"**Authorization:** {g('authorization')}", "",
          "## 5. Testing Methodology", "", section_text(sections, "Testing Methodology", meta.get("methodology") or
             "Risk-based testing following the 12-step QA/QC workflow: recon, requirements analysis, inventory, test planning, "
             "test-case design (equivalence partitioning, boundary values, decision tables, state transitions, error guessing), "
             "manual and automated execution, OWASP-aligned security assessment, performance, compatibility and regression testing, "
             "evidence capture, defect classification, re-testing and final assessment."), "",
          "## 6. Test Environment", "", table(["Item", "Value"], [["Environment", g("environment")], ["Target URL", g("url")],
                                                                   ["Test window", f"{meta.get('start') or '-'} → {meta.get('end') or '-'}"]]), "",
          "## 7. Test Execution Summary", "",
          table(["Status", "Count", "% of total"], [[s, m["counts"][s], f"{(m['counts'][s] / m['total'] if m['total'] else 0):.0%}"] for s in STATUSES] +
                [["**Total**", m["total"], "100%"]]), ""]
    bys = {}
    for c in cases:
        bys.setdefault(c.get("module") or "General", {s: 0 for s in STATUSES})[c["status"]] += 1
    if bys:
        L += ["**By module:**", "", table(["Module"] + STATUSES, [[k] + [v[s] for s in STATUSES] for k, v in sorted(bys.items())]), ""]
    not_run = [c for c in cases if c["status"] in ("BLOCKED", "SKIPPED", "NOT TESTED")]
    if not_run:
        L += ["**Blocked / skipped / not tested (with reasons):**", "",
              table(["ID", "Title", "Status", "Reason"], [[c.get("id"), c.get("title"), c["status"], c.get("notes") or "Reason not recorded"] for c in not_run]), ""]
    area_map = [("8. Functional Testing Results", "Functional Testing Results", ("positive", "negative", "boundary", "edge", "functional")),
                ("9. UI/UX Testing Results", "UI/UX Testing Results", ("ui", "ux", "accessibility")),
                ("10. API Testing Results", "API Testing Results", ("api",)),
                ("11. Database Testing Results", "Database Testing Results", ("database", "db")),
                ("13. Performance Testing Results", "Performance Testing Results", ("performance",)),
                ("14. Compatibility Testing Results", "Compatibility Testing Results", ("compatibility",)),
                ("15. Regression & Integration Testing Results", "Regression Testing Results", ("regression", "integration"))]
    for title, key, types in area_map[:4]:
        L += [f"## {title}", "", section_text(sections, key, ""), "", case_table(cases_for(cases, *types)), ""]
    # security
    L += ["## 12. Cybersecurity Audit Results", "", f"**Security risk rating:** {m['risk']}", "",
          section_text(sections, "Cybersecurity Audit Results", ""), ""]
    if sec_findings:
        L += [table(["ID", "Severity", "Title", "OWASP", "CWE", "Status"],
                    [[f.get("id"), f["severity"], f.get("title"), f.get("owasp"), f.get("cwe"), f.get("status")] for f in sec_findings]), ""]
    else:
        L += ["_No verified security findings recorded._", ""]
    L += [case_table(cases_for(cases, "security")), ""]
    if scan:
        L += ["**Automated passive scan (security_scan.py) — unverified leads unless marked verified:**", "",
              table(["Severity", "Count"], [[s, scan.get("summary", {}).get(s, 0)] for s in SEVERITIES]), "",
              "Full list: `security/security_scan.md`.", ""]
    # performance
    L += [f"## {area_map[4][0]}", "", section_text(sections, area_map[4][1], "")]
    if perf and perf.get("scenarios"):
        L += ["", table(["Scenario", "VUs", "Duration", "p50 ms", "p95 ms", "p99 ms", "RPS", "Error rate", "Notes"],
                        [[s.get("name"), s.get("vus"), s.get("duration"), s.get("p50_ms"), s.get("p95_ms"), s.get("p99_ms"),
                          s.get("rps"), s.get("error_rate"), s.get("notes")] for s in perf["scenarios"]])]
    elif not cases_for(cases, "performance"):
        L += ["", "_Performance testing **not performed** — no measured results provided._"]
    L += ["", case_table(cases_for(cases, "performance")), ""]
    for title, key, types in area_map[5:]:
        L += [f"## {title}", "", section_text(sections, key, ""), "", case_table(cases_for(cases, *types)), ""]
    # bug register
    L += ["## 16. Bug & Vulnerability Register", "",
          "Severity: CRITICAL immediate security/system-breaking · HIGH major function/security · MEDIUM significant · LOW minor · INFO observation. "
          "Priority: P1 fix before release · P2 this cycle · P3 next release · P4 backlog.", ""]
    if findings:
        L += [table(["ID", "Title", "Module", "Severity", "Priority", "Status", "Retest"],
                    [[f.get("id"), f.get("title"), f.get("module"), f["severity"], f.get("priority"), f.get("status"), f.get("retest")]
                     for f in sorted(findings, key=lambda f: SEVERITIES.index(f["severity"]))]), "",
              table(["Severity", "Total", "Open"], [[s, m["sev_all"][s], m["sev_open"][s]] for s in SEVERITIES]), "",
              "## 17. Defect Details (reproduction steps, expected vs actual, evidence, fix)", ""]
        L += [bug_block(f) for f in sorted(findings, key=lambda f: SEVERITIES.index(f["severity"]))]
    else:
        L += ["_No defects recorded._", ""]
    ev_dir = os.path.join(meta.get("_dir", ""), "evidence")
    evid = sorted(os.listdir(ev_dir)) if os.path.isdir(ev_dir) else []
    L += ["## 18. Screenshots & Supporting Evidence", "",
          ("\n".join(f"- `evidence/{e}`" for e in evid) if evid else "_No evidence files in evidence/._"), "",
          "## 19. Retesting Results", ""]
    rt = [f for f in findings if f.get("retest") and f["retest"] != "Not Retested"]
    L += [table(["ID", "Title", "Retest result", "Notes"], [[f.get("id"), f.get("title"), f["retest"], f.get("retest_notes")] for f in rt])
          if rt else "_No fixes have been retested yet._", "",
          "## 20. Overall Quality Score", "",
          f"**{score_txt}**", "",
          "Formula: `round(60 × pass_rate + 20 × coverage + 20) − defect_penalty`, penalty = 25·CRITICAL + 10·HIGH + 4·MEDIUM + 1·LOW (open, capped at 60).", "",
          table(["Input", "Value"], [["Pass rate", f"{m['pass_rate']:.1%}"], ["Coverage", f"{m['coverage']:.1%}"], ["Defect penalty", m["penalty"]]]), "",
          "## 21. Security Risk Assessment", "", f"**{m['risk']}**", "", section_text(sections, "Security Risk Assessment", ""), "",
          "## 22. Production Readiness Assessment", "", section_text(sections, "Production Readiness Assessment", "See `Production_Readiness_Checklist.md`."), "",
          "## 23. Recommendations", "", section_text(sections, "Recommendations",
             "\n".join(f"- **{f.get('id')}** ({f['severity']}): {f.get('fix') or 'see defect details'}" for f in top) or NP), "",
          "## 24. Final QA/QC Verdict", "", f"# {m['verdict']}", "", m["verdict_reason"], "",
          "_This verdict is the auditor's recommendation based only on the tests executed and evidence listed above. "
          "Items marked Blocked, Skipped or Not tested were not verified._", ""]
    return "\n".join(L)


def build_security_md(meta, findings, scan, m, project):
    sec = [f for f in findings if (f.get("category") or "").lower() == "security" or f.get("id", "").startswith("VULN")]
    L = [f"# Cybersecurity Audit Report — {project}", "", f"Generated: {datetime.now():%Y-%m-%d %H:%M}", "",
         "## Rules of Engagement", "", table(["Item", "Value"], [["Scope", meta.get("scope") or NP], ["Out of scope", meta.get("out_of_scope") or NP],
                                                                   ["Authorization", meta.get("authorization") or NP], ["Environment", meta.get("environment") or NP]]), "",
         "Testing was non-destructive: no destructive payloads, no real user data accessed beyond minimal proof, no denial-of-service.", "",
         f"## Overall Security Risk: {m['risk']}", "",
         table(["Severity", "Count"], [[s, sum(f["severity"] == s for f in sec)] for s in SEVERITIES]), "",
         "## Verified Findings", ""]
    L += [bug_block(f) for f in sorted(sec, key=lambda f: SEVERITIES.index(f["severity"]))] or ["_None._"]
    if scan:
        L += ["", "## Automated Scan Leads (unverified unless stated)", "",
              table(["Severity", "Title", "Location", "Verified"],
                    [[x["severity"], x["title"], f"{x.get('file')}:{x.get('line')}" if x.get("line") else x.get("file"), "yes" if x.get("verified") else "no"]
                     for x in scan.get("findings", [])[:200]])]
    L += ["", "## OWASP Top 10 Coverage", "",
          "Mark each category Tested / Not tested in sections.json → \"OWASP Coverage\" if needed.", "",
          meta.get("owasp_coverage", "") or ""]
    return "\n".join(L)


def build_checklist(meta, cases, findings, scan, perf, m):
    def chk(ok, label, detail=""):
        mark = "x" if ok is True else " "
        tag = "" if ok in (True, False) else " _(not assessed)_"
        return f"- [{mark}] {label}{tag}" + (f" — {detail}" if detail else "")
    types = {str(c.get("type", "")).lower() for c in cases if c["status"] in ("PASS", "FAIL")}
    sec_open_high = any(is_open(f) and f["severity"] in ("CRITICAL", "HIGH") and ((f.get("category") or "").lower() == "security" or f.get("id", "").startswith("VULN")) for f in findings)
    L = ["# Production Readiness Checklist", "", f"Verdict: **{m['verdict']}** — {m['verdict_reason']}", "",
         chk(m["sev_open"]["CRITICAL"] == 0, "No open CRITICAL defects", str(m["sev_open"]["CRITICAL"])),
         chk(m["sev_open"]["HIGH"] == 0, "No open HIGH defects", str(m["sev_open"]["HIGH"])),
         chk(not sec_open_high if (scan or any("security" in t for t in types) or findings) else None, "No open HIGH/CRITICAL security findings"),
         chk(m["pass_rate"] >= 0.95 if m["executed"] else None, "Pass rate ≥ 95%", f"{m['pass_rate']:.1%}" if m["executed"] else ""),
         chk(m["coverage"] >= 0.9 if m["total"] else None, "≥ 90% of planned test cases executed", f"{m['coverage']:.0%}"),
         chk(True if "security" in types or scan else None, "Security assessment performed"),
         chk(True if (perf and perf.get("scenarios")) or "performance" in types else None, "Performance/load tested against targets"),
         chk(True if "compatibility" in types else None, "Cross-browser / device compatibility tested"),
         chk(True if "regression" in types else None, "Regression suite executed"),
         chk(True if "accessibility" in types else None, "Accessibility (WCAG 2.2 AA) checked"),
         chk(all(f.get("retest") == "Retest Pass" for f in findings if not is_open(f)) if findings else None, "All fixed defects retested"),
         chk(None, "Backups, monitoring, alerting and rollback plan verified", "confirm with ops team"),
         chk(None, "Secrets managed outside source; production config reviewed", "confirm"),
         ""]
    return "\n".join(L)


# ----------------------------------------------------------------------------- excel / csv

def _xl_styles():
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    thin = Side(style="thin", color="BFBFBF")
    return dict(
        head_font=Font(name="Arial", bold=True, color="FFFFFF", size=10),
        head_fill=PatternFill("solid", start_color="1F3864"),
        body_font=Font(name="Arial", size=10),
        title_font=Font(name="Arial", bold=True, size=14, color="1F3864"),
        border=Border(left=thin, right=thin, top=thin, bottom=thin),
        wrap=Alignment(wrap_text=True, vertical="top"),
        center=Alignment(horizontal="center", vertical="center", wrap_text=True),
    )


def _flatten(v):
    if isinstance(v, list):
        return "\n".join(f"{i}. {s}" for i, s in enumerate(v, 1))
    if isinstance(v, bool):
        return "Yes" if v else "No"
    return "" if v is None else v


def write_sheet_xlsx(path, sheet_title, cols, rows, validations, cond_col=None, cond_colors=None, legend=None,
                     summary=None, example=False):
    from openpyxl import Workbook
    from openpyxl.formatting.rule import CellIsRule
    from openpyxl.styles import Font, PatternFill
    from openpyxl.utils import get_column_letter
    from openpyxl.worksheet.datavalidation import DataValidation
    st = _xl_styles()
    wb = Workbook()
    ws = wb.active
    ws.title = sheet_title
    for j, (_, head, width) in enumerate(cols, 1):
        c = ws.cell(row=1, column=j, value=head)
        c.font, c.fill, c.alignment, c.border = st["head_font"], st["head_fill"], st["center"], st["border"]
        ws.column_dimensions[get_column_letter(j)].width = width
    ws.row_dimensions[1].height = 30
    for i, r in enumerate(rows, 2):
        for j, (key, _, _) in enumerate(cols, 1):
            c = ws.cell(row=i, column=j, value=_flatten(r.get(key)))
            c.font, c.alignment, c.border = st["body_font"], st["wrap"], st["border"]
            if example:
                c.font = Font(name="Arial", size=10, italic=True, color="7F7F7F")
    ws.freeze_panes = "B2"
    last = max(len(rows) + 1, 2)
    ws.auto_filter.ref = f"A1:{get_column_letter(len(cols))}{last}"
    max_row = 2000
    keys = [k for k, _, _ in cols]
    for key, options in validations.items():
        if key in keys:
            col = get_column_letter(keys.index(key) + 1)
            dv = DataValidation(type="list", formula1='"' + ",".join(options) + '"', allow_blank=True)
            dv.error, dv.errorTitle = "Pick a value from the list", "Invalid value"
            ws.add_data_validation(dv)
            dv.add(f"{col}2:{col}{max_row}")
    if cond_col and cond_col in keys:
        col = get_column_letter(keys.index(cond_col) + 1)
        for val, color in (cond_colors or {}).items():
            ws.conditional_formatting.add(f"{col}2:{col}{max_row}",
                                          CellIsRule(operator="equal", formula=[f'"{val}"'], fill=PatternFill("solid", start_color=color)))
    if summary:
        s = wb.create_sheet("Summary")
        s["A1"] = summary["title"]
        s["A1"].font = st["title_font"]
        s.column_dimensions["A"].width = 26
        s.column_dimensions["B"].width = 14
        s.column_dimensions["C"].width = 14
        for j, h in enumerate(["Value", "Count", "% of total"], 1):
            c = s.cell(row=3, column=j, value=h)
            c.font, c.fill, c.alignment, c.border = st["head_font"], st["head_fill"], st["center"], st["border"]
        col = get_column_letter(keys.index(summary["col"]) + 1)
        rng = f"'{sheet_title}'!${col}$2:${col}${max_row}"
        n = len(summary["values"])
        for i, v in enumerate(summary["values"], 4):
            s.cell(row=i, column=1, value=v)
            s.cell(row=i, column=2, value=f"=COUNTIF({rng},A{i})")
            s.cell(row=i, column=3, value=f"=IF($B${4 + n}=0,0,B{i}/$B${4 + n})").number_format = "0.0%"
        tot = 4 + n
        s.cell(row=tot, column=1, value="Total")
        s.cell(row=tot, column=2, value=f"=SUM(B4:B{tot - 1})")
        s.cell(row=tot, column=3, value=f"=IF(B{tot}=0,0,1)").number_format = "0.0%"
        for r in range(4, tot + 1):
            for j in range(1, 4):
                c = s.cell(row=r, column=j)
                c.border = st["border"]
                c.font = Font(name="Arial", size=10, bold=(r == tot))
        extra_row = tot + 2
        for label, formula in summary.get("extra", []):
            s.cell(row=extra_row, column=1, value=label).font = Font(name="Arial", size=10, bold=True)
            c = s.cell(row=extra_row, column=2, value=formula)
            c.font = Font(name="Arial", size=10)
            if "rate" in label.lower() or "%" in label:
                c.number_format = "0.0%"
            extra_row += 1
    if legend:
        lg = wb.create_sheet("How to use")
        lg.column_dimensions["A"].width = 110
        for i, line in enumerate(legend, 1):
            c = lg.cell(row=i, column=1, value=line)
            c.font = st["title_font"] if i == 1 else Font(name="Arial", size=10)
            c.alignment = st["wrap"]
    wb.save(path)


STATUS_COLORS = {"PASS": "C6EFCE", "FAIL": "FFC7CE", "BLOCKED": "FFEB9C", "SKIPPED": "D9D9D9", "NOT TESTED": "EDEDED"}
SEV_COLORS = {"CRITICAL": "FF7C80", "HIGH": "FFC7CE", "MEDIUM": "FFEB9C", "LOW": "DDEBF7", "INFO": "EDEDED"}


def write_test_cases(path_base, cases, example=False, legend=None):
    rows = sorted(cases, key=lambda c: str(c.get("id")))
    write_sheet_xlsx(path_base + ".xlsx", "Test Cases", TC_COLS, rows,
                     {"status": STATUSES, "priority": ["High", "Medium", "Low"],
                      "type": ["Positive", "Negative", "Boundary", "Edge", "Security", "Performance", "UI", "Accessibility",
                               "Compatibility", "Regression", "Integration", "Database", "API"],
                      "automated": ["Yes", "No"]},
                     cond_col="status", cond_colors=STATUS_COLORS, legend=legend, example=example,
                     summary={"title": "Test Execution Summary", "col": "status", "values": STATUSES,
                              "extra": [("Pass rate (of executed)", "=IF((B4+B5)=0,0,B4/(B4+B5))"),
                                        ("Execution coverage", "=IF(B9=0,0,(B4+B5)/B9)")]})
    with open(path_base + ".csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([h for _, h, _ in TC_COLS])
        for r in rows:
            w.writerow([_flatten(r.get(k)) for k, _, _ in TC_COLS])


def write_bugs(path_base, findings, example=False, legend=None):
    rows = sorted(findings, key=lambda f: (SEVERITIES.index(f.get("severity", "INFO")) if f.get("severity") in SEVERITIES else 9, str(f.get("id"))))
    write_sheet_xlsx(path_base + ".xlsx", "Bug Register", BUG_COLS, rows,
                     {"severity": SEVERITIES, "priority": PRIORITIES, "status": BUG_STATUSES,
                      "retest": ["Not Retested", "Retest Pass", "Retest Fail"],
                      "category": ["Functional", "UI", "API", "Database", "Security", "Performance", "Compatibility", "Accessibility"]},
                     cond_col="severity", cond_colors=SEV_COLORS, legend=legend, example=example,
                     summary={"title": "Defects by Severity", "col": "severity", "values": SEVERITIES,
                              "extra": [("Open (status = Open)", "=COUNTIF('Bug Register'!$P$2:$P$2000,\"Open\")"),
                                        ("Security defects", "=COUNTIF('Bug Register'!$D$2:$D$2000,\"Security\")")]})
    with open(path_base + ".csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([h for _, h, _ in BUG_COLS])
        for r in rows:
            w.writerow([_flatten(r.get(k)) for k, _, _ in BUG_COLS])


# ----------------------------------------------------------------------------- pdf

def md_to_pdf(md_text, pdf_path, title):
    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_LEFT
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import (PageBreak, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table,
                                        TableStyle)
    except ImportError:
        print("reportlab not installed - PDF skipped (pip install reportlab)")
        return False
    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontName="Helvetica", fontSize=9, leading=12, alignment=TA_LEFT)
    small = ParagraphStyle("s", parent=body, fontSize=7.5, leading=9.5)
    h = {1: ParagraphStyle("h1", parent=ss["Heading1"], fontSize=17, textColor=colors.HexColor("#1F3864"), spaceAfter=8),
         2: ParagraphStyle("h2", parent=ss["Heading2"], fontSize=13, textColor=colors.HexColor("#1F3864"), spaceBefore=10),
         3: ParagraphStyle("h3", parent=ss["Heading3"], fontSize=10.5, spaceBefore=8)}

    def inline(t):
        t = t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\\|", "|")
        t = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", t)
        t = re.sub(r"(?<![\w*])_(.+?)_(?![\w*])", r"<i>\1</i>", t)
        t = re.sub(r"`(.+?)`", r"<font face='Courier'>\1</font>", t)
        return t

    width = A4[0] - 30 * mm
    story, lines, i = [], md_text.split("\n"), 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("```"):
            j = i + 1
            buf = []
            while j < len(lines) and not lines[j].startswith("```"):
                buf.append(lines[j]); j += 1
            story.append(Preformatted("\n".join(buf), ParagraphStyle("code", fontName="Courier", fontSize=7.5, leading=9)))
            i = j + 1
            continue
        m = re.match(r"^(#{1,3})\s+(.*)", ln)
        if m:
            lvl = len(m.group(1))
            if lvl == 2 and story:
                story.append(Spacer(1, 4))
            story.append(Paragraph(inline(m.group(2)), h[lvl]))
        elif ln.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                if not re.match(r"^\|(\s*-+\s*\|)+\s*$", lines[i]):
                    cells = [c.strip() for c in re.split(r"(?<!\\)\|", lines[i].strip())[1:-1]]
                    rows.append(cells)
                i += 1
            if rows:
                n = max(len(r) for r in rows)
                st = small if n > 4 else body
                data = [[Paragraph(inline(c), st) for c in r + [""] * (n - len(r))] for r in rows]
                t = Table(data, colWidths=[width / n] * n, repeatRows=1)
                t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#DCE3F0")),
                                       ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#BFBFBF")),
                                       ("VALIGN", (0, 0), (-1, -1), "TOP")]))
                story += [t, Spacer(1, 5)]
            continue
        elif re.match(r"^\s*[-*]\s+\[[ x]\]\s+", ln):
            box = "☑" if "[x]" in ln else "☐"
            story.append(Paragraph(box + " " + inline(re.sub(r"^\s*[-*]\s+\[[ x]\]\s+", "", ln)), body))
        elif re.match(r"^\s*[-*]\s+", ln):
            story.append(Paragraph("• " + inline(re.sub(r"^\s*[-*]\s+", "", ln)), body))
        elif re.match(r"^\s*\d+\.\s+", ln):
            story.append(Paragraph(inline(ln.strip()), body))
        elif ln.startswith(">"):
            story.append(Paragraph("<i>" + inline(ln.lstrip("> ")) + "</i>", body))
        elif ln.strip():
            story.append(Paragraph(inline(ln), body))
        else:
            story.append(Spacer(1, 4))
        i += 1

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.grey)
        canvas.drawString(15 * mm, 10 * mm, title[:90])
        canvas.drawRightString(A4[0] - 15 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    SimpleDocTemplate(pdf_path, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm,
                      bottomMargin=17 * mm, title=title).build(story, onFirstPage=footer, onLaterPages=footer)
    return True


# ----------------------------------------------------------------------------- templates

TC_LEGEND = ["Test Cases template — how to use",
             "One row per test case. ID format TC-<MODULE>-<NNN> (e.g. TC-AUTH-001).",
             "Status must be one of: PASS, FAIL, BLOCKED, SKIPPED, NOT TESTED (dropdown). A FAIL must reference a Bug ID.",
             "BLOCKED / SKIPPED / NOT TESTED rows must give the reason in 'Notes / Reason'.",
             "Evidence: relative path to a screenshot / request-response dump in the evidence/ folder.",
             "Never mark PASS unless the test was actually executed and its expected result observed.",
             "Row 2 is an example (grey italics) — overwrite or delete it.",
             "The Summary sheet counts statuses automatically with formulas."]
BUG_LEGEND = ["Bug & Vulnerability Register — how to use",
              "One row per defect. IDs: BUG-NNN for functional/UI/API/DB, VULN-NNN for security findings.",
              "Severity: CRITICAL immediate security or system-breaking · HIGH major function/security · MEDIUM significant · LOW minor · INFO observation.",
              "Priority (fix order): P1 before release · P2 this cycle · P3 next release · P4 backlog.",
              "Steps to Reproduce must be complete enough for a developer who wasn't there. Mask any secrets or real personal data.",
              "Security rows: fill OWASP category, CWE and CVSS v3.1 vector/score where known.",
              "Testing Status tracks the defect lifecycle; Retest Result is set after a fix is re-tested.",
              "Row 2 is an example (grey italics) — overwrite or delete it."]
TC_EXAMPLE = {"id": "TC-AUTH-001", "module": "Authentication", "title": "Login fails with wrong password and shows a generic error",
              "type": "Negative", "priority": "High", "preconditions": "Test user qa_user@example.test exists",
              "steps": ["Open /login", "Enter qa_user@example.test and a wrong password", "Click Sign in"],
              "expected": "HTTP 401 / message 'Invalid email or password'; no hint whether the email exists",
              "actual": "Message 'Password incorrect for this account'", "status": "FAIL", "bug_id": "BUG-001",
              "evidence": "evidence/TC-AUTH-001.png", "automated": "Yes", "executed_at": "2026-01-15 10:42",
              "notes": "User enumeration possible"}
BUG_EXAMPLE = {"id": "VULN-001", "title": "Login error message reveals whether an account exists", "module": "Authentication",
               "category": "Security", "severity": "MEDIUM", "priority": "P2",
               "description": "The login form returns different messages for unknown email and wrong password, allowing account enumeration.",
               "steps": ["Open /login", "Submit unknown@example.test / any password → 'No account found'",
                         "Submit qa_user@example.test / wrong password → 'Password incorrect'"],
               "expected": "Identical generic message and similar response time for both cases",
               "actual": "Distinct messages reveal account existence", "evidence": "evidence/TC-AUTH-001.png",
               "fix": "Return a single generic message ('Invalid email or password') and equalize response timing.",
               "owasp": "A07:2021 Identification and Authentication Failures", "cwe": "CWE-204",
               "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N (5.3)", "status": "Open", "retest": "Not Retested",
               "reported": "2026-01-15"}


def build_templates(out):
    os.makedirs(out, exist_ok=True)
    write_test_cases(os.path.join(out, "test_cases"), [TC_EXAMPLE], example=True, legend=TC_LEGEND)
    write_bugs(os.path.join(out, "bug_report"), [BUG_EXAMPLE], example=True, legend=BUG_LEGEND)
    for ext in (".csv",):
        for n in ("test_cases", "bug_report"):
            p = os.path.join(out, n + ext)
            if os.path.exists(p):
                os.remove(p)
    print(f"templates written to {out}")


# ----------------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--audit-dir")
    ap.add_argument("--project")
    ap.add_argument("--no-pdf", action="store_true")
    ap.add_argument("--templates-only", action="store_true")
    ap.add_argument("--out", default="templates")
    a = ap.parse_args()
    if a.templates_only:
        build_templates(a.out)
        return
    if not a.audit_dir or not os.path.isdir(a.audit_dir):
        ap.error("--audit-dir must be an existing folder")
    d = a.audit_dir
    meta, cases, findings, scan, perf, sections = load_all(d)
    meta["_dir"] = d
    if not cases and not findings and not scan:
        sys.exit("No test_cases.json, results/results.json, findings.json or security scan found - nothing to report.")
    project = a.project or meta.get("project") or "Application"
    security_tested = bool(scan) or any(str(c.get("type", "")).lower() == "security" and c["status"] in ("PASS", "FAIL") for c in cases)
    m = metrics(cases, findings, security_tested)

    md = build_md(meta, cases, findings, scan, perf, sections, m, project)
    outputs = {}
    for name, content in (("QA_QC_Report.md", md),
                          ("Security_Audit_Report.md", build_security_md(meta, findings, scan, m, project)),
                          ("Production_Readiness_Checklist.md", build_checklist(meta, cases, findings, scan, perf, m))):
        p = os.path.join(d, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write(content)
        outputs[name] = p
    write_test_cases(os.path.join(d, "test_cases"), cases)
    write_bugs(os.path.join(d, "bug_register"), findings)
    if not a.no_pdf and md_to_pdf(md, os.path.join(d, "QA_QC_Report.pdf"), f"QA/QC & Security Audit Report — {project}"):
        outputs["QA_QC_Report.pdf"] = os.path.join(d, "QA_QC_Report.pdf")
    with open(os.path.join(d, "metrics.json"), "w") as f:
        json.dump(m, f, indent=2)
    print(f"Verdict: {m['verdict']} | score: {m['score']} ({m['grade']}) | security risk: {m['risk']}")
    print(f"Cases: {m['total']} " + " ".join(f"{k}={v}" for k, v in m["counts"].items()))
    print("Open defects: " + " ".join(f"{k}={v}" for k, v in m["sev_open"].items()))
    for p in list(outputs.values()) + [os.path.join(d, x) for x in ("test_cases.xlsx", "bug_register.xlsx")]:
        print("->", p)


if __name__ == "__main__":
    main()
