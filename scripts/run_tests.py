#!/usr/bin/env python3
"""
run_tests.py - data-driven HTTP/API test runner for the QA & Security Auditor skill.

Executes test cases described in a JSON (or YAML, if PyYAML is installed) file against a
base URL, records PASS / FAIL / BLOCKED / SKIPPED per case, measures response time, and
saves full request/response evidence (with secrets redacted).

Standard library only. Case format: see references/api-testing.md section 6.

Usage:
  python run_tests.py --cases cases.json --base-url http://localhost:3000 --out qa-audit-X/results
  python run_tests.py --cases cases.json --base-url http://localhost:3000 --var USER=qa --var PASS=xyz
Options:
  --timeout SECONDS        per-request timeout (default 20)
  --insecure               do not verify TLS certificates (test environments with self-signed certs)
  --delay SECONDS          pause between requests (default 0.1) to stay gentle on the target
  --only ID[,ID]           run only these case IDs
Exit code: 0 if no FAIL, 1 if any FAIL, 2 on usage/input error.
"""
import argparse
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key", "proxy-authorization"}
SENSITIVE_KEYS = re.compile(r"pass(word)?|secret|token|api[_-]?key|otp|pin", re.I)


class Unresolved(Exception):
    pass


def load_cases(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if path.endswith((".yml", ".yaml")):
        try:
            import yaml  # type: ignore
        except ImportError:
            sys.exit("PyYAML not installed; use JSON or `pip install pyyaml`")
        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if isinstance(data, dict) and "cases" in data:
        data = data["cases"]
    if not isinstance(data, list):
        sys.exit("cases file must contain a list of cases (or {\"cases\": [...]})")
    return data


def substitute(obj, variables):
    if isinstance(obj, str):
        def rep(m):
            k = m.group(1)
            if k in variables:
                return str(variables[k])
            if k in os.environ:
                return os.environ[k]
            raise Unresolved(k)
        # whole-string variable keeps non-string types (e.g. numeric ids)
        m = VAR_RE.fullmatch(obj)
        if m and m.group(1) in variables and not isinstance(variables[m.group(1)], str):
            return variables[m.group(1)]
        return VAR_RE.sub(rep, obj)
    if isinstance(obj, list):
        return [substitute(x, variables) for x in obj]
    if isinstance(obj, dict):
        return {k: substitute(v, variables) for k, v in obj.items()}
    return obj


def get_path(data, path):
    cur = data
    for part in str(path).split("."):
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                raise KeyError(path)
        elif isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            raise KeyError(path)
    return cur


def redact_json(obj):
    if isinstance(obj, dict):
        return {k: ("***REDACTED***" if SENSITIVE_KEYS.search(k) else redact_json(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_json(x) for x in obj]
    return obj


def redact_headers(h):
    return {k: ("***REDACTED***" if k.lower() in SENSITIVE_HEADERS else v) for k, v in h.items()}


def redact_text(text):
    try:
        return json.dumps(redact_json(json.loads(text)), indent=2, ensure_ascii=False)
    except (ValueError, TypeError):
        return re.sub(r'("?(?:password|token|secret)"?\s*[:=]\s*)"?[^",&\s]+', r"\1***REDACTED***", text, flags=re.I)


def do_request(method, url, headers, body, timeout, ctx):
    req = urllib.request.Request(url, data=body, method=method.upper(), headers=headers)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read()
            status, rheaders = resp.status, dict(resp.headers.items())
    except urllib.error.HTTPError as e:
        raw = e.read()
        status, rheaders = e.code, dict(e.headers.items())
    ms = (time.perf_counter() - t0) * 1000
    return status, rheaders, raw.decode("utf-8", errors="replace"), ms


def evaluate(case_exp, status, headers, text, ms):
    failures = []
    lower_h = {k.lower(): v for k, v in headers.items()}
    body_json = None
    try:
        body_json = json.loads(text) if text else None
    except ValueError:
        pass

    if "status" in case_exp and status != case_exp["status"]:
        failures.append(f"status {status} != expected {case_exp['status']}")
    if "status_in" in case_exp and status not in case_exp["status_in"]:
        failures.append(f"status {status} not in {case_exp['status_in']}")
    for p in case_exp.get("json_has", []):
        try:
            get_path(body_json, p)
        except (KeyError, TypeError):
            failures.append(f"JSON path missing: {p}")
    for p, v in case_exp.get("json_equals", {}).items():
        try:
            got = get_path(body_json, p)
            if got != v:
                failures.append(f"{p} = {got!r}, expected {v!r}")
        except (KeyError, TypeError):
            failures.append(f"JSON path missing: {p}")
    for s in _aslist(case_exp.get("body_contains")):
        if s not in text:
            failures.append(f"body does not contain {s!r}")
    for s in _aslist(case_exp.get("body_not_contains")):
        if s in text:
            failures.append(f"body contains forbidden {s!r}")
    for h in case_exp.get("headers_present", []):
        if h.lower() not in lower_h:
            failures.append(f"header missing: {h}")
    for h in case_exp.get("headers_absent", []):
        if h.lower() in lower_h:
            failures.append(f"header should be absent: {h}: {lower_h[h.lower()]}")
    for h, v in case_exp.get("header_equals", {}).items():
        if lower_h.get(h.lower()) != v:
            failures.append(f"header {h} = {lower_h.get(h.lower())!r}, expected {v!r}")
    if "max_ms" in case_exp and ms > case_exp["max_ms"]:
        failures.append(f"response time {ms:.0f} ms > {case_exp['max_ms']} ms")
    return failures, body_json


def _aslist(x):
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cases", required=True)
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--out", default="results")
    ap.add_argument("--var", action="append", default=[], help="KEY=VALUE")
    ap.add_argument("--timeout", type=float, default=20)
    ap.add_argument("--delay", type=float, default=0.1)
    ap.add_argument("--insecure", action="store_true")
    ap.add_argument("--only")
    a = ap.parse_args()

    cases = load_cases(a.cases)
    variables = {}
    for kv in a.var:
        if "=" not in kv:
            sys.exit(f"--var needs KEY=VALUE, got {kv}")
        k, v = kv.split("=", 1)
        variables[k] = v
    only = set(a.only.split(",")) if a.only else None

    out = a.out
    ev_dir = os.path.join(os.path.dirname(os.path.abspath(out.rstrip("/"))), "evidence")
    os.makedirs(out, exist_ok=True)
    os.makedirs(ev_dir, exist_ok=True)
    ctx = ssl._create_unverified_context() if a.insecure else ssl.create_default_context()
    base = a.base_url.rstrip("/")

    results = []
    for case in cases:
        cid = case.get("id") or f"TC-AUTO-{len(results)+1:03d}"
        if only and cid not in only:
            continue
        rec = {
            "id": cid, "module": case.get("module", ""), "title": case.get("title", ""),
            "type": case.get("type", "API"), "priority": case.get("priority", "Medium"),
            "steps": f"{case.get('method', 'GET').upper()} {case.get('path', '/')}",
            "expected": json.dumps(case.get("expect", {}), ensure_ascii=False),
            "automated": True, "executed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        if case.get("skip"):
            rec.update(status="SKIPPED", actual="", notes=str(case["skip"]))
            results.append(rec)
            print(f"SKIPPED  {cid}  {case['skip']}")
            continue
        try:
            c = substitute(case, variables)
        except Unresolved as e:
            rec.update(status="BLOCKED", actual="", notes=f"unresolved variable ${{{e}}}")
            results.append(rec)
            print(f"BLOCKED  {cid}  missing variable {e}")
            continue

        method = c.get("method", "GET").upper()
        url = base + c.get("path", "/")
        if c.get("params"):
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(c["params"])
        headers = dict(c.get("headers", {}))
        body = None
        if "json" in c:
            body = json.dumps(c["json"]).encode()
            headers.setdefault("Content-Type", "application/json")
        elif "data" in c:
            body = (c["data"] if isinstance(c["data"], str) else urllib.parse.urlencode(c["data"])).encode()
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        headers.setdefault("User-Agent", "qa-audit-runner/1.0")

        try:
            status, rh, text, ms = do_request(method, url, headers, body, a.timeout, ctx)
        except Exception as e:  # network error, timeout, refused
            rec.update(status="BLOCKED", actual=f"request error: {e}", notes="target unreachable or timed out")
            results.append(rec)
            print(f"BLOCKED  {cid}  {e}")
            continue

        failures, body_json = evaluate(c.get("expect", {}), status, rh, text, ms)
        for var, path in c.get("save", {}).items():
            try:
                variables[var] = get_path(body_json, path)
            except (KeyError, TypeError):
                failures.append(f"could not save {var} from {path}")

        ev_path = os.path.join(ev_dir, f"{cid}.txt")
        with open(ev_path, "w", encoding="utf-8") as f:
            f.write(f"# {cid} - {rec['title']}\n# executed {rec['executed_at']}\n\n")
            f.write(f"REQUEST\n{method} {url}\n")
            for k, v in redact_headers(headers).items():
                f.write(f"{k}: {v}\n")
            if body:
                f.write("\n" + redact_text(body.decode(errors="replace")) + "\n")
            f.write(f"\nRESPONSE ({ms:.0f} ms)\nHTTP {status}\n")
            for k, v in redact_headers(rh).items():
                f.write(f"{k}: {v}\n")
            f.write("\n" + redact_text(text)[:20000] + "\n")
            f.write("\nRESULT: " + ("PASS" if not failures else "FAIL\n- " + "\n- ".join(failures)) + "\n")

        rec.update(
            status="FAIL" if failures else "PASS",
            actual=f"HTTP {status}, {ms:.0f} ms" + ("; " + "; ".join(failures) if failures else ""),
            response_ms=round(ms, 1), http_status=status,
            evidence=os.path.relpath(ev_path, os.path.dirname(ev_dir)),
            notes="",
        )
        results.append(rec)
        print(f"{rec['status']:<8} {cid}  {status}  {ms:.0f}ms" + (f"  -> {failures[0]}" if failures else ""))
        time.sleep(a.delay)

    out_file = os.path.join(out, "results.json")
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    counts = {s: sum(r["status"] == s for r in results) for s in ("PASS", "FAIL", "BLOCKED", "SKIPPED")}
    print(f"\n{len(results)} cases: " + ", ".join(f"{k} {v}" for k, v in counts.items()))
    print(f"results -> {out_file}\nevidence -> {ev_dir}")
    sys.exit(1 if counts["FAIL"] else 0)


if __name__ == "__main__":
    main()
