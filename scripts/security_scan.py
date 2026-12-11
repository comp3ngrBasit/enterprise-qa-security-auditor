#!/usr/bin/env python3
"""
security_scan.py - PASSIVE, non-destructive security checks for an authorized audit.

Static (--src): regex secret scan (masked output), risky-code patterns (injection sinks,
unsafe deserialization, weak crypto, XSS sinks, debug config), dependency audit via
pip-audit / npm audit when available.

Dynamic (--url): a handful of ordinary GET/OPTIONS requests only:
  - security headers, version disclosure
  - cookie flags (Secure / HttpOnly / SameSite)
  - CORS behaviour for an untrusted Origin (one request)
  - HTTP -> HTTPS redirect
  - optional --check-exposed: GET of well-known sensitive paths (/.git/HEAD, /.env, ...)
No payloads, no fuzzing, no brute force. Only run --url against targets you are authorized to test.

Static findings are leads that need manual verification; every finding carries
"verified": false until a human/agent confirms it.

Usage:
  python security_scan.py --src ./project --out qa-audit-X/security
  python security_scan.py --url https://staging.example.com --check-exposed --out qa-audit-X/security
Outputs: security_scan.json and security_scan.md in --out.
"""
import argparse
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

SKIP_DIRS = {".git", "node_modules", "vendor", "venv", ".venv", "env", "__pycache__", "dist", "build",
             ".next", ".nuxt", "target", "coverage", ".idea", ".vscode", "bower_components", ".tox",
             ".mypy_cache", ".pytest_cache", "Pods", ".gradle"}
TEXT_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".go", ".rb", ".php",
            ".cs", ".swift", ".dart", ".vue", ".svelte", ".html", ".htm", ".erb", ".ejs", ".hbs", ".twig",
            ".jinja", ".j2", ".yml", ".yaml", ".json", ".xml", ".properties", ".ini", ".cfg", ".conf",
            ".toml", ".env", ".sh", ".sql", ".tf", ".gradle", ".config", ".txt", ".md"}
MAX_FILE = 2_000_000

SECRET_RULES = [
    ("AWS access key ID", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b", "CRITICAL"),
    ("Private key block", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----", "CRITICAL"),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", "CRITICAL"),
    ("Slack token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", "HIGH"),
    ("Stripe live secret key", r"\b(sk|rk)_live_[A-Za-z0-9]{20,}\b", "CRITICAL"),
    ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b", "HIGH"),
    ("AI provider API key (sk-...)", r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{32,}\b", "HIGH"),
    ("JWT", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "MEDIUM"),
    ("DB connection string with password", r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^:\s/'\"]+:[^@\s'\"]{3,}@", "HIGH"),
    ("Hard-coded credential assignment",
     r"""(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b\s*[:=]\s*['"][^'"\s]{8,}['"]""",
     "MEDIUM"),
]
PLACEHOLDER = re.compile(r"(?i)(example|changeme|change_me|your[_-]|xxx+|dummy|placeholder|<|\$\{|process\.env|os\.environ|getenv|test|sample|fake|\*\*\*)")

CODE_RULES = [
    # (title, regex, severity, owasp, cwe, file-extension filter or None)
    ("Possible SQL built by string concatenation/format",
     r"""(?i)(?:execute|query|raw|cursor\.execute|\.query)\s*\(\s*(?:f['"]|['"][^'"]*(?:SELECT|INSERT|UPDATE|DELETE)[^'"]*['"]\s*(?:\+|%|\.format))""",
     "HIGH", "A03:2021 Injection", "CWE-89", None),
    ("Template-literal SQL with interpolation",
     r"""(?i)(?:query|execute|raw)\s*\(\s*`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{""",
     "HIGH", "A03:2021 Injection", "CWE-89", None),
    ("eval()/new Function() usage", r"""(?<![\w.])(?:eval|new\s+Function)\s*\(""", "MEDIUM", "A03:2021 Injection", "CWE-95",
     {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".php", ".rb"}),
    ("Shell execution with shell=True", r"""subprocess\.\w+\([^)]*shell\s*=\s*True""", "MEDIUM", "A03:2021 Injection", "CWE-78", {".py"}),
    ("os.system / child_process.exec", r"""(?:os\.system|os\.popen|child_process\.exec(?!File)|\bexec\s*\(\s*req\.)\s*\(?""", "MEDIUM",
     "A03:2021 Injection", "CWE-78", {".py", ".js", ".ts", ".mjs", ".cjs"}),
    ("Unsafe deserialization", r"""(?:pickle\.loads?|yaml\.load\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)|marshal\.loads|unserialize\s*\(|ObjectInputStream)""",
     "HIGH", "A08:2021 Software and Data Integrity Failures", "CWE-502", None),
    ("Raw HTML sink (XSS risk)", r"""(?:dangerouslySetInnerHTML|\.innerHTML\s*=|v-html\s*=|\|\s*safe\b|html_safe|mark_safe\(|bypassSecurityTrust)""",
     "MEDIUM", "A03:2021 Injection (XSS)", "CWE-79", None),
    ("Unescaped Blade output {!! !!} (XSS risk)", r"""\{!!.*!!\}""", "MEDIUM", "A03:2021 Injection (XSS)", "CWE-79", {".php"}),
    ("Weak hash algorithm (MD5/SHA1)", r"""(?i)(?:hashlib\.(?:md5|sha1)\(|createHash\(\s*['"](?:md5|sha1)['"]|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"|\bmd5\s*\()""",
     "LOW", "A02:2021 Cryptographic Failures", "CWE-328", None),
    ("Insecure randomness for security values", r"""Math\.random\(\)""", "LOW", "A02:2021 Cryptographic Failures", "CWE-338",
     {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}),
    ("TLS verification disabled", r"""(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|InsecureSkipVerify\s*:\s*true)""",
     "MEDIUM", "A02:2021 Cryptographic Failures", "CWE-295", None),
    ("Debug mode enabled", r"""(?:^|\s)(?:DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True|APP_DEBUG\s*=\s*true)""",
     "MEDIUM", "A05:2021 Security Misconfiguration", "CWE-489", None),
    ("Permissive CORS configuration", r"""(?:Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*|origin\s*:\s*(?:true|['"]\*['"])|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|allow_origins\s*=\s*\[\s*['"]\*)""",
     "MEDIUM", "A05:2021 Security Misconfiguration", "CWE-942", None),
    ("Mass assignment from request body", r"""(?:\.create\(\s*req\.body\s*\)|\.update\(\s*req\.body\s*\)|Object\.assign\([^,]+,\s*req\.body\)|->fill\(\s*\$request->all\(\)|\*\*request\.(?:json|data|POST))""",
     "MEDIUM", "API3:2023 Broken Object Property Level Authorization", "CWE-915", None),
    ("JWT verification disabled / alg none", r"""(?i)(?:verify_signature['"]?\s*:\s*False|algorithms\s*=\s*\[\s*['"]none['"]|jwt\.decode\([^)]*verify\s*=\s*False)""",
     "HIGH", "A07:2021 Identification and Authentication Failures", "CWE-347", None),
]

SEC_HEADERS = {
    "content-security-policy": ("MEDIUM", "Add a restrictive Content-Security-Policy (default-src 'self'; object-src 'none'; frame-ancestors 'none')."),
    "strict-transport-security": ("MEDIUM", "Send Strict-Transport-Security: max-age=31536000; includeSubDomains over HTTPS."),
    "x-content-type-options": ("LOW", "Send X-Content-Type-Options: nosniff."),
    "referrer-policy": ("LOW", "Send Referrer-Policy: strict-origin-when-cross-origin (or stricter)."),
    "permissions-policy": ("INFO", "Send a Permissions-Policy restricting unused features (camera, geolocation, ...)."),
}
EXPOSED_PATHS = ["/.git/HEAD", "/.env", "/.DS_Store", "/server-status", "/phpinfo.php", "/actuator/env",
                 "/actuator/heapdump", "/config.json", "/backup.zip", "/.svn/entries", "/web.config", "/debug"]


def mask(s):
    s = s.strip()
    return (s[:4] + "****" + f"(len {len(s)})") if len(s) > 4 else "****"


def iter_files(root):
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            p = os.path.join(dp, fn)
            ext = os.path.splitext(fn)[1].lower()
            if ext in TEXT_EXT or fn.startswith(".env") or fn in {"Dockerfile", "docker-compose.yml"}:
                try:
                    if os.path.getsize(p) <= MAX_FILE and not os.path.islink(p):
                        yield p, ext
                except OSError:
                    pass


def scan_source(root):
    findings, n_files = [], 0
    compiled_secrets = [(t, re.compile(r), s) for t, r, s in SECRET_RULES]
    compiled_code = [(t, re.compile(r, re.M), s, o, c, e) for t, r, s, o, c, e in CODE_RULES]
    for path, ext in iter_files(root):
        n_files += 1
        rel = os.path.relpath(path, root)
        try:
            with open(path, encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except OSError:
            continue
        is_lock = os.path.basename(path) in {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock"}
        for i, line in enumerate(lines, 1):
            if len(line) > 5000:
                continue
            if not is_lock:
                specific_hit = False
                for title, rx, sev in compiled_secrets:
                    for m in rx.finditer(line):
                        val = m.group(0)
                        if title.startswith("Hard-coded") and (specific_hit or PLACEHOLDER.search(val)):
                            continue
                        specific_hit = True
                        if "test" in rel.lower() or "example" in rel.lower() or "fixture" in rel.lower():
                            sev_eff = "LOW"
                        else:
                            sev_eff = sev
                        findings.append(dict(type="secret", title=f"Exposed secret: {title}", severity=sev_eff,
                                             owasp="A02:2021 Cryptographic Failures / A05 Misconfiguration",
                                             cwe="CWE-798", file=rel, line=i, match=mask(val), verified=False,
                                             fix="Remove from source and history, rotate the credential, load from env/secret manager."))
            if ext in {".md", ".txt", ".json"}:
                continue
            for title, rx, sev, owasp, cwe, exts in compiled_code:
                if exts and ext not in exts:
                    continue
                if rx.search(line):
                    findings.append(dict(type="code", title=title, severity=sev, owasp=owasp, cwe=cwe, file=rel,
                                         line=i, match=line.strip()[:160], verified=False,
                                         fix="Review manually; see references/security-testing.md for the safe pattern."))
    # .env files committed
    for name in (".env", ".env.production", ".env.prod"):
        p = os.path.join(root, name)
        if os.path.isfile(p):
            gi = os.path.join(root, ".gitignore")
            ignored = os.path.isfile(gi) and re.search(rf"(?m)^\s*/?{re.escape(name)}\s*$|^\s*\.env\*?\s*$", open(gi, errors="ignore").read())
            findings.append(dict(type="config", title=f"{name} file present in project" + ("" if ignored else " and not in .gitignore"),
                                 severity="LOW" if ignored else "HIGH", owasp="A05:2021 Security Misconfiguration",
                                 cwe="CWE-538", file=name, line=0, match="", verified=False,
                                 fix="Keep secrets out of the repo; add .env to .gitignore; commit only .env.example."))
    return findings, n_files


def run_tool(cmd, cwd, timeout=300):
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return p.stdout
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"__error__ {e}"


def dependency_audit(root, out_dir):
    results = []
    req = os.path.join(root, "requirements.txt")
    if os.path.isfile(req):
        if shutil.which("pip-audit"):
            raw = run_tool(["pip-audit", "-r", req, "-f", "json"], root)
            with open(os.path.join(out_dir, "pip-audit.json"), "w") as f:
                f.write(raw)
            try:
                data = json.loads(raw)
                deps = data.get("dependencies", data) if isinstance(data, dict) else data
                for d in deps:
                    for v in d.get("vulns", []):
                        results.append(dict(type="dependency", title=f"{d['name']} {d.get('version','')}: {v.get('id')}",
                                            severity="HIGH", owasp="A06:2021 Vulnerable and Outdated Components",
                                            cwe="CWE-1104", file="requirements.txt", line=0,
                                            match=", ".join(v.get("aliases", [])), verified=False,
                                            fix=f"Upgrade to {', '.join(v.get('fix_versions', [])) or 'a patched version'}."))
            except ValueError:
                results.append(dict(type="tool", title="pip-audit output could not be parsed", severity="INFO", file="requirements.txt", line=0, match=raw[:200], verified=False, fix=""))
        else:
            results.append(dict(type="tool", title="pip-audit not installed - Python dependency audit NOT TESTED", severity="INFO",
                                file="requirements.txt", line=0, match="pip install pip-audit", verified=True, fix=""))
    if os.path.isfile(os.path.join(root, "package-lock.json")):
        if shutil.which("npm"):
            raw = run_tool(["npm", "audit", "--json", "--package-lock-only"], root)
            with open(os.path.join(out_dir, "npm-audit.json"), "w") as f:
                f.write(raw)
            try:
                data = json.loads(raw)
                for name, v in (data.get("vulnerabilities") or {}).items():
                    sev = {"critical": "CRITICAL", "high": "HIGH", "moderate": "MEDIUM", "low": "LOW"}.get(v.get("severity"), "INFO")
                    fix = v.get("fixAvailable")
                    results.append(dict(type="dependency", title=f"npm: {name} ({v.get('range','')})", severity=sev,
                                        owasp="A06:2021 Vulnerable and Outdated Components", cwe="CWE-1104",
                                        file="package-lock.json", line=0,
                                        match=", ".join(str(x.get("title", x)) if isinstance(x, dict) else str(x) for x in v.get("via", []))[:200],
                                        verified=False, fix="npm audit fix" if fix else "No automatic fix; review advisory."))
            except ValueError:
                results.append(dict(type="tool", title="npm audit output could not be parsed (network blocked?)", severity="INFO",
                                    file="package-lock.json", line=0, match=raw[:200], verified=False, fix=""))
    elif os.path.isfile(os.path.join(root, "package.json")):
        results.append(dict(type="tool", title="package.json without package-lock.json - npm audit NOT TESTED", severity="INFO",
                            file="package.json", line=0, match="", verified=True, fix="Commit a lockfile; run npm audit."))
    return results


def http(method, url, headers=None, insecure=False, timeout=15):
    ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), NoRedirect)
    req = urllib.request.Request(url, method=method, headers={"User-Agent": "qa-audit-passive/1.0", **(headers or {})})
    try:
        r = opener.open(req, timeout=timeout)
        return r.status, r.headers, r.read(4096)
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read(4096) if e.fp else b""


def scan_url(url, insecure, check_exposed):
    f = []
    obs = {}

    def add(title, sev, owasp, cwe, match, fix):
        f.append(dict(type="dynamic", title=title, severity=sev, owasp=owasp, cwe=cwe, file=url, line=0,
                      match=match, verified=True, fix=fix))
    try:
        status, h, _ = http("GET", url, insecure=insecure)
    except Exception as e:
        return [dict(type="tool", title=f"Target unreachable: {e}", severity="INFO", file=url, line=0, match="",
                     verified=True, fix="Dynamic checks BLOCKED.")], {"reachable": False}
    obs["status"] = status
    obs["headers"] = {k: v for k, v in h.items() if k.lower() not in ("set-cookie",)}
    hl = {k.lower(): v for k, v in h.items()}
    https = url.lower().startswith("https://")
    for name, (sev, fix) in SEC_HEADERS.items():
        if name == "strict-transport-security" and not https:
            continue
        if name not in hl:
            add(f"Missing security header: {name}", sev, "A05:2021 Security Misconfiguration", "CWE-693", "", fix)
    if "x-frame-options" not in hl and "frame-ancestors" not in hl.get("content-security-policy", ""):
        add("No clickjacking protection (X-Frame-Options / CSP frame-ancestors)", "MEDIUM",
            "A05:2021 Security Misconfiguration", "CWE-1021", "", "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'.")
    for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        if name in hl and re.search(r"\d", hl[name]):
            add(f"Version disclosure in {name} header", "LOW", "A05:2021 Security Misconfiguration", "CWE-200",
                f"{name}: {hl[name]}", "Remove or genericize version headers.")
        elif name == "x-powered-by" and name in hl:
            add("Technology disclosure in X-Powered-By header", "INFO", "A05:2021 Security Misconfiguration", "CWE-200",
                f"x-powered-by: {hl[name]}", "Remove X-Powered-By.")
    # cookies
    for c in h.get_all("Set-Cookie") or []:
        name = c.split("=", 1)[0].strip()
        low = c.lower()
        missing = [flag for flag, ok in (("Secure", "secure" in low or not https),
                                         ("HttpOnly", "httponly" in low), ("SameSite", "samesite" in low)) if not ok]
        if missing:
            sessionish = re.search(r"(?i)sess|sid|auth|token|jwt", name)
            add(f"Cookie '{name}' missing {', '.join(missing)}", "MEDIUM" if sessionish else "LOW",
                "A07:2021 Identification and Authentication Failures", "CWE-614" if "Secure" in missing else "CWE-1004",
                f"{name}=****; " + "; ".join(p.strip() for p in c.split(";")[1:]),
                "Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies.")
    # CORS
    evil = "https://qa-audit-untrusted-origin.example"
    try:
        _, ch, _ = http("GET", url, headers={"Origin": evil}, insecure=insecure)
        acao, acac = ch.get("Access-Control-Allow-Origin"), (ch.get("Access-Control-Allow-Credentials") or "").lower()
        obs["cors"] = {"acao": acao, "acac": acac}
        if acao == evil and acac == "true":
            add("CORS reflects arbitrary Origin with credentials", "HIGH", "A05:2021 Security Misconfiguration", "CWE-942",
                f"ACAO: {acao}; ACAC: true", "Allow-list trusted origins; never reflect Origin when credentials are allowed.")
        elif acao == evil:
            add("CORS reflects arbitrary Origin", "MEDIUM", "A05:2021 Security Misconfiguration", "CWE-942",
                f"ACAO: {acao}", "Use an explicit allow-list of origins.")
        elif acao == "*":
            add("CORS allows any origin (*)", "LOW", "A05:2021 Security Misconfiguration", "CWE-942",
                "ACAO: *", "Acceptable only for truly public, unauthenticated resources.")
        _, ch2, _ = http("GET", url, headers={"Origin": "null"}, insecure=insecure)
        if ch2.get("Access-Control-Allow-Origin") == "null":
            add("CORS allows 'null' origin", "MEDIUM", "A05:2021 Security Misconfiguration", "CWE-942",
                "ACAO: null", "Do not allow the null origin.")
    except Exception as e:
        obs["cors_error"] = str(e)
    # HTTP -> HTTPS
    if https:
        try:
            st, rh, _ = http("GET", "http://" + url.split("://", 1)[1], insecure=insecure, timeout=8)
            loc = rh.get("Location", "")
            if not (300 <= st < 400 and loc.lower().startswith("https://")):
                add("HTTP does not redirect to HTTPS", "MEDIUM", "A02:2021 Cryptographic Failures", "CWE-319",
                    f"HTTP {st} Location={loc}", "Redirect all HTTP to HTTPS (301) and enable HSTS.")
        except Exception:
            obs["http_redirect"] = "port 80 not reachable (not a finding)"
    else:
        host = url.split("://", 1)[1].split("/")[0].split(":")[0]
        if host not in ("localhost", "127.0.0.1", "[::1]") and not host.endswith((".localhost", ".test")):
            add("Target served over plain HTTP", "HIGH", "A02:2021 Cryptographic Failures", "CWE-319", url,
                "Serve only over HTTPS.")
    # exposed paths
    if check_exposed:
        base = url.rstrip("/")
        exposed = []
        for p in EXPOSED_PATHS:
            try:
                st, rh, body = http("GET", base + p, insecure=insecure, timeout=8)
            except Exception:
                continue
            text = body.decode("utf-8", "ignore")
            hit = st == 200 and (
                (p == "/.git/HEAD" and text.startswith("ref:")) or
                (p == "/.env" and re.search(r"(?m)^[A-Z_]+=", text)) or
                (p not in ("/.git/HEAD", "/.env") and len(body) > 0 and "<!doctype html" not in text.lower()[:200]))
            exposed.append({"path": p, "status": st, "hit": bool(hit)})
            if hit:
                sev = "CRITICAL" if p in ("/.env", "/.git/HEAD", "/actuator/heapdump") else "HIGH"
                add(f"Sensitive path exposed: {p}", sev, "A05:2021 Security Misconfiguration", "CWE-538",
                    f"HTTP {st}, {len(body)} bytes (content not stored)", "Block access to this path at the web server / remove the file.")
        obs["exposed_paths_checked"] = exposed
    return f, obs


SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def write_md(path, report):
    L = [f"# Passive Security Scan", "",
         f"- Generated: {report['generated']}", f"- Source: {report.get('src') or 'not scanned'}",
         f"- Target URL: {report.get('url') or 'not scanned'}", f"- Files scanned: {report.get('files_scanned', 0)}", "",
         "> Static and scanner findings are **unverified leads** until confirmed manually. Dynamic findings come from "
         "observed HTTP responses.", "", "## Summary", "", "| Severity | Count |", "|---|---|"]
    for s in SEV_ORDER:
        L.append(f"| {s} | {report['summary'].get(s, 0)} |")
    L += ["", "## Findings", "", "| # | Severity | Title | Location | OWASP / CWE | Verified |", "|---|---|---|---|---|---|"]
    for i, x in enumerate(report["findings"], 1):
        loc = f"{x['file']}:{x['line']}" if x.get("line") else x.get("file", "")
        L.append(f"| {i} | {x['severity']} | {x['title']} | `{loc}` | {x.get('owasp','')} {x.get('cwe','')} | {'yes' if x.get('verified') else 'no'} |")
    L += ["", "## Details", ""]
    for i, x in enumerate(report["findings"], 1):
        L += [f"### {i}. [{x['severity']}] {x['title']}", f"- Location: `{x['file']}`" + (f" line {x['line']}" if x.get('line') else ""),
              f"- Match: `{x.get('match','')}`" if x.get("match") else "", f"- Fix: {x.get('fix','')}", ""]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(l for l in L if l is not None))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--src")
    ap.add_argument("--url")
    ap.add_argument("--out", default="security")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification (self-signed test envs)")
    ap.add_argument("--check-exposed", action="store_true", help="GET a short list of well-known sensitive paths")
    ap.add_argument("--no-deps", action="store_true", help="skip dependency audit")
    a = ap.parse_args()
    if not a.src and not a.url:
        ap.error("give --src and/or --url")
    os.makedirs(a.out, exist_ok=True)
    report = {"generated": datetime.now(timezone.utc).isoformat(timespec="seconds"), "src": a.src, "url": a.url,
              "findings": [], "observations": {}}
    if a.src:
        if not os.path.isdir(a.src):
            sys.exit(f"--src not a directory: {a.src}")
        fnd, n = scan_source(a.src)
        report["files_scanned"] = n
        report["findings"] += fnd
        if not a.no_deps:
            report["findings"] += dependency_audit(a.src, a.out)
    if a.url:
        fnd, obs = scan_url(a.url, a.insecure, a.check_exposed)
        report["findings"] += fnd
        report["observations"] = obs
    report["findings"].sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), x.get("file", ""), x.get("line", 0)))
    report["summary"] = {s: sum(1 for x in report["findings"] if x["severity"] == s) for s in SEV_ORDER}
    jp, mp = os.path.join(a.out, "security_scan.json"), os.path.join(a.out, "security_scan.md")
    with open(jp, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False, default=str)
    write_md(mp, report)
    print("Findings: " + ", ".join(f"{k} {v}" for k, v in report["summary"].items()))
    print(f"-> {jp}\n-> {mp}")


if __name__ == "__main__":
    main()
