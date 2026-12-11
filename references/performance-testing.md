# Performance & Load Testing

## Contents
1. Safety rules
2. Test types
3. Metrics & default thresholds
4. Front-end performance
5. k6 template
6. Locust template
7. Database & resource profiling
8. Reporting results

---

## 1. Safety rules

- Default target: local or staging. **Never** load-test production without explicit written
  approval naming max virtual users, max RPS and duration — record it in the report.
- Start small (smoke: 1–2 VUs) and ramp; stop immediately on error rate > 10% or if the host
  becomes unresponsive.
- Never load-test third-party services (payments, email, OAuth). Mock them or exclude those calls.
- Use test accounts and data that can be cleaned up.

## 2. Test types

| Type | Purpose | Shape |
|------|---------|-------|
| Smoke | Script works, baseline numbers | 1–2 VUs, 1 min |
| Load | Expected normal/peak traffic | Ramp to target VUs, hold 10–30 min |
| Stress | Find the breaking point | Step up until errors/latency explode (non-prod only) |
| Spike | Sudden burst | 0 → N VUs in seconds |
| Soak / endurance | Memory leaks, degradation | Moderate load for 1–4 h (non-prod), watch memory |
| Concurrency | Race conditions | Many simultaneous identical writes |

If no traffic targets are given, ask; if none are known, use a modest default (e.g. 50 VUs) and
label it as an assumption.

## 3. Metrics & default thresholds

Record: p50/p90/p95/p99 response time, throughput (RPS), error rate, CPU, memory, DB connections,
slow queries. Defaults when no SLA exists (state they are defaults):

| Metric | Good | Acceptable | Poor |
|--------|------|------------|------|
| API p95 | < 300 ms | < 1000 ms | ≥ 1000 ms |
| Page LCP | < 2.5 s | < 4 s | ≥ 4 s |
| INP | < 200 ms | < 500 ms | ≥ 500 ms |
| CLS | < 0.1 | < 0.25 | ≥ 0.25 |
| TTFB | < 800 ms | < 1800 ms | ≥ 1800 ms |
| Error rate under load | < 0.1% | < 1% | ≥ 1% |

## 4. Front-end performance

```bash
npx lighthouse http://localhost:3000 --output=json --output=html \
    --output-path=qa-audit-X/performance/lighthouse --chrome-flags="--headless"
```
Run for mobile and desktop presets, 3 runs each, report the median. Note bundle sizes,
unoptimized images, render-blocking resources, and excessive requests.

## 5. k6 template

```javascript
// performance/load.js — k6 run performance/load.js -e BASE_URL=http://localhost:3000 --summary-export performance/k6-summary.json
import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  stages: [
    { duration: '1m', target: 10 },
    { duration: '3m', target: 50 },
    { duration: '1m', target: 0 },
  ],
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<1000'],
  },
};

const BASE = __ENV.BASE_URL;

export default function () {
  const r1 = http.get(`${BASE}/`);
  check(r1, { 'home 200': (r) => r.status === 200 });
  const r2 = http.get(`${BASE}/api/products?page=1`);
  check(r2, { 'products 200': (r) => r.status === 200 });
  sleep(1);
}
```

## 6. Locust template

```python
# performance/locustfile.py
# locust -f performance/locustfile.py --host http://localhost:3000 --headless -u 50 -r 5 -t 5m \
#        --csv performance/locust --html performance/locust.html
from locust import HttpUser, task, between

class WebUser(HttpUser):
    wait_time = between(1, 3)

    def on_start(self):
        self.client.post("/api/login", json={"email": "qa_user@example.test", "password": "<from env>"})

    @task(3)
    def browse(self):
        self.client.get("/api/products?page=1", name="/api/products")

    @task(1)
    def detail(self):
        self.client.get("/api/products/1", name="/api/products/:id")
```

## 7. Database & resource profiling

- Enable slow-query logging on the test DB (`log_min_duration_statement=200` Postgres; `slow_query_log` MySQL) during the load run; `EXPLAIN ANALYZE` the top offenders; flag sequential scans on large tables and N+1 patterns (many identical queries per request).
- Resource consumption: `docker stats`, `top`/`htop`, `ps -o rss`, Node `--inspect` heap snapshots, Python `tracemalloc`. Sample memory every 30 s during soak tests; a monotonic increase that doesn't plateau → suspected leak (report with the graph/data).
- Check connection pool exhaustion, thread pool saturation and queue backlogs.

## 8. Reporting results

For each scenario: configuration (VUs, duration, environment, hardware), raw output file path,
table of p50/p95/p99/RPS/error rate per endpoint, threshold pass/fail, bottlenecks with
evidence, recommendations (index X, cache Y, paginate Z). If load testing was not performed,
mark it NOT TESTED / SKIPPED with the reason — never estimate numbers.
