# WEB_VULN Architecture

Last updated: 2026-12-30

## Repository Layout

| Path | Role |
|---|---|
| `spa_browser.py` | Optional Playwright headless-browser passive SPA crawler capturing live XHR/fetch APIs and rendered forms/links under `ProgramPolicy` (lazy-imported) |
| `diff_reports.py` | Run-to-run diff monitor comparing baseline vs current audit JSON reports and optional endpoint inventories (`--fail-on-new` CI gating) |
| `endpoint_discovery.py` | Passive API endpoint inventory builder from OpenAPI 3 / Swagger 2 specs, inline/external JS bundles, and HTML forms (exports JSON inventory + GET-only `endpoints.txt`) |
| `access_control.py` | Two-role access-control, privilege-escalation, parameterized IDOR/BOLA (`--test-ids`), and method-gated JSON API request diffing (`--requests-spec`) |
| `policy.py` | `ProgramPolicy`, `validate_policy()`, `RateLimiter`, `AuditLogger` (JSONL), `ScopeViolationError`, and hop-by-hop `safe_request()` enforcing exact/wildcard scope, exclusions, methods, rate limits, researcher headers, and env-var auth |
| `examples/program_policy.example.json` & `examples/test_ids.example.json` | Editable HackerOne/Bugcrowd program rules & user-owned test ID templates |
| `scanner.py` | Unified policy-enforced CLI (`--url`, `--policy`, `--mode passive|safe`, `--depth`, `--max-pages`, `--threads`, `--rate-limit`, `--output`, `--output-dir`) |
| `scanner_engine.py` | Backwards-compatible `VulnerabilityScanner` wrapper delegating to `scanner.run_audit()` |
| `crawler.py` | Iterative BFS `WebCrawler` with `robots.txt` support, URL canonicalization, `max_pages` cap, and single-pass `PageSnapshot` capture |
| `form_extractor.py` | Single-pass HTML form parser (`parse_forms_from_html`) with per-form `has_csrf_field` detection |
| `vuln_plugins.py` | Structured `Finding` dataclass (`cvss_vector`, `curl_repro`, `http_evidence`), deduplication, passive checks, and `safe`-mode checks (CORS/null/preflight, OAuth/OIDC, local JWT hygiene, GraphQL introspection, soft-404-filtered metadata, open-redirect & reflection canaries) |
| `spa_scanner.py` | CLI-driven passive SPA analyzer reusing `ProgramPolicy` and `vuln_plugins` |
| `reporter.py` | Hardened multi-format exporter: JSON, CSV (formula-safe), HTML (Jinja2 `autoescape=True`), PDF (wrapped table), HackerOne/Bugcrowd Markdown draft, and SARIF 2.1.0 |
| `templates/report_template.html` | Escaped HTML report template with severity badges and summary cards |
| `payloads/__init__.py` | Safe-only flattened loader blocking intrusive/destructive subcategories by default |
| `tests/` | 50 offline unit & local-loopback integration tests covering policy guards, pre-flight validation, JSONL audit logging, GraphQL introspection, curl/CVSS helpers, SARIF 2.1.0 export, method-gated request specs, optional Playwright guard, crawler normalization, redirect retention, IDOR/privesc, CORS null/preflight, OAuth/OIDC/JWT hygiene, OpenAPI auth gaps, secret/header redaction, report escaping, and full end-to-end pipeline execution |
| `requirements.txt` / `README.md` | Dependency list and usage guide |

## Upgrade Roadmap

1. **Phase 1 — Two-Role Access Control Diff (`access_control.py`)**: **Done**
2. **Phase 2 — JS Bundle & OpenAPI/Swagger Endpoint Inventory (`endpoint_discovery.py`)**: **Done**
3. **Phase 3 — Run-to-Run Diff Monitoring (`diff_reports.py`)**: **Done**
4. **Phase 4 — Sanitized HTTP Evidence Logs & Local Integration Tests**: **Done**

## Notes

- All network requests in `scanner.py`, `crawler.py`, `spa_scanner.py`, and safe active checks route through `policy.safe_request()`.
- CLI flags passed alongside `--policy` can only tighten limits (never widen scope or escalate `scan_mode` beyond the policy file).
- Secrets/auth tokens are read from environment variables specified in the policy file (`auth_header_env`, `cookie_env`), never stored in code or policy JSON.
- `test_vulnerabilities_safe.py` remains untouched as a standalone helper.
