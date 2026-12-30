# Authorized Web Security & Bug Bounty Auditor

Policy-enforced, passive/safe-canary web security auditing and triage-ready reporting designed for authorized HackerOne, Bugcrowd, and internal security assessments.

## Features

- **Program Policy & Scope Guard (`policy.py`)**: Enforces exact/wildcard `in_scope_hosts`, `out_of_scope_hosts`, `out_of_scope_paths` regexes, `allowed_methods` (default read-only `GET`/`HEAD`/`OPTIONS`), `allowed_schemes`, `rate_limit_rps`, `robots.txt`, custom researcher headers, hop-by-hop redirect validation, and optional append-only JSONL `AuditLogger` (`--audit-log`).
- **Optional Passive SPA Browser Capture (`spa_browser.py`)**: Lazy-imported Playwright crawler (`--browser-spa`) that renders JS-heavy SPAs passively and logs live XHR/fetch API routes under `ProgramPolicy` (zero overhead when unused).
- **High-Impact Safe Checks (`vuln_plugins.py`, `access_control.py`, `endpoint_discovery.py`)**:
  - Parameterized IDOR/BOLA (`--test-ids`) & privilege-escalation path diffing across authorized test accounts.
  - CORS untrusted Origin, `null` Origin, and `OPTIONS` preflight checks across pages and discovered APIs.
  - OAuth missing `state` + `redirect_uri` canary, OIDC discovery audit, local JWT hygiene check, OpenAPI sensitive unauthenticated-operation audit, and read-only GraphQL introspection (`GET`, plus `POST` if allowed).
- **Triage-Ready Reports (`reporter.py`)**: Exports JSON, CSV (formula-safe), HTML (Jinja2 `autoescape=True`), PDF (wrapped table), HackerOne/Bugcrowd-ready Markdown drafts (with redacted HTTP exchanges, sanitized `curl` repro commands, and indicative CVSS 3.1 vectors), and **SARIF 2.1.0** (for GitHub Code Scanning / IDE viewers).
- **Single-Pass Iterative Crawler (`crawler.py`)**: BFS crawler capturing page snapshots (status, headers, cookies, forms, inline/external JS references) without double-fetching.
- **Low-Noise Safe Checks (`vuln_plugins.py`)**:
  - Passive: security headers, cookie flags, per-form CSRF field audit, redacted client-side JS secret hygiene, DOM sink review (marked for manual review).
  - Safe mode (`scan_mode: "safe"`): synthetic-Origin CORS check, soft-404-filtered source map & OpenAPI/Swagger checks, canary open-redirect `Location` validation, and inert alphanumeric reflection checks.
- **Run-to-Run Diff Monitor (`diff_reports.py`)**: Compares baseline vs current JSON reports (and optional endpoint inventories) to surface only new findings, severity changes, resolved items, and newly discovered endpoints.
- **Endpoint Inventory Builder (`endpoint_discovery.py`)**: Extracts in-scope routes/methods/parameters from OpenAPI 3/Swagger 2 specs, inline/external JS bundles, and HTML forms into `endpoints_inventory.json` and a GET-only `endpoints.txt` ready for `access_control.py`.
- **Two-Role Access-Control Differ (`access_control.py`)**: Compares read-only `GET` responses across two or more authorized test accounts (`auth_profiles` backed strictly by environment variables) while ignoring volatile JSON keys/CSRF tokens and stripping global auth headers for unauthenticated baselines.
- **Hardened Multi-Format Reports (`reporter.py`)**: Exports JSON, CSV (formula-injection protected), HTML (Jinja2 `autoescape=True`), PDF (wrapped table cells), and HackerOne/Bugcrowd-ready Markdown drafts.
- **CLI SPA Analyzer (`spa_scanner.py`)**: Policy-aware passive analysis for single-page apps.

## Quick Start

1. Activate your virtual environment and install dependencies (or install editable console scripts `webvuln-scan`, `webvuln-discover`, `webvuln-access`, `webvuln-diff`, `webvuln-policy`, `webvuln-spa`):
   ```powershell
   .\myenv\Scripts\Activate.ps1
   pip install -r requirements.txt
   # Optional editable install for CLI shortcuts:
   # pip install -e .
   ```
2. Copy and edit [examples/program_policy.example.json](examples/program_policy.example.json) with the exact rules from your authorized HackerOne/Bugcrowd program.
3. Supply optional test-account auth via environment variables (`BOUNTY_AUTH_HEADER`, `BOUNTY_COOKIE`) instead of hardcoding secrets.
4. Run a passive audit:
   ```powershell
   python scanner.py --policy my_program_policy.json --output my_audit
   ```
5. Review the generated `.md`, `.html`, `.json`, `.csv`, and `.pdf` reports in `reports/`. Verify every finding manually and confirm program eligibility before submitting.

## Endpoint Discovery + Two-Role Access-Control Diff (Optional)

Build an in-scope endpoint inventory from JS bundles and OpenAPI/Swagger specs (reusing crawled pages/JS in a single pass with `--discover-endpoints`):

```powershell
.\myenv\Scripts\python.exe scanner.py --policy my_program_policy.json --discover-endpoints --output my_audit
```

Or run `endpoint_discovery.py` standalone, then feed the generated `endpoints.txt` into `access_control.py`:

```powershell
.\myenv\Scripts\python.exe endpoint_discovery.py --policy my_program_policy.json --output endpoints
$env:BOUNTY_OWNER_AUTH = "Bearer <owner-test-token>"
$env:BOUNTY_VIEWER_AUTH = "Bearer <viewer-test-token>"
.\myenv\Scripts\python.exe access_control.py --policy my_program_policy.json --endpoints reports/endpoints.txt --baseline owner --compare viewer anon
```

## Run-to-Run Diff Monitoring (Optional)

```powershell
.\myenv\Scripts\python.exe diff_reports.py --baseline reports/old_audit.json --current reports/new_audit.json --baseline-inventory reports/old_endpoints.json --current-inventory reports/new_endpoints.json --output release_diff
```

## Optional Headless SPA & Audit Log

Install Playwright only if you want `--browser-spa` live JS-rendered capture (it automatically uses your already-installed **Chrome** or **Edge** — no separate Chromium download required):

```powershell
pip install playwright
```

Validate your policy & env vars before sending any traffic:

```powershell
.\myenv\Scripts\python.exe scanner.py --policy my_program_policy.json --check-policy
```

Run a full bounty-preset audit with endpoint discovery, JSONL compliance logging, and optional parameterized IDOR / JSON API request-spec checks:

```powershell
.\myenv\Scripts\python.exe scanner.py `
  --policy my_program_policy.json `
  --preset bounty `
  --discover-endpoints `
  --browser-spa `
  --audit-log reports/audit.jsonl `
  --endpoints reports/endpoints.txt `
  --requests-spec api_specs.json `
  --test-ids examples/test_ids.example.json `
  --output bounty_audit
```

## Running Tests

```powershell
python -m unittest discover -s tests -v
```
