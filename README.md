# PhantomScan

PhantomScan is a Flask-based web security assessment dashboard. It combines Nmap port/service discovery, TLS certificate checks, HTTP security-header checks, a heuristic risk score, scan history, and PDF/CSV reporting.

## Features
- Nmap fast scan (top 100 ports) with lightweight service detection
- TLS certificate validation and expiry warnings
- HTTP security-header presence checks
- Risk scoring and port intelligence recommendations
- Dashboard, scan history, PDF reports, and CSV export
- Password-protected access and SQLite storage

> **Scope:** The current scanner is rule-based. It does not currently contain a trained AI/ML vulnerability-detection model. Its risk score is not an AI prediction.

## Requirements
- Python 3.10+
- Nmap installed and available on PATH
- Windows default Nmap path supported: `C:\\Program Files (x86)\\Nmap`

## Setup (Windows PowerShell)
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
$env:PHANTOMSCAN_SECRET_KEY = (python -c "import secrets; print(secrets.token_hex(32))")
$env:PHANTOMSCAN_ADMIN_PASSWORD = "replace-with-a-unique-password-of-at-least-12-characters"
python app.py
```
Open http://127.0.0.1:5000. On a fresh database, sign in as `admin` using the password supplied above.

For an existing database, the initial administrator account is not overwritten. If it still uses the old development password, sign in and change it immediately in Settings.

## Environment variables
| Variable | Purpose |
|---|---|
| `PHANTOMSCAN_SECRET_KEY` | Persistent random Flask session signing key |
| `PHANTOMSCAN_ADMIN_PASSWORD` | Initial admin password on a fresh database; minimum 12 characters |
| `PHANTOMSCAN_COOKIE_SECURE=1` | Secure cookies when served over HTTPS |
| `PHANTOMSCAN_ALLOW_PRIVATE_TARGETS=1` | Allow private/lab targets in an isolated, authorized test environment |

If no secret key is set, a temporary random key is generated; sessions will be invalidated after restart.

## Authorized use and security
- Scan only systems you own or have explicit permission to assess.
- Private, loopback, link-local, and other non-public destinations are blocked by default.
- Private lab targets require the explicit `PHANTOMSCAN_ALLOW_PRIVATE_TARGETS=1` setting.
- HTTP header checks do not follow redirects.
- POST forms require session-bound CSRF tokens.
- Keep dependencies and Nmap updated. Do not expose Flask's development server directly to the public internet.

## Tests
```powershell
python -m pytest -q
```
Unit tests do not perform network scans. Verify Nmap integration only against an authorized test host.

## Limitations
- Port scanning uses Nmap's fast top-100 profile, not all 65,535 ports.
- Header checks assess header presence; they are not a full web application vulnerability assessment.
- Risk scoring is heuristic, not CVSS and not ML-based.
- The dashboard advisory panel is informational, not a live threat-intelligence feed.
