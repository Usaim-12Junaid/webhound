# WebHound 🐾 — Automated SQLi & XSS Vulnerability Scanner

> **Legal Notice**: This tool is strictly for authorised security testing on systems you own or have written permission to test. Unauthorised scanning is illegal.

---

## What It Does

WebHound crawls a target web application, discovers all HTML forms, and automatically tests them for two of the most critical OWASP Top 10 vulnerabilities:

| Vulnerability | Detection Method |
|---|---|
| **SQL Injection** | Error-based fingerprinting + boolean anomaly detection |
| **Reflected XSS** | Payload reflection check in server response |

---

## Project Structure

```
vuln_scanner/
├── webhound.py      ← CLI entry point (run this)
├── scanner.py       ← Core scanning engine
├── payloads.py      ← SQLi & XSS payload lists + DB error patterns
├── logger.py        ← Coloured terminal output
├── report.py        ← JSON report generator
└── requirements.txt
```

---

## Setup

```bash
# 1. Clone or download the project
cd vuln_scanner/

# 2. Install dependencies
pip install -r requirements.txt

# 3. Set up a legal test target (OWASP Juice Shop via Docker)
docker run -d -p 3000:3000 bkimminich/juice-shop

# 4. Run the scanner
python webhound.py http://localhost:3000
```

---

## Usage

```
python webhound.py <TARGET_URL> [OPTIONS]
```

### Options

| Flag | Description | Default |
|---|---|---|
| `--delay SECS` | Delay between requests (be polite) | `0.3` |
| `--timeout SECS` | HTTP request timeout | `10` |
| `--depth N` | Maximum crawl depth | `3` |
| `--output FILE` | JSON report output path | auto-named |
| `--verbose` | Show all form details & requests | off |
| `--sqli-only` | Run SQLi scan only | off |
| `--xss-only` | Run XSS scan only | off |
| `--no-confirm` | Skip legal confirmation (CI/CD) | off |

### Examples

```bash
# Full scan with verbose output
python webhound.py http://localhost:3000 --verbose

# SQLi only, faster delay, save report
python webhound.py http://localhost:3000 --sqli-only --delay 0.1 --output sqli_report.json

# Deep crawl with longer timeout
python webhound.py http://dvwa.local --depth 5 --timeout 20

# CI/CD usage (no interactive prompt)
python webhound.py http://staging.myapp.com --no-confirm --output scan_results.json
```

---

## How It Works

### Phase 1 — Crawl
BFS crawl of the target domain, scoped to the same domain. Discovers all pages and extracts HTML forms (action URL, method, input fields).

### Phase 2 — SQL Injection
For each injectable form field:
1. **Error-Based**: Injects quote characters and SQL syntax triggers; looks for DB engine error strings in the response (MySQL, MSSQL, PostgreSQL, Oracle, SQLite patterns)
2. **Boolean-Based Hint**: Injects `OR 1=1` variants; measures response length delta ≥30% vs baseline

### Phase 3 — XSS (Reflected)
For each injectable form field:
1. Injects script tags, event handler attributes, HTML context escapes
2. Checks if the raw payload appears verbatim in the server's response — indicating the application outputs user input without encoding

### Output
- **Terminal**: Colour-coded real-time output with severity badges
- **JSON report**: Machine-readable file with findings, metadata, severity counts, risk score, and OWASP remediation links

---

## Sample JSON Output

```json
{
  "meta": {
    "tool": "WebHound Scanner v1.0",
    "target": "http://localhost:3000",
    "started_at": "2025-01-15T10:30:00Z"
  },
  "summary": {
    "total_findings": 3,
    "risk_score": 24,
    "severity_counts": { "CRITICAL": 1, "HIGH": 2 }
  },
  "findings": [
    {
      "type": "SQL Injection (Error-Based)",
      "severity": "CRITICAL",
      "action_url": "http://localhost:3000/login",
      "field": "email",
      "payload": "'",
      "evidence": "DB error pattern: 'sqlite3'"
    }
  ],
  "remediation": {
    "SQL Injection": {
      "fix": ["Use parameterised queries..."],
      "references": ["https://cheatsheetseries.owasp.org/..."]
    }
  }
}
```

---

## Legal Test Environments

| Tool | Docker Command |
|---|---|
| OWASP Juice Shop | `docker run -p 3000:3000 bkimminich/juice-shop` |
| DVWA | `docker run -p 80:80 vulnerables/web-dvwa` |
| WebGoat | `docker run -p 8080:8080 webgoat/goat-and-wolf` |
| bWAPP | `docker run -p 80:80 raesene/bwapp` |

---

## Resume Description

> "Developed WebHound, a Python-based automated web vulnerability scanner that crawls target applications, discovers HTML forms, and injects curated SQLi and XSS payloads to detect reflected and error-based vulnerabilities. Built with `requests` and `BeautifulSoup`, the tool implements multi-phase scanning (crawl → SQLi → XSS), anomaly-based detection, and structured JSON reporting — reducing manual testing time by ~70% compared to manual Burp Suite workflows."

---

## Disclaimer

This tool is provided for **educational and authorised penetration testing purposes only**. The authors are not responsible for any misuse. Always obtain written permission before testing any system you do not own.
