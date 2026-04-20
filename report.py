"""
report.py — JSON report generator for WebHound scan results.
Produces a structured, machine-readable report for CI/CD integration or manual review.
"""

import json
from datetime import datetime
from collections import Counter


class ReportGenerator:
    """
    Collects findings throughout the scan and serialises them to a
    structured JSON report on demand.
    """

    def __init__(self, target_url: str):
        self.target_url = target_url
        self.started_at = datetime.utcnow().isoformat() + "Z"
        self.findings   = []

    def add_finding(self, finding: dict) -> None:
        self.findings.append(finding)

    def _build_report(self) -> dict:
        severity_counts = Counter(f["severity"] for f in self.findings)
        type_counts     = Counter(f["type"]     for f in self.findings)

        risk_score = (
            severity_counts.get("CRITICAL", 0) * 10 +
            severity_counts.get("HIGH",     0) *  7 +
            severity_counts.get("MEDIUM",   0) *  4 +
            severity_counts.get("LOW",      0) *  1
        )

        return {
            "meta": {
                "tool"        : "WebHound Scanner v1.0",
                "target"      : self.target_url,
                "started_at"  : self.started_at,
                "finished_at" : datetime.utcnow().isoformat() + "Z",
                "disclaimer"  : (
                    "For authorised security testing only. "
                    "Unauthorised use is illegal and unethical."
                ),
            },
            "summary": {
                "total_findings"  : len(self.findings),
                "risk_score"      : risk_score,
                "severity_counts" : dict(severity_counts),
                "type_counts"     : dict(type_counts),
            },
            "findings": self.findings,
            "remediation": self._remediation_advice(),
        }

    def _remediation_advice(self) -> dict:
        advice = {}
        types  = {f["type"] for f in self.findings}

        if any("SQL" in t for t in types):
            advice["SQL Injection"] = {
                "priority"   : "CRITICAL",
                "fix"        : [
                    "Use parameterised queries / prepared statements exclusively.",
                    "Apply a strict allowlist for all user-supplied data.",
                    "Deploy a WAF (e.g. ModSecurity) as a defence-in-depth layer.",
                    "Remove verbose database error messages from production responses.",
                    "Run with least-privilege DB accounts — no DROP/ALTER permissions.",
                ],
                "references" : [
                    "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
                    "https://owasp.org/www-community/attacks/SQL_Injection",
                ],
            }

        if any("XSS" in t for t in types):
            advice["Cross-Site Scripting"] = {
                "priority"   : "HIGH",
                "fix"        : [
                    "HTML-encode all user input before rendering it in the DOM.",
                    "Set Content-Security-Policy headers (script-src 'self').",
                    "Use the HTTPOnly and Secure flags on session cookies.",
                    "Implement a strict Content-Type for API responses (application/json).",
                    "Sanitise with a trusted library (e.g. DOMPurify on the client).",
                ],
                "references" : [
                    "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
                    "https://owasp.org/www-community/attacks/xss/",
                ],
            }

        return advice

    def save_json(self, filepath: str) -> None:
        report = self._build_report()
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

    def to_json_string(self) -> str:
        return json.dumps(self._build_report(), indent=2, ensure_ascii=False)
