"""
╔══════════════════════════════════════════════════════════════════╗
║          WebHound - Automated SQLi & XSS Vulnerability Scanner   ║
║          Author: Developed for ethical security testing only     ║
║          Target: Legal environments (OWASP Juice Shop, DVWA)     ║
╚══════════════════════════════════════════════════════════════════╝
"""

import requests
import time
import json
import sys
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, urlencode
from datetime import datetime
from collections import defaultdict
from typing import Optional
from payloads import SQLI_PAYLOADS, XSS_PAYLOADS, SQLI_ERROR_PATTERNS
from report import ReportGenerator
from logger import Logger

# ─── Constants ───────────────────────────────────────────────────────────────
DEFAULT_TIMEOUT  = 10
DEFAULT_DELAY    = 0.3        # seconds between requests (be a polite scanner)
MAX_CRAWL_DEPTH  = 3
MAX_URLS         = 100

# ─── Scanner ─────────────────────────────────────────────────────────────────
class WebHound:
    """
    Main scanning engine.

    Workflow:
      1. Crawl target domain up to MAX_CRAWL_DEPTH
      2. Discover all HTML forms on crawled pages
      3. For each form: inject SQLi payloads → detect errors / anomalies
      4. For each form: inject XSS payloads → detect reflection in response
      5. Aggregate results → generate JSON + console report
    """

    def __init__(self, target_url: str, delay: float = DEFAULT_DELAY,
                 timeout: int = DEFAULT_TIMEOUT, verbose: bool = False,
                 output_file: Optional[str] = None):

        self.target_url   = target_url.rstrip("/")
        self.base_domain  = urlparse(target_url).netloc
        self.delay        = delay
        self.timeout      = timeout
        self.verbose      = verbose
        self.output_file  = output_file

        self.session      = self._build_session()
        self.log          = Logger(verbose=verbose)
        self.report       = ReportGenerator(target_url)

        # State
        self.visited_urls : set[str]          = set()
        self.found_forms  : list[dict]        = []
        self.vulnerabilities: list[dict]      = []
        self.stats        : dict              = defaultdict(int)

    # ── Session Setup ────────────────────────────────────────────────────────

    def _build_session(self) -> requests.Session:
        session = requests.Session()
        session.headers.update({
            "User-Agent"     : "WebHound-Scanner/1.0 (Educational; +https://github.com/webhound)",
            "Accept"         : "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        })
        # Follow redirects but cap to 5
        session.max_redirects = 5
        return session

    # ── HTTP Helpers ─────────────────────────────────────────────────────────

    def _get(self, url: str) -> Optional[requests.Response]:
        try:
            resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            self.stats["requests"] += 1
            time.sleep(self.delay)
            return resp
        except requests.exceptions.ConnectionError:
            self.log.error(f"Connection refused: {url}")
        except requests.exceptions.Timeout:
            self.log.error(f"Timeout: {url}")
        except requests.exceptions.TooManyRedirects:
            self.log.error(f"Too many redirects: {url}")
        except Exception as e:
            self.log.error(f"GET failed ({url}): {e}")
        return None

    def _post(self, url: str, data: dict) -> Optional[requests.Response]:
        try:
            resp = self.session.post(url, data=data, timeout=self.timeout, allow_redirects=True)
            self.stats["requests"] += 1
            time.sleep(self.delay)
            return resp
        except Exception as e:
            self.log.error(f"POST failed ({url}): {e}")
        return None

    # ── Crawler ──────────────────────────────────────────────────────────────

    def crawl(self) -> None:
        """BFS crawl scoped to base_domain."""
        self.log.banner("PHASE 1 — CRAWLING")
        queue  = [(self.target_url, 0)]
        queued = {self.target_url}

        while queue:
            url, depth = queue.pop(0)

            if depth > MAX_CRAWL_DEPTH or len(self.visited_urls) >= MAX_URLS:
                break
            if url in self.visited_urls:
                continue

            self.log.info(f"[depth={depth}] {url}")
            resp = self._get(url)
            if not resp or "text/html" not in resp.headers.get("content-type", ""):
                continue

            self.visited_urls.add(url)
            self.stats["pages_crawled"] += 1

            soup = BeautifulSoup(resp.text, "html.parser")
            self._extract_forms(url, soup, resp.text)

            # Discover links
            for tag in soup.find_all("a", href=True):
                link = urljoin(url, tag["href"]).split("#")[0]
                if self._in_scope(link) and link not in queued:
                    queued.add(link)
                    queue.append((link, depth + 1))

        self.log.success(
            f"Crawl complete — {self.stats['pages_crawled']} pages, "
            f"{len(self.found_forms)} forms discovered"
        )

    def _in_scope(self, url: str) -> bool:
        parsed = urlparse(url)
        return (
            parsed.scheme in ("http", "https")
            and parsed.netloc == self.base_domain
        )

    # ── Form Extraction ──────────────────────────────────────────────────────

    def _extract_forms(self, page_url: str, soup: BeautifulSoup, html: str) -> None:
        for form in soup.find_all("form"):
            action  = form.get("action", "")
            method  = (form.get("method", "get")).lower()
            action_url = urljoin(page_url, action) if action else page_url

            inputs = []
            for tag in form.find_all(["input", "textarea", "select"]):
                name  = tag.get("name")
                if not name:
                    continue
                itype  = tag.get("type", "text").lower()
                value  = tag.get("value", "test")
                # Skip submit/hidden buttons for injection (keep them in form data)
                inputs.append({
                    "name"      : name,
                    "type"      : itype,
                    "value"     : value,
                    "injectable": itype not in ("submit", "button", "image", "reset"),
                })

            form_record = {
                "page_url"   : page_url,
                "action_url" : action_url,
                "method"     : method,
                "inputs"     : inputs,
            }
            self.found_forms.append(form_record)
            self.stats["forms_found"] += 1
            self.log.detail(f"  Form → {method.upper()} {action_url} ({len(inputs)} inputs)")

    # ── SQLi Detection ───────────────────────────────────────────────────────

    def scan_sqli(self) -> None:
        self.log.banner("PHASE 2 — SQL INJECTION SCAN")

        for form in self.found_forms:
            base_data = {i["name"]: i["value"] for i in form["inputs"]}
            injectable = [i for i in form["inputs"] if i["injectable"]]

            if not injectable:
                continue

            self.log.info(f"Testing SQLi → {form['action_url']}")

            # Baseline response for anomaly detection
            baseline = self._submit_form(form, base_data)
            baseline_len = len(baseline.text) if baseline else 0

            for field in injectable:
                for payload in SQLI_PAYLOADS:
                    data = {**base_data, field["name"]: payload}
                    resp = self._submit_form(form, data)
                    if not resp:
                        continue

                    # Detection strategy 1: DB error strings in response
                    error_match = self._check_sqli_errors(resp.text)
                    if error_match:
                        self._record_vuln(
                            vuln_type   = "SQL Injection (Error-Based)",
                            severity    = "CRITICAL",
                            form        = form,
                            field       = field["name"],
                            payload     = payload,
                            evidence    = f"DB error pattern: '{error_match}'",
                        )
                        break   # One confirmed hit per field is enough

                    # Detection strategy 2: Significant response length change (boolean-based hint)
                    resp_len = len(resp.text)
                    if baseline_len and abs(resp_len - baseline_len) > (baseline_len * 0.3):
                        self._record_vuln(
                            vuln_type   = "SQL Injection (Boolean-Based Hint)",
                            severity    = "HIGH",
                            form        = form,
                            field       = field["name"],
                            payload     = payload,
                            evidence    = (
                                f"Response length changed from {baseline_len} "
                                f"to {resp_len} ({abs(resp_len-baseline_len)} bytes diff)"
                            ),
                        )
                        break

    def _check_sqli_errors(self, html: str) -> Optional[str]:
        lower = html.lower()
        for pattern in SQLI_ERROR_PATTERNS:
            if pattern.lower() in lower:
                return pattern
        return None

    # ── XSS Detection ────────────────────────────────────────────────────────

    def scan_xss(self) -> None:
        self.log.banner("PHASE 3 — XSS SCAN")

        for form in self.found_forms:
            base_data = {i["name"]: i["value"] for i in form["inputs"]}
            injectable = [i for i in form["inputs"] if i["injectable"]]

            if not injectable:
                continue

            self.log.info(f"Testing XSS → {form['action_url']}")

            for field in injectable:
                for payload in XSS_PAYLOADS:
                    data = {**base_data, field["name"]: payload}
                    resp = self._submit_form(form, data)
                    if not resp:
                        continue

                    # Reflected XSS: payload appears unencoded in response body
                    if self._is_reflected(payload, resp.text):
                        self._record_vuln(
                            vuln_type   = "Cross-Site Scripting (Reflected XSS)",
                            severity    = "HIGH",
                            form        = form,
                            field       = field["name"],
                            payload     = payload,
                            evidence    = "Payload reflected verbatim in server response",
                        )
                        break   # One confirmed hit per field is enough

    def _is_reflected(self, payload: str, html: str) -> bool:
        """
        Check if the raw payload appears in the HTML response unescaped.
        We look for angle brackets and script keywords surviving the round-trip.
        """
        # Strip whitespace noise then check substring
        return payload in html

    # ── Form Submission ──────────────────────────────────────────────────────

    def _submit_form(self, form: dict, data: dict) -> Optional[requests.Response]:
        if form["method"] == "post":
            return self._post(form["action_url"], data)
        else:
            # GET form: encode params into URL
            url = form["action_url"] + "?" + urlencode(data)
            return self._get(url)

    # ── Result Recording ─────────────────────────────────────────────────────

    def _record_vuln(self, vuln_type: str, severity: str, form: dict,
                     field: str, payload: str, evidence: str) -> None:

        # Deduplicate same (url, field, type) combos
        key = (form["action_url"], field, vuln_type)
        if any(
            (v["action_url"], v["field"], v["type"]) == key
            for v in self.vulnerabilities
        ):
            return

        entry = {
            "type"       : vuln_type,
            "severity"   : severity,
            "page_url"   : form["page_url"],
            "action_url" : form["action_url"],
            "method"     : form["method"].upper(),
            "field"      : field,
            "payload"    : payload,
            "evidence"   : evidence,
            "timestamp"  : datetime.utcnow().isoformat() + "Z",
        }
        self.vulnerabilities.append(entry)
        self.report.add_finding(entry)
        self.stats["vulns_found"] += 1
        self.log.vuln(vuln_type, severity, form["action_url"], field)

    # ── Entry Point ──────────────────────────────────────────────────────────

    def run(self) -> None:
        self.log.title(self.target_url)

        self.crawl()

        if not self.found_forms:
            self.log.warn("No forms found. Expand crawl depth or check authentication.")
            return

        self.scan_sqli()
        self.scan_xss()

        # Final report
        self.log.banner("SCAN COMPLETE")
        self.log.summary(self.stats, self.vulnerabilities)

        if self.output_file:
            self.report.save_json(self.output_file)
            self.log.success(f"Report saved → {self.output_file}")
        else:
            # Auto-save with timestamp
            fname = f"webhound_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            self.report.save_json(fname)
            self.log.success(f"Report auto-saved → {fname}")
