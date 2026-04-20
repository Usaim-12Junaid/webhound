#!/usr/bin/env python3
"""
webhound.py — CLI entry point for WebHound vulnerability scanner.

Usage examples:
  python webhound.py http://localhost:3000
  python webhound.py http://localhost:3000 --delay 0.5 --verbose
  python webhound.py http://192.168.1.100 --output report.json
  python webhound.py http://dvwa.local --depth 2 --timeout 15

Legal targets (local):
  • OWASP Juice Shop  — docker run -p 3000:3000 bkimminich/juice-shop
  • DVWA              — docker run -p 80:80 vulnerables/web-dvwa
  • WebGoat           — docker run -p 8080:8080 webgoat/goat-and-wolf
"""

import argparse
import sys
from scanner import WebHound, MAX_CRAWL_DEPTH, DEFAULT_DELAY, DEFAULT_TIMEOUT


# ─── Legal Disclaimer ─────────────────────────────────────────────────────────

DISCLAIMER = """
╔══════════════════════════════════════════════════════════════════╗
║                  ⚠  LEGAL NOTICE  ⚠                            ║
║  WebHound is strictly for authorised security testing.          ║
║  Scanning systems without explicit written permission is        ║
║  illegal under computer fraud laws worldwide (CFAA, CMA, etc.) ║
║  Only target systems YOU OWN or have written permission to test.║
╚══════════════════════════════════════════════════════════════════╝
"""


def confirm_legal(target: str) -> bool:
    print(DISCLAIMER)
    answer = input(
        f"  Do you have explicit authorisation to scan [{target}]? [yes/no]: "
    ).strip().lower()
    return answer in ("yes", "y")


# ─── CLI ─────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog        = "webhound",
        description = "WebHound — Automated SQLi & XSS Vulnerability Scanner",
        epilog      = "Example: python webhound.py http://localhost:3000 --verbose",
        formatter_class = argparse.RawDescriptionHelpFormatter,
    )

    p.add_argument("target",
        help="Full URL of the target web application (e.g. http://localhost:3000)")

    p.add_argument("--delay", "-d",
        type    = float,
        default = DEFAULT_DELAY,
        metavar = "SECS",
        help    = f"Delay between requests in seconds (default: {DEFAULT_DELAY})")

    p.add_argument("--timeout", "-t",
        type    = int,
        default = DEFAULT_TIMEOUT,
        metavar = "SECS",
        help    = f"HTTP request timeout in seconds (default: {DEFAULT_TIMEOUT})")

    p.add_argument("--depth",
        type    = int,
        default = MAX_CRAWL_DEPTH,
        metavar = "N",
        help    = f"Maximum crawl depth (default: {MAX_CRAWL_DEPTH})")

    p.add_argument("--output", "-o",
        type    = str,
        default = None,
        metavar = "FILE",
        help    = "Output JSON report file path (default: auto-named with timestamp)")

    p.add_argument("--verbose", "-v",
        action  = "store_true",
        help    = "Show verbose output including all form details and request traces")

    p.add_argument("--no-confirm",
        action  = "store_true",
        help    = "Skip the legal confirmation prompt (use in CI/CD pipelines with care)")

    p.add_argument("--sqli-only",
        action  = "store_true",
        help    = "Run SQL Injection scan only (skip XSS)")

    p.add_argument("--xss-only",
        action  = "store_true",
        help    = "Run XSS scan only (skip SQLi)")

    return p


def main() -> None:
    parser = build_parser()
    args   = parser.parse_args()

    # Validate URL
    if not args.target.startswith(("http://", "https://")):
        print(f"[!] Target must include scheme: http:// or https://")
        sys.exit(1)

    # Legal confirmation
    if not args.no_confirm:
        if not confirm_legal(args.target):
            print("\n  Scan aborted. Only test systems you are authorised to test.")
            sys.exit(0)

    # Build scanner
    hound = WebHound(
        target_url  = args.target,
        delay       = args.delay,
        timeout     = args.timeout,
        verbose     = args.verbose,
        output_file = args.output,
    )

    # Override crawl depth if set
    import scanner as sc
    sc.MAX_CRAWL_DEPTH = args.depth

    # ── Custom run for --sqli-only / --xss-only ──────────────────────────────
    if args.sqli_only or args.xss_only:
        hound.log.title(args.target)
        hound.crawl()

        if not hound.found_forms:
            hound.log.warn("No forms found.")
            return

        if args.sqli_only:
            hound.scan_sqli()
        if args.xss_only:
            hound.scan_xss()

        hound.log.banner("SCAN COMPLETE")
        hound.log.summary(hound.stats, hound.vulnerabilities)

        fname = args.output or f"webhound_report_{__import__('datetime').datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        hound.report.save_json(fname)
        hound.log.success(f"Report saved → {fname}")
    else:
        hound.run()


if __name__ == "__main__":
    main()
