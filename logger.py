"""
logger.py — Coloured terminal output for WebHound.
Uses only stdlib (sys) — no third-party colour libraries required.
"""

import sys
from datetime import datetime

# ─── ANSI Colour Codes ────────────────────────────────────────────────────────
class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"

    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    ORANGE  = "\033[38;5;208m"

    BG_RED  = "\033[41m"
    BG_DARK = "\033[40m"

SEVERITY_COLOURS = {
    "CRITICAL": C.BOLD + C.RED,
    "HIGH"    : C.RED,
    "MEDIUM"  : C.YELLOW,
    "LOW"     : C.CYAN,
    "INFO"    : C.WHITE,
}

# ─── Logger ──────────────────────────────────────────────────────────────────

class Logger:
    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self._supports_colour = sys.stdout.isatty() or True  # force on in most terminals

    def _ts(self) -> str:
        return datetime.now().strftime("%H:%M:%S")

    def _print(self, prefix: str, colour: str, msg: str) -> None:
        ts = f"{C.DIM}{self._ts()}{C.RESET}"
        print(f"{ts} {colour}{prefix}{C.RESET} {msg}")

    # ── Public API ───────────────────────────────────────────────────────────

    def title(self, target: str) -> None:
        art = f"""
{C.CYAN}{C.BOLD}
  ██╗    ██╗███████╗██████╗ ██╗  ██╗ ██████╗ ██╗   ██╗███╗   ██╗██████╗
  ██║    ██║██╔════╝██╔══██╗██║  ██║██╔═══██╗██║   ██║████╗  ██║██╔══██╗
  ██║ █╗ ██║█████╗  ██████╔╝███████║██║   ██║██║   ██║██╔██╗ ██║██║  ██║
  ██║███╗██║██╔══╝  ██╔══██╗██╔══██║██║   ██║██║   ██║██║╚██╗██║██║  ██║
  ╚███╔███╔╝███████╗██████╔╝██║  ██║╚██████╔╝╚██████╔╝██║ ╚████║██████╔╝
   ╚══╝╚══╝ ╚══════╝╚═════╝ ╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝╚═════╝
{C.RESET}"""
        print(art)
        print(f"  {C.DIM}Automated SQLi & XSS Vulnerability Scanner{C.RESET}")
        print(f"  {C.DIM}Legal use only — authorised targets only{C.RESET}\n")
        print(f"  {C.BOLD}Target  :{C.RESET} {C.CYAN}{target}{C.RESET}")
        print(f"  {C.BOLD}Started :{C.RESET} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print()

    def banner(self, text: str) -> None:
        line = "─" * 64
        print(f"\n{C.BLUE}{C.BOLD}{line}")
        print(f"  ▶  {text}")
        print(f"{line}{C.RESET}\n")

    def info(self, msg: str) -> None:
        self._print("[*]", C.CYAN, msg)

    def detail(self, msg: str) -> None:
        if self.verbose:
            self._print("[·]", C.DIM, msg)

    def success(self, msg: str) -> None:
        self._print("[✓]", C.GREEN, msg)

    def warn(self, msg: str) -> None:
        self._print("[!]", C.YELLOW, msg)

    def error(self, msg: str) -> None:
        self._print("[✗]", C.RED, msg)

    def vuln(self, vuln_type: str, severity: str, url: str, field: str) -> None:
        colour = SEVERITY_COLOURS.get(severity, C.WHITE)
        badge  = f"{colour}[{severity}]{C.RESET}"
        print(
            f"\n  {C.BOLD}{C.RED}╔══ VULNERABILITY FOUND ══╗{C.RESET}\n"
            f"  {C.BOLD}Type    :{C.RESET} {colour}{vuln_type}{C.RESET}\n"
            f"  {C.BOLD}Severity:{C.RESET} {badge}\n"
            f"  {C.BOLD}URL     :{C.RESET} {url}\n"
            f"  {C.BOLD}Field   :{C.RESET} {field}\n"
        )

    def summary(self, stats: dict, vulnerabilities: list) -> None:
        total_vulns = len(vulnerabilities)
        critical    = sum(1 for v in vulnerabilities if v["severity"] == "CRITICAL")
        high        = sum(1 for v in vulnerabilities if v["severity"] == "HIGH")

        print(f"\n  {C.BOLD}{'─'*40}{C.RESET}")
        print(f"  {C.BOLD}SCAN SUMMARY{C.RESET}")
        print(f"  {'─'*40}")
        print(f"  Requests sent    : {stats.get('requests', 0)}")
        print(f"  Pages crawled    : {stats.get('pages_crawled', 0)}")
        print(f"  Forms discovered : {stats.get('forms_found', 0)}")
        print(f"  Vulnerabilities  : {C.RED if total_vulns else C.GREEN}"
              f"{C.BOLD}{total_vulns}{C.RESET}")
        if total_vulns:
            print(f"    ├─ CRITICAL    : {C.RED}{critical}{C.RESET}")
            print(f"    └─ HIGH        : {C.YELLOW}{high}{C.RESET}")

        if total_vulns == 0:
            print(f"\n  {C.GREEN}{C.BOLD}No vulnerabilities detected.{C.RESET} "
                  f"(verify coverage manually)")
        else:
            print(f"\n  {C.RED}{C.BOLD}Action required — remediate findings above.{C.RESET}")
        print()
