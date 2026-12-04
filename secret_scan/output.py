"""Terminal, JSON, and SARIF v2.1.0 output formatting for secret_scan findings."""

import json
import sys
from datetime import datetime, timezone

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from . import __version__
from .scanner import Finding, ScanResult

RESET  = "\033[0m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RED    = "\033[91m"
ORANGE = "\033[93m"
YELLOW = "\033[33m"
CYAN   = "\033[96m"
GREEN  = "\033[92m"
GREY   = "\033[90m"
WHITE  = "\033[97m"

SEVERITY_COLOR = {
    "CRITICAL": RED,
    "HIGH":     ORANGE,
    "MEDIUM":   YELLOW,
    "LOW":      CYAN,
}

SEVERITY_ICON = {
    "CRITICAL": "[!]",
    "HIGH":     "[!]",
    "MEDIUM":   "[~]",
    "LOW":      "[-]",
}

SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH":     "error",
    "MEDIUM":   "warning",
    "LOW":      "note",
}


def _supports_color(no_color: bool = False) -> bool:
    if no_color:
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _c(text: str, *codes: str, no_color: bool = False) -> str:
    if not _supports_color(no_color=no_color):
        return text
    return "".join(codes) + text + RESET


def print_banner(no_color: bool = False):
    banner = r"""
  ___  ___  ___  ____  ____  ____       ___   ___   __   __ _
 / __)( __)/ __)(  _ \( ___)(_  _)___  / __) / __) / _\ (  ( \
 \__ \ ) _)( (__  )   / ) _)   )( (___)\__ \( (__ /    \/    /
 (___/(____)\___)(__)\_)(____) (__)     (___/ \___)\_/\_/\_)__)
    """
    print(_c(banner, CYAN, BOLD, no_color=no_color))
    print(_c(f"  Secrets Scanner v{__version__} · mugosec · github.com/mugosec/secret-scan\n", GREY, no_color=no_color))


def print_summary(result: ScanResult, elapsed: float, no_color: bool = False):
    total = len(result.findings)
    crit  = len(result.critical)
    high  = len(result.high)
    med   = len(result.medium)
    low   = len(result.low)

    print()
    print(_c("─" * 60, GREY, no_color=no_color))
    print(_c("  SCAN COMPLETE", BOLD, WHITE, no_color=no_color))
    print(_c("─" * 60, GREY, no_color=no_color))
    print(f"  Files scanned   : {_c(str(result.files_scanned), CYAN, no_color=no_color)}")
    print(f"  Lines scanned   : {_c(str(result.lines_scanned), CYAN, no_color=no_color)}")
    print(f"  Time elapsed    : {_c(f'{elapsed:.2f}s', CYAN, no_color=no_color)}")
    print()
    print(f"  Findings        : {_c(str(total), BOLD, RED if total else GREEN, no_color=no_color)}")
    if total:
        print(f"  ├─ CRITICAL     : {_c(str(crit), RED, no_color=no_color)}")
        print(f"  ├─ HIGH         : {_c(str(high), ORANGE, no_color=no_color)}")
        print(f"  ├─ MEDIUM       : {_c(str(med), YELLOW, no_color=no_color)}")
        print(f"  └─ LOW          : {_c(str(low), CYAN, no_color=no_color)}")
    else:
        print(_c("  No secrets found.", GREEN, no_color=no_color))
    print(_c("─" * 60, GREY, no_color=no_color))
    if result.errors:
        print(_c(f"\n  Warnings ({len(result.errors)}):", YELLOW, no_color=no_color))
        for err in result.errors[:5]:
            print(_c(f"    ! {err}", YELLOW, no_color=no_color))
    print()


def print_findings(result: ScanResult, no_color: bool = False, show_entropy: bool = False):
    if not result.findings:
        return

    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        bucket = [f for f in result.findings if f.severity == severity]
        if not bucket:
            continue
        color = SEVERITY_COLOR[severity]
        icon  = SEVERITY_ICON[severity]
        print(_c(f"\n  {icon} {severity} ({len(bucket)})", BOLD, color, no_color=no_color))
        print(_c("  " + "─" * 58, GREY, no_color=no_color))
        for finding in bucket:
            _print_finding(finding, color, show_entropy, no_color=no_color)


def _print_finding(f: Finding, color: str, show_entropy: bool, no_color: bool = False):
    loc = f"{f.file}:{f.line_number}"
    if f.commit:
        loc += f"  [commit: {f.commit}  {f.author}  {f.date}]"

    print(f"  {_c(f.rule_name, BOLD, color, no_color=no_color)}")
    print(f"    {_c('Service  :', GREY, no_color=no_color)} {f.service}")
    print(f"    {_c('Location :', GREY, no_color=no_color)} {_c(loc, WHITE, no_color=no_color)}")
    print(f"    {_c('Match    :', GREY, no_color=no_color)} {_c(f.redacted_match, ORANGE, no_color=no_color)}")
    if show_entropy and f.entropy:
        print(f"    {_c('Entropy  :', GREY, no_color=no_color)} {f.entropy:.2f}")
    ctx = f.line_content.strip()[:120]
    print(f"    {_c('Context  :', GREY, no_color=no_color)} {_c(ctx, DIM, no_color=no_color)}")
    print()


def print_findings_json(result: ScanResult) -> str:
    output = {
        "scan_time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "summary": {
            "total":    len(result.findings),
            "critical": len(result.critical),
            "high":     len(result.high),
            "medium":   len(result.medium),
            "low":      len(result.low),
            "files_scanned": result.files_scanned,
            "lines_scanned": result.lines_scanned,
        },
        "findings": [
            {
                "rule_id":      f.rule_id,
                "rule_name":    f.rule_name,
                "severity":     f.severity,
                "service":      f.service,
                "file":         f.file,
                "line":         f.line_number,
                "match":        f.redacted_match,
                "entropy":      f.entropy,
                "commit":       f.commit,
                "author":       f.author,
                "date":         f.date,
            }
            for f in result.findings
        ],
        "errors": result.errors,
    }
    return json.dumps(output, indent=2)


def print_findings_sarif(result: ScanResult) -> str:
    """Render findings in SARIF v2.1.0 format for GitHub Code Scanning."""
    rules_seen = {}
    sarif_results = []

    for f in result.findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_name,
                "shortDescription": {"text": f"{f.rule_name} ({f.service})"},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(f.severity, "warning")},
                "properties": {"tags": ["security", "secrets", f.service.lower()]},
            }

        msg = f"{f.rule_name} detected ({f.redacted_match})"
        if f.commit:
            msg += f" in commit {f.commit}"

        sarif_results.append({
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": msg},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file.replace("\\", "/")},
                        "region": {"startLine": max(f.line_number, 1)},
                    }
                }
            ],
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "secret-scan",
                        "version": __version__,
                        "informationUri": "https://github.com/mugosec/secret-scan",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
