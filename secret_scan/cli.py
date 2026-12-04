"""CLI entry point for secret_scan."""

import argparse
import sys
import time
from pathlib import Path

from .scanner import scan_directory, scan_file, scan_git_history, scan_staged
from .output import (
    print_banner,
    print_findings,
    print_findings_json,
    print_findings_sarif,
    print_summary,
)
from .rules import RULES


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secret-scan",
        description="Secrets scanner for codebases, staged diffs, and git history · mugosec",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  secret-scan scan .                    Scan current directory
  secret-scan scan . --format sarif     Output SARIF v2.1.0 for GitHub Security
  secret-scan staged .                  Scan staged git changes (pre-commit)
  secret-scan git . --depth 100         Scan last 100 commits
  secret-scan rules                     List all detection rules
        """,
    )

    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan a file or directory")
    scan_p.add_argument("path", help="File or directory to scan")
    scan_p.add_argument("--format", choices=["terminal", "json", "sarif"], default="terminal")
    scan_p.add_argument("--severity", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default=None, help="Minimum severity to report")
    scan_p.add_argument("--entropy", action="store_true", help="Show entropy scores")
    scan_p.add_argument("--no-color", action="store_true", help="Disable color output")

    staged_p = sub.add_parser("staged", help="Scan staged git diff (pre-commit)")
    staged_p.add_argument("path", nargs="?", default=".", help="Path to git repository (default: .)")
    staged_p.add_argument("--format", choices=["terminal", "json", "sarif"], default="terminal")
    staged_p.add_argument("--severity", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default=None)
    staged_p.add_argument("--no-color", action="store_true")

    git_p = sub.add_parser("git", help="Scan git commit history")
    git_p.add_argument("path", help="Path to git repository")
    git_p.add_argument("--depth", type=int, default=50, help="Number of commits to scan (default: 50)")
    git_p.add_argument("--branch", default="HEAD", help="Branch or ref to start from")
    git_p.add_argument("--format", choices=["terminal", "json", "sarif"], default="terminal")
    git_p.add_argument("--severity", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default=None)
    git_p.add_argument("--no-color", action="store_true")

    sub.add_parser("rules", help="List all detection rules")
    return parser


def _filter_severity(result, min_severity: str | None):
    if not min_severity:
        return result
    order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    min_rank = order.get(min_severity, 0)
    result.findings = [f for f in result.findings if order.get(f.severity, 0) >= min_rank]
    return result


def _emit_output(result, elapsed: float, fmt: str, no_color: bool = False, show_entropy: bool = False):
    if fmt == "json":
        print(print_findings_json(result))
    elif fmt == "sarif":
        print(print_findings_sarif(result))
    else:
        print_findings(result, no_color=no_color, show_entropy=show_entropy)
        print_summary(result, elapsed, no_color=no_color)


def cmd_scan(args):
    path = Path(args.path).resolve()
    if not path.exists():
        print(f"[ERROR] Path not found: {path}", file=sys.stderr)
        sys.exit(1)

    if args.format == "terminal":
        print_banner(no_color=args.no_color)
        print(f"  Scanning: {path}\n")

    start = time.monotonic()
    result = scan_file(path) if path.is_file() else scan_directory(path)
    elapsed = time.monotonic() - start
    _filter_severity(result, args.severity)
    _emit_output(result, elapsed, args.format, no_color=args.no_color, show_entropy=args.entropy)
    sys.exit(1 if result.findings else 0)


def cmd_staged(args):
    path = Path(args.path).resolve()
    if not (path / ".git").exists():
        print(f"[ERROR] Not a git repository: {path}", file=sys.stderr)
        sys.exit(1)

    if args.format == "terminal":
        print_banner(no_color=args.no_color)
        print(f"  Scanning staged diff: {path}\n")

    start = time.monotonic()
    result = scan_staged(path)
    elapsed = time.monotonic() - start
    _filter_severity(result, args.severity)
    _emit_output(result, elapsed, args.format, no_color=args.no_color)
    sys.exit(1 if result.findings else 0)


def cmd_git(args):
    path = Path(args.path).resolve()
    if not (path / ".git").exists() and not path.name.endswith(".git"):
        print(f"[ERROR] Not a git repository: {path}", file=sys.stderr)
        sys.exit(1)

    if args.format == "terminal":
        print_banner(no_color=args.no_color)
        print(f"  Scanning git history: {path}  (depth: {args.depth})\n")

    start = time.monotonic()
    result = scan_git_history(path, branch=args.branch, depth=args.depth)
    elapsed = time.monotonic() - start
    _filter_severity(result, args.severity)
    _emit_output(result, elapsed, args.format, no_color=args.no_color)
    sys.exit(1 if result.findings else 0)


def cmd_rules(_args):
    print(f"\n  {'ID':<35} {'SERVICE':<22} {'SEVERITY':<10} NAME")
    print("  " + "─" * 90)
    for rule in sorted(RULES, key=lambda r: r.service):
        print(f"  {rule.id:<35} {rule.service:<22} {rule.severity:<10} {rule.name}")
    print(f"\n  Total rules: {len(RULES)}\n")


def main():
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "scan":
        cmd_scan(args)
    elif args.command == "staged":
        cmd_staged(args)
    elif args.command == "git":
        cmd_git(args)
    elif args.command == "rules":
        cmd_rules(args)


if __name__ == "__main__":
    main()
