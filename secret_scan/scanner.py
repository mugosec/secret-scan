"""Core scanning engine for secret_scan."""

import fnmatch
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .rules import RULES, ALLOWLISTED_PATHS, STOPWORDS, Rule
from .entropy import shannon_entropy


BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".svg", ".webp",
    ".mp4", ".mp3", ".wav", ".avi", ".mov", ".mkv",
    ".zip", ".tar", ".gz", ".7z", ".rar", ".bz2",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".obj",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".pyc", ".pyo", ".class", ".jar",
    ".ttf", ".woff", ".woff2", ".eot",
    ".db", ".sqlite", ".sqlite3",
}

SKIP_FILAMES = {
    "package-lock.json", "yarn.lock", "composer.lock",
    "Gemfile.lock", "poetry.lock", "Pipfile.lock",
    "pnpm-lock.yaml", "bun.lockb",
}
# Keep backward-compatible alias
SKIP_FILENAMES = SKIP_FILAMES

INLINE_IGNORE_MARKERS = ("secret-scan:ignore", "gitleaks:allow")
IGNORE_FILENAME = ".secretscanignore"
MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024  # 5 MB


@dataclass
class Finding:
    rule_id: str
    rule_name: str
    severity: str
    service: str
    file: str
    line_number: int
    line_content: str
    match: str
    entropy: float = 0.0
    commit: str = ""
    author: str = ""
    date: str = ""

    @property
    def redacted_match(self) -> str:
        """Show only first 6 and last 4 chars of the secret."""
        m = self.match.strip()
        if len(m) <= 12:
            return "***REDACTED***"
        return f"{m[:6]}...{m[-4:]}"


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    lines_scanned: int = 0
    errors: list[str] = field(default_factory=list)

    def add(self, finding: Finding):
        self.findings.append(finding)

    @property
    def critical(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "CRITICAL"]

    @property
    def high(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "HIGH"]

    @property
    def medium(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "MEDIUM"]

    @property
    def low(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "LOW"]


def load_ignore_patterns(root: Path) -> list[str]:
    """Load glob ignore patterns from .secretscanignore if present."""
    ignore_file = root / IGNORE_FILENAME if root.is_dir() else root.parent / IGNORE_FILENAME
    if not ignore_file.exists():
        return []
    patterns = []
    for raw in ignore_file.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            patterns.append(line.replace("\\", "/"))
    return patterns


def _matches_ignore(rel_path: str, ignore_patterns: list[str]) -> bool:
    norm = rel_path.replace("\\", "/")
    for pat in ignore_patterns:
        if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(Path(norm).name, pat):
            return True
    return False


def _should_skip_path(path: Path) -> bool:
    """Return True if any relative path component is allowlisted."""
    return any(part in ALLOWLISTED_PATHS for part in path.parts)


def _should_skip_file(path: Path) -> bool:
    return path.name in SKIP_FILENAMES


def _is_binary(path: Path) -> bool:
    return path.suffix.lower() in BINARY_EXTENSIONS


def _contains_stopword(value: str) -> bool:
    v = value.lower()
    return any(sw in v for sw in STOPWORDS)


def _has_inline_ignore(line: str) -> bool:
    low = line.lower()
    return any(marker in low for marker in INLINE_IGNORE_MARKERS)


def _scan_line(line: str, line_number: int, filepath: str, rules: list[Rule]) -> list[Finding]:
    if _has_inline_ignore(line):
        return []
    findings = []
    for rule in rules:
        pattern = rule.compiled()
        for match in pattern.finditer(line):
            matched_text = match.group(0)
            if _contains_stopword(matched_text):
                continue
            entropy = 0.0
            if rule.entropy_check:
                entropy = shannon_entropy(matched_text)
                if entropy < rule.min_entropy:
                    continue
            findings.append(Finding(
                rule_id=rule.id,
                rule_name=rule.name,
                severity=rule.severity,
                service=rule.service,
                file=filepath,
                line_number=line_number,
                line_content=line.rstrip()[:200],
                match=matched_text,
                entropy=round(entropy, 2),
            ))
    return findings


def scan_file(path: Path, rules: list[Rule] | None = None, display_path: str | None = None) -> ScanResult:
    """Scan a single file for secrets."""
    if rules is None:
        rules = RULES
    result = ScanResult()
    if _is_binary(path) or _should_skip_file(path):
        return result
    if path.stat().st_size > MAX_FILE_SIZE_BYTES:
        result.errors.append(f"Skipped (too large): {path}")
        return result
    shown = display_path or str(path)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for lineno, line in enumerate(fh, start=1):
                result.lines_scanned += 1
                for f in _scan_line(line, lineno, shown, rules):
                    result.add(f)
        result.files_scanned = 1
    except PermissionError:
        result.errors.append(f"Permission denied: {path}")
    except Exception as e:
        result.errors.append(f"Error reading {path}: {e}")
    return result


def scan_directory(root: Path, rules: list[Rule] | None = None) -> ScanResult:
    """Recursively scan a directory for secrets while respecting .secretscanignore."""
    if rules is None:
        rules = RULES
    combined = ScanResult()
    ignore_patterns = load_ignore_patterns(root)

    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        rel_dir = current.relative_to(root) if current != root else Path(".")
        if rel_dir != Path(".") and (_should_skip_path(rel_dir) or _matches_ignore(str(rel_dir), ignore_patterns)):
            dirnames.clear()
            continue
        dirnames[:] = [d for d in dirnames if d not in ALLOWLISTED_PATHS]

        for filename in filenames:
            filepath = current / filename
            rel_file = filepath.relative_to(root)
            if _should_skip_path(rel_file) or _should_skip_file(filepath):
                continue
            if _matches_ignore(str(rel_file), ignore_patterns):
                continue
            file_result = scan_file(filepath, rules, display_path=str(rel_file).replace("\\", "/"))
            combined.findings.extend(file_result.findings)
            combined.files_scanned += file_result.files_scanned
            combined.lines_scanned += file_result.lines_scanned
            combined.errors.extend(file_result.errors)
    return combined


def _scan_unified_diff(diff_text: str, rules: list[Rule], commit_hash: str = "", author: str = "", date: str = "") -> tuple[list[Finding], int]:
    """Scan added lines in a unified git diff and track accurate target line numbers."""
    findings: list[Finding] = []
    lines_scanned = 0
    current_file = f"[git:{commit_hash[:8]}]" if commit_hash else "[staged]"
    new_lineno = 0

    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:]
            continue
        if line.startswith("@@ "):
            # Parse +start[,count] from hunk header
            parts = line.split("+")
            if len(parts) >= 2:
                num_part = parts[1].split(" ")[0].split(",")[0]
                if num_part.isdigit():
                    new_lineno = max(int(num_part) - 1, 0)
            continue
        if line.startswith("+") and not line.startswith("+++"):
            new_lineno += 1
            lines_scanned += 1
            if _should_skip_file(Path(current_file)) or _should_skip_path(Path(current_file)):
                continue
            clean_line = line[1:]
            for f in _scan_line(clean_line, max(new_lineno, 1), current_file, rules):
                f.commit = commit_hash[:8] if commit_hash else ""
                f.author = author
                f.date = date[:10] if date else ""
                findings.append(f)
    return findings, lines_scanned


def scan_staged(repo_path: Path, rules: list[Rule] | None = None) -> ScanResult:
    """Scan only staged git changes (ideal for pre-commit hooks)."""
    if rules is None:
        rules = RULES
    result = ScanResult()
    try:
        diff = subprocess.check_output(
            ["git", "-C", str(repo_path), "diff", "--cached", "--unified=0", "--no-color"],
            stderr=subprocess.DEVNULL,
            text=True,
            errors="replace",
        )
    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        result.errors.append(f"Git staged diff failed: {e}")
        return result

    ignore_patterns = load_ignore_patterns(repo_path)
    findings, lines_scanned = _scan_unified_diff(diff, rules)
    result.findings = [f for f in findings if not _matches_ignore(f.file, ignore_patterns)]
    result.lines_scanned = lines_scanned
    result.files_scanned = len({f.file for f in result.findings}) if result.findings else (1 if lines_scanned else 0)
    return result


def scan_git_history(repo_path: Path, rules: list[Rule] | None = None,
                     branch: str = "HEAD", depth: int = 50) -> ScanResult:
    """Scan git commit history for leaked secrets across diffs."""
    if rules is None:
        rules = RULES
    result = ScanResult()

    try:
        log_output = subprocess.check_output(
            ["git", "-C", str(repo_path), "log", "--format=%H|%ae|%ai", f"-{depth}", branch],
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        result.errors.append(f"Git log failed: {e}")
        return result

    commits = []
    for line in log_output.strip().splitlines():
        parts = line.split("|", 2)
        if len(parts) == 3:
            commits.append({"hash": parts[0], "author": parts[1], "date": parts[2]})

    seen_files = set()
    for commit in commits:
        try:
            diff = subprocess.check_output(
                ["git", "-C", str(repo_path), "show", "--unified=0", "--no-color", commit["hash"]],
                stderr=subprocess.DEVNULL,
                text=True,
                errors="replace",
            )
        except subprocess.CalledProcessError:
            continue

        findings, lines = _scan_unified_diff(diff, rules, commit["hash"], commit["author"], commit["date"])
        result.lines_scanned += lines
        for f in findings:
            seen_files.add(f.file)
            result.add(f)

    result.files_scanned = len(seen_files)
    return result
