# secret-scan

[![CI](https://github.com/mugosec/secret-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/mugosec/secret-scan/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

**Zero-dependency secrets scanner for codebases, staged git diffs, and commit history.**  
Built for AppSec teams, DevSecOps pipelines, and Web2/Web3 developers. Runs cleanly anywhere Python 3.11+ runs (`Linux · macOS · Windows`).

---

## Why `secret-scan`?

- **Zero runtime dependencies** — pure Python stdlib; installs in under a second
- **SARIF v2.1.0 output** — drop findings directly into **GitHub Code Scanning / Security tab**
- **Reusable GitHub Action (`action.yml`) & `pre-commit` hook** — block secrets before push or merge
- **Modern AI, Cloud & Web3 coverage** — OpenAI `sk-proj-`, Anthropic `sk-ant-`, Hugging Face, Groq, OpenRouter, Perplexity, Supabase, Vercel, Cloudflare, context-verified EVM private keys & BIP-39 mnemonics, Alchemy/Infura RPC keys, plus AWS/GCP/Azure/GitHub/Stripe/Slack/DB URLs
- **Low false-positive design** — Shannon entropy filtering, lockfile skipping, `.secretscanignore`, and inline `# secret-scan:ignore` comments
- **Automatic redaction** — never prints raw credentials in logs or terminal output

---

## Example Output

```text
$ secret-scan scan tests/fixtures/fake_secrets.py --no-color

  Secrets Scanner v1.2.0 · mugosec · github.com/mugosec/secret-scan

  Scanning: tests/fixtures/fake_secrets.py

  [!] CRITICAL (1)
  ──────────────────────────────────────────────────────────
  OpenSSH Private Key
    Service  : Cryptography
    Location : tests/fixtures/fake_secrets.py:15
    Match    : -----B...----

  [!] HIGH (1)
  ──────────────────────────────────────────────────────────
  Hardcoded Secret
    Service  : Generic
    Location : tests/fixtures/fake_secrets.py:5
    Match    : SECRET...EMI"

────────────────────────────────────────────────────────────
  SCAN COMPLETE
────────────────────────────────────────────────────────────
  Files scanned   : 1
  Lines scanned   : 15
  Time elapsed    : 0.02s

  Findings        : 2 (CRITICAL: 1, HIGH: 1)
```

---

## Quick Start

```bash
git clone https://github.com/mugosec/secret-scan
cd secret-scan
pip install -e .
```

### Usage

```bash
# Scan a directory
secret-scan scan .

# Scan only staged git changes before committing
secret-scan staged .

# Scan commit history (last 100 commits)
secret-scan git . --depth 100 --branch main

# Emit SARIF v2.1.0 for GitHub Code Scanning
secret-scan scan . --format sarif > results.sarif

# JSON output & severity threshold for CI
secret-scan scan . --format json --severity HIGH

# List all detection rules
secret-scan rules
```

---

## GitHub Actions & Code Scanning (`SARIF`)

Drop directly into any workflow using `uses: mugosec/secret-scan@main`:

```yaml
name: Secret Scan
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  secrets:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: mugosec/secret-scan@main
        id: scan
        continue-on-error: true
        with:
          format: sarif
          sarif-file: secret-scan.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: secret-scan.sarif
```

## Pre-Commit Hook

Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/mugosec/secret-scan
    rev: main
    hooks:
      - id: secret-scan
```

## Suppressing False Positives

- **Line-level:** append `# secret-scan:ignore` or `// secret-scan:ignore`
- **Path-level:** add glob patterns to `.secretscanignore` in your repository root

---

## Tests

```bash
pip install -e ".[dev]"
pytest tests/ -v
```

```text
secret_scan/
├── cli.py       — argparse CLI (scan, staged, git, rules)
├── scanner.py   — directory, staged diff, and git-history engine + ignore support
├── rules.py     — 60+ high-signal rules (AI, Cloud, Web3, DB, Auth, Crypto)
├── entropy.py   — Shannon entropy analysis
└── output.py    — colored terminal, JSON, and SARIF v2.1.0 formatters
```

---

MIT License · Built by **[mugosec](https://github.com/mugosec)**
