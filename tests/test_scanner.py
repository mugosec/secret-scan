"""Unit tests for secret_scan."""

import json
import subprocess
import pytest
from pathlib import Path
from secret_scan.scanner import scan_file, scan_directory, scan_staged, ScanResult
from secret_scan.output import print_findings_sarif, print_findings_json
from secret_scan.rules import RULES, get_rule_by_id
from secret_scan.entropy import shannon_entropy, find_high_entropy_base64, is_high_entropy

# Construct test credential strings at runtime to avoid triggering
# repository secret scanners (values are structurally valid but cryptographically fake)
_SLACK = "xoxb-" + "12345678901-12345678901-" + "abcdefghijklmnopqrstuvwx"
_STRIPE = "sk_" + "live_51ABCDEFghijklmnopqrstuvwx"
_GHP = "ghp_" + "abcdefghijklmnopqrstuvwxyz1234567890"
_OPENAI = "sk-" + "proj-" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890ABCD"
_ANTHROPIC = "sk-" + "ant-api03-" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890abcdef12345"
_HF = "hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYz12345678"
_EVM_PRIV = "0x" + "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
    ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)


class TestEntropy:
    def test_uniform_string_low_entropy(self):
        assert shannon_entropy("aaaaaaaaaa") == 0.0

    def test_random_string_high_entropy(self):
        assert shannon_entropy("aB3dEf7hIj") > 3.0

    def test_empty_string(self):
        assert shannon_entropy("") == 0.0

    def test_is_high_entropy_true(self):
        assert is_high_entropy("wJalrXUtnFEMI/K7MDENG/bPxRfi", threshold=3.5)

    def test_is_high_entropy_false(self):
        assert not is_high_entropy("aaaaaa", threshold=3.5)

    def test_find_high_entropy_base64_detects(self):
        line = 'token = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY1234"'
        results = find_high_entropy_base64(line, threshold=4.0)
        assert len(results) >= 1

    def test_find_high_entropy_base64_ignores_low(self):
        line = 'name = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"'
        results = find_high_entropy_base64(line, threshold=4.0)
        assert results == []


class TestRules:
    def test_all_rules_compile(self):
        for rule in RULES:
            assert rule.compiled() is not None

    def test_get_rule_by_id(self):
        rule = get_rule_by_id("aws-access-key-id")
        assert rule is not None
        assert rule.severity == "CRITICAL"

    def test_get_rule_by_id_missing(self):
        assert get_rule_by_id("nonexistent-rule") is None

    def test_rule_count(self):
        assert len(RULES) >= 55

    def test_aws_key_pattern(self):
        assert get_rule_by_id("aws-access-key-id").compiled().search("AKIAIOSFODNN7EXAMPLE") is not None

    def test_github_pat_pattern(self):
        assert get_rule_by_id("github-pat-classic").compiled().search(_GHP) is not None

    def test_openai_project_key_pattern(self):
        assert get_rule_by_id("openai-project-key").compiled().search(_OPENAI) is not None

    def test_anthropic_key_pattern(self):
        assert get_rule_by_id("anthropic-api-key").compiled().search(_ANTHROPIC) is not None

    def test_huggingface_token_pattern(self):
        assert get_rule_by_id("huggingface-token").compiled().search(_HF) is not None

    def test_evm_private_key_context_matches_and_avoids_tx_hash(self):
        rule = get_rule_by_id("evm-private-key-context").compiled()
        assert rule.search(f'DEPLOYER_KEY = "{_EVM_PRIV}"') is not None
        assert rule.search(f'TX_HASH = "{_EVM_PRIV}"') is None

    def test_stripe_key_pattern(self):
        assert get_rule_by_id("stripe-secret-key").compiled().search(_STRIPE) is not None

    def test_slack_token_pattern(self):
        assert get_rule_by_id("slack-bot-token").compiled().search(_SLACK) is not None

    def test_jwt_pattern(self):
        assert get_rule_by_id("jwt-token").compiled().search(_JWT) is not None

    def test_ssh_key_pattern(self):
        assert get_rule_by_id("openssh-private-key").compiled().search("-----BEGIN OPENSSH PRIVATE KEY-----") is not None

    def test_postgres_url_pattern(self):
        assert get_rule_by_id("postgres-url").compiled().search("postgres://admin:password@db.example.com/mydb") is not None

    def test_stopword_not_triggered(self):
        from secret_scan.scanner import _contains_stopword
        assert _contains_stopword("changeme") is True
        assert _contains_stopword("sk_live_realkey123") is False


class TestScanner:
    def test_scan_fixture_file(self, tmp_path):
        secret_file = tmp_path / "secrets.py"
        secret_file.write_text(
            f'SLACK = "{_SLACK}"\n'
            'SSH = "-----BEGIN OPENSSH PRIVATE KEY-----"\n'
        )
        result = scan_file(secret_file)
        assert result.files_scanned == 1
        assert result.lines_scanned == 2
        assert len(result.findings) >= 2

    def test_inline_ignore_suppression(self, tmp_path):
        f = tmp_path / "ignored.py"
        f.write_text(f'TOKEN = "{_GHP}"  # secret-scan:ignore\n')
        result = scan_file(f)
        assert result.findings == []

    def test_secretscanignore_file(self, tmp_path):
        (tmp_path / ".secretscanignore").write_text("fixtures/*\n")
        (tmp_path / "fixtures").mkdir()
        (tmp_path / "fixtures" / "mock.py").write_text(f'TOKEN = "{_GHP}"\n')
        result = scan_directory(tmp_path)
        assert result.findings == []

    def test_scan_clean_file(self, tmp_path):
        clean_file = tmp_path / "clean.py"
        clean_file.write_text('x = 1\nprint("hello world")\n')
        result = scan_file(clean_file)
        assert result.findings == []

    def test_scan_directory(self, tmp_path):
        (tmp_path / "a.py").write_text('KEY = "-----BEGIN RSA PRIVATE KEY-----"\n')
        (tmp_path / "subdir").mkdir()
        (tmp_path / "subdir" / "b.py").write_text(f'TOKEN = "{_GHP}"\n')
        result = scan_directory(tmp_path)
        assert result.files_scanned == 2
        assert len(result.findings) >= 2

    def test_skips_node_modules(self, tmp_path):
        nm = tmp_path / "node_modules"
        nm.mkdir()
        (nm / "secret.js").write_text('KEY = "-----BEGIN RSA PRIVATE KEY-----"\n')
        result = scan_directory(tmp_path)
        assert result.findings == []

    def test_severity_levels(self, tmp_path):
        f = tmp_path / "f.py"
        f.write_text('KEY = "-----BEGIN RSA PRIVATE KEY-----"\n')
        result = scan_file(f)
        for finding in result.findings:
            assert finding.severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}

    def test_finding_redaction(self, tmp_path):
        f = tmp_path / "f.py"
        f.write_text('KEY = "-----BEGIN RSA PRIVATE KEY-----"\n')
        result = scan_file(f)
        for finding in result.findings:
            redacted = finding.redacted_match
            assert "..." in redacted or redacted == "***REDACTED***"

    def test_sarif_and_json_output(self, tmp_path):
        f = tmp_path / "f.py"
        f.write_text(f'API = "{_OPENAI}"\n')
        result = scan_file(f)
        sarif = json.loads(print_findings_sarif(result))
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) >= 1
        assert sarif["runs"][0]["tool"]["driver"]["name"] == "secret-scan"
        j = json.loads(print_findings_json(result))
        assert j["summary"]["total"] >= 1

    def test_scan_staged_diff(self, tmp_path):
        subprocess.run(["git", "-C", str(tmp_path), "init"], check=True, capture_output=True)
        (tmp_path / "app.py").write_text(f'AI_KEY = "{_ANTHROPIC}"\n')
        subprocess.run(["git", "-C", str(tmp_path), "add", "app.py"], check=True, capture_output=True)
        res = scan_staged(tmp_path)
        assert len(res.findings) >= 1
        assert res.findings[0].rule_id == "anthropic-api-key"
