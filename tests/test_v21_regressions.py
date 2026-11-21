"""Regression checks for v2.1 detection, input isolation and reporting fixes."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import javalang
import pytest
from rich.console import Console

import main
from evaluation.thesis_orchestrator import _execute_scan
from vibeguard.layer1_static.ast_parser import ParseStatus, parse_file
from vibeguard.layer1_static.config_parser import parse_config_file
from vibeguard.layer1_static.rules import cwe_798
from vibeguard.layer1_static.scanner import scan_directory

FIXTURES = Path(__file__).parent / "fixtures"
CONTRACT = Path("data/labeled/layer4_random_forest_contract.json")


def test_comment_text_block_keeps_secret_and_source_line() -> None:
    """A text-block delimiter in comments must not consume the real field."""
    parsed = parse_file(FIXTURES / "CommentTextBlockSecret.java")
    findings = cwe_798.detect_in_java(parsed)
    assert parsed.tree is not None
    assert [(f.identifier, f.line) for f in findings] == [("PASSWORD", 4)]


@pytest.mark.parametrize("fallback", [False, True])
def test_controller_returning_call_is_not_suppressed(fallback: bool) -> None:
    """Both parsers must retain unrelated server authorization/validation findings."""
    with (
        patch(
            "javalang.parse.parse", side_effect=javalang.parser.JavaSyntaxError("forced fallback")
        )
        if fallback
        else patch("javalang.parse.parse", wraps=javalang.parse.parse)
    ):
        parsed = main._scan_single_file(FIXTURES / "ServerReturningCall.java", 2_000_000, 5)
    if fallback:
        assert parsed.java_files[0].tree_sitter is not None
    findings = main._run_rules(parsed)
    assert ("CWE-284", "deleteUser") in {(f.cwe_id, f.identifier) for f in findings}
    assert ("CWE-20", "user") in {(f.cwe_id, f.identifier) for f in findings}


def test_config_fallback_reports_only_nonempty_literal() -> None:
    """External-only and empty defaults stay safe; literal defaults are findings."""
    parsed = parse_config_file(FIXTURES / "fallback-credentials.properties")
    findings = cwe_798.detect_in_config(parsed)
    assert [(f.identifier, f.line) for f in findings] == [("password", 2)]
    assert findings[0].redacted_value is not None
    assert "fixtureCredential731" not in findings[0].redacted_value


@pytest.mark.parametrize("kind", ["symlink", "fifo"])
def test_bad_files_do_not_block_other_inputs(tmp_path: Path, kind: str) -> None:
    """A loop or named pipe is explicit failure while adjacent Java still parses."""
    (tmp_path / "Good.java").write_text("class Good {}")
    bad = tmp_path / "Bad.java"
    if kind == "symlink":
        bad.symlink_to(bad.name)
    else:
        os.mkfifo(bad)
    result = scan_directory(tmp_path)
    assert any(f.path.name == "Good.java" and f.status == ParseStatus.OK for f in result.java_files)
    assert not result.complete
    assert result.rejected_paths or any(f.status != ParseStatus.OK for f in result.java_files)


@pytest.mark.parametrize(
    "suffix,content", [("properties", "password\\u200b=value"), ("yml", '"password\\u200b": value')]
)
def test_invisible_config_key_is_a_file_failure(tmp_path: Path, suffix: str, content: str) -> None:
    """Invalid identifier characters cannot discard an otherwise useful report."""
    target = tmp_path / f"application.{suffix}"
    target.write_text(content)
    parsed = parse_config_file(target)
    assert parsed.status == ParseStatus.PARSE_FAILED
    assert "character" in (parsed.error_message or "")


@pytest.mark.parametrize("include_good", [False, True])
def test_incomplete_scan_never_predicts_risk(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], include_good: bool
) -> None:
    """Console and JSON export agree that incomplete analysis cannot establish risk."""
    (tmp_path / "Broken.java").write_text("class Broken { void broken(")
    if include_good:
        (tmp_path / "Server.java").write_text((FIXTURES / "ServerReturningCall.java").read_text())
    assert main.main([str(tmp_path)]) == 1
    output = capsys.readouterr().out
    assert "Assessment incomplete" in output
    assert "confidence" not in output.lower()
    if include_good:
        assert "CWE-284" in output
    execution = _execute_scan(tmp_path, model_contract=CONTRACT, max_bytes=2_000_000, timeout=5)
    assert execution.final_report is None
    assert execution.exit_code == 1
    assert bool(execution.findings) == include_good


def test_deep_rule_failure_preserves_other_file_findings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A real 150-local SQL chain must not wipe out another file's findings."""
    assignments = "String v0 = input;" + "".join(f"String v{i} = v{i-1};" for i in range(1, 151))
    source = "class Deep { void query(String input) {" + assignments
    source += 'jdbc.queryForList("SELECT * FROM users WHERE name = " + v150); }}'
    (tmp_path / "Deep.java").write_text(source)
    (tmp_path / "Server.java").write_text((FIXTURES / "ServerReturningCall.java").read_text())
    assert main.main([str(tmp_path)]) == 1
    output = capsys.readouterr().out
    assert "CWE-284" in output
    assert "Assessment incomplete" in output or "CWE-89" in output


def test_deep_directory_is_rejected_without_recursion(tmp_path: Path) -> None:
    """Bound discovery depth before Python's recursive filesystem walker can fail."""
    directory = tmp_path
    for _ in range(258):
        directory /= "d"
        directory.mkdir()
    (directory / "Deep.java").write_text("class Deep {}")
    result = scan_directory(tmp_path)
    assert not result.complete
    assert any("depth" in item.reason for item in result.rejected_paths)


def test_path_markup_is_literal(tmp_path: Path) -> None:
    """Rich must not turn input-derived path markup into links or styling."""
    target = tmp_path / "[link=x]click.java"
    target.write_text("class Clean {}")
    console = Console(record=True, width=300)
    with patch("main.Console", return_value=console):
        main._print_java_report((parse_file(target),))
    assert "[link=x]click.java" in console.export_text()


def test_large_literal_and_preprocessing_timeout_are_bounded() -> None:
    """Child process bounds both regex regression and the soft-timeout check."""
    code = """
import time
from pathlib import Path
from unittest.mock import patch
from vibeguard.layer1_static import ast_parser
from vibeguard.layer1_static._modern_java_preprocessor import preprocess
preprocess('class A { String text = "' + ' ' * 100_000 + '"; }')
original = ast_parser.preprocess
def slow(source):
    time.sleep(.2)
    return original(source)
with patch.object(ast_parser, 'preprocess', slow):
    parsed = ast_parser._parse_source(Path('A.java'), 'class A {}', .01)
    assert parsed.status == ast_parser.ParseStatus.PARSE_TIMEOUT
"""
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=10
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    "call,expected",
    [
        ("allowed(key)", True),
        ("this.allowed(key)", True),
        ("other.allowed(key)", False),
        ("factory().allowed(key)", False),
    ],
)
def test_helper_delegation_fallback_branches(tmp_path: Path, call: str, expected: bool) -> None:
    """Exercise actual fallback behavior for local, qualified and chained helpers."""
    from vibeguard.layer1_static.rules import cwe_284

    source = """@RestController class Vault {
        @Value("${VAULT_KEY:}") String vaultKey;
        @PostMapping String store(@RequestHeader("X-Key") String key) {
            if (!CALL) return "denied";
            return "ok";
        }
        boolean allowed(String key) { return vaultKey.equals(key); }
        int modern(int x) { return switch(x) { default -> 1; }; }
    }""".replace("CALL", call)
    target = tmp_path / "Vault.java"
    target.write_text(source)
    parsed = parse_file(target)
    assert parsed.tree is None and parsed.tree_sitter is not None
    findings = cwe_284.apply_hand_rolled_guard_context(cwe_284.detect_in_java(parsed), (parsed,))
    assert len(findings) == 1
    assert ("hand-rolled authorization check" in findings[0].message) == expected


def test_nested_and_invisible_config_values_preserve_scored_findings(tmp_path: Path) -> None:
    """Nested fallback literals and invisible edges cannot bypass or abort scoring."""
    (tmp_path / "application.properties").write_text(
        (FIXTURES / "nested-default-credentials.properties").read_text()
    )
    (tmp_path / "Server.java").write_text((FIXTURES / "ServerReturningCall.java").read_text())
    scan = scan_directory(tmp_path)
    findings = main._score_findings(main._run_rules(scan))
    assert len(findings) == 5
    secrets = [item.feature for item in findings if item.feature.cwe_id == "CWE-798"]
    assert {item.identifier for item in secrets} == {"password", "apiKey"}
    assert all((item.redacted_value or "").isprintable() for item in secrets)


@pytest.mark.parametrize("fallback", [False, True])
def test_nested_annotation_default_on_both_parsers(fallback: bool) -> None:
    """Java @Value follows the same nested default rule as configuration files."""
    with (
        patch(
            "javalang.parse.parse", side_effect=javalang.parser.JavaSyntaxError("forced fallback")
        )
        if fallback
        else patch("javalang.parse.parse", wraps=javalang.parse.parse)
    ):
        parsed = parse_file(FIXTURES / "NestedDefaultSecret.java")
    assert parsed.status == ParseStatus.OK
    assert len(cwe_798.detect_in_java(parsed)) == 1


def test_terminal_controls_are_escaped_in_paths(tmp_path: Path) -> None:
    """A literal Rich Text must also neutralize ANSI and bidi source characters."""
    import io

    target = tmp_path / "\x1b[2J\u202eclick.java"
    target.write_text("class Clean {}")
    stream = io.StringIO()
    console = Console(file=stream, width=300, color_system=None)
    with patch("main.Console", return_value=console):
        main._print_java_report((parse_file(target),))
    output = stream.getvalue()
    assert "\x1b" not in output and "\u202e" not in output
    assert r"\x1b[2J\u202eclick.java" in output


def test_terminal_controls_are_escaped_in_failure_diagnostics(tmp_path: Path) -> None:
    """Parser warnings and incomplete-scan tables must preserve visible diagnostics."""
    target = tmp_path / "\x1b[2J\u202e\r\nBroken.java"
    target.write_text("class Broken { void broken(")
    result = subprocess.run(
        [sys.executable, "main.py", str(target)], capture_output=True, text=True, timeout=30
    )
    assert result.returncode == 1
    assert "Assessment incomplete" in result.stdout
    assert "Syntax error parsing" in result.stderr
    assert r"\x1b[2J\u202e\r\nBroken.java" in result.stderr
    assert "\x1b" not in result.stdout + result.stderr
    assert "\u202e" not in result.stdout + result.stderr
