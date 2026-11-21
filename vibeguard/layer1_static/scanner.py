"""Layer 1 scanner: orchestrates ast_parser/config_parser across a directory tree.

Never executes or evaluates any content from a target file: Java source
is only ever parsed into an AST via ``javalang``/Tree-sitter, and config
files are only ever parsed into key-value pairs via a hand-rolled
reader (``.properties``) or PyYAML's ``SafeLoader`` (``.yml``/
``.yaml``) - neither path constructs or runs arbitrary code from the
file being analysed. Build files (``pom.xml``, ``build.gradle``) are no
longer read at all: their only consumer, the CWE-1035 rule, was replaced
by CWE-89 on 2026-10-28 (see IMPLEMENTATION_LOG.md).

This module's one added responsibility beyond the individual parsers is
directory-tree orchestration with path-traversal containment: every file
handed to a parser is verified, after resolving symlinks, to sit inside
the configured scan root. A sample-apps repository can contain a symlink
(accidental, or adversarial in a public-repo dataset) that points outside
the intended root; without this check, such a file would be silently
parsed and its findings misattributed to the scanned project. See
IMPLEMENTATION_LOG.md for how this was verified with a real symlink
escape rather than assumed safe.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from pathlib import Path

from vibeguard._display import escape_controls
from vibeguard.layer1_static.ast_parser import (
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_PARSE_TIMEOUT_SECONDS,
    ParsedFile,
    ParseStatus,
    parse_file,
)
from vibeguard.layer1_static.config_parser import (
    CONFIG_FILE_SUFFIXES,
    ParsedConfigFile,
    is_conventional_config_path,
    parse_config_file,
)

logger = logging.getLogger(__name__)

_JAVA_SUFFIX = ".java"
# Build output, dependency caches, and IDE metadata: never *production*
# source. Build output contains verbatim *copies* of real source files
# (e.g. Maven copies src/main/resources/*.properties into
# target/classes/) that would double-count the same finding. Matched
# case-insensitively.
_EXCLUDED_DIR_NAMES = frozenset(
    {
        ".git",
        "target",  # Maven build output
        "build",  # Gradle build output
        "out",  # IntelliJ default build output
        "bin",  # Eclipse build output
        ".gradle",  # Gradle cache/wrapper
        ".mvn",  # Maven wrapper metadata
        "node_modules",  # JS deps, occasionally present in monorepos
        ".idea",  # IDE metadata
        ".vscode",  # IDE metadata
        ".settings",  # Eclipse project metadata
    }
)

# Test source roots are excluded too, but *only* when the directory name
# sits in a conventional location - directly under a "src" directory
# (Maven/Gradle's "src/test/..." layout) or at the scan root itself
# ("<root>/test(s)/..."). A bare name match anywhere in the tree would
# also exclude a *production* package that happens to be named "test"
# (e.g. "com.example.test"), which is a real, not hypothetical,
# false-exclusion risk - found via targeted testing, not assumed safe.
# "it" (Maven Failsafe's integration-test source root, "src/it/...") was
# added after scanning WebGoat found integration-test fixture literals
# (e.g. a form field value like "password" used to drive a login test)
# being scanned as production credentials - see IMPLEMENTATION_LOG.md
# 2026-09-04. Carries the same narrow, two-location protection as
# "test"/"tests" above: a package segment named "it" *nested* deeper in
# the tree is left alone, only a top-level "src/it/" or "<root>/it/" is
# excluded.
# "integtest" (Gradle's own integration-test source-set convention,
# distinct from Maven Failsafe's "it") was added after scanning
# Netflix/genie found the identical false-positive shape one build tool
# over: "src/integTest/resources/application-db-mysql.yml" carrying a
# throwaway local test-database password ("password") flagged as a
# production CWE-798 finding - see IMPLEMENTATION_LOG.md 2026-10-20.
_TEST_DIR_NAMES = frozenset({"test", "tests", "it", "integtest"})


@dataclass(frozen=True)
class RejectedPath:
    """A discovered file that was excluded from the scan, and why."""

    path: Path
    reason: str


@dataclass(frozen=True)
class ScanResult:
    """Structured result of scanning one directory tree."""

    root: Path
    java_files: tuple[ParsedFile, ...]
    config_files: tuple[ParsedConfigFile, ...]
    rejected_paths: tuple[RejectedPath, ...]

    @property
    def complete(self) -> bool:
        """Whether every discovered input parsed successfully without rejected paths."""
        files: tuple[ParsedFile | ParsedConfigFile, ...] = (*self.java_files, *self.config_files)
        return (
            bool(files)
            and not self.rejected_paths
            and all(item.status == ParseStatus.OK for item in files)
        )


def scan_directory(
    root: Path,
    *,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
    timeout_seconds: float = DEFAULT_PARSE_TIMEOUT_SECONDS,
) -> ScanResult:
    """Recursively parse every ``.java`` file and conventional config file under root.

    Args:
        root: Directory to scan. Resolved to its canonical, symlink-free
            form; every file discovered underneath it is re-verified to
            still resolve inside that canonical root before being
            parsed (see module docstring).
        max_bytes: Passed through to both parsers' per-file size limit.
        timeout_seconds: Passed through to both parsers' per-file soft
            timeout.

    Returns:
        A ScanResult. Files that fail the containment check are never
        parsed and never silently dropped - they show up in
        ``rejected_paths`` with a reason, the same fail-closed
        philosophy as the individual parsers' ``ParseStatus``.

    Raises:
        NotADirectoryError: If ``root`` doesn't resolve to an existing
            directory. This is a caller usage error, not adversarial
            scan input, so it's raised immediately rather than folded
            into the result.
    """
    resolved_root = root.resolve()
    if not resolved_root.is_dir():
        raise NotADirectoryError(f"{root} is not a directory")

    java_results: list[ParsedFile] = []
    config_results: list[ParsedConfigFile] = []
    rejected: list[RejectedPath] = []

    for candidate in _discover_candidate_files(resolved_root, rejected):
        rejection = _containment_rejection(candidate, resolved_root)
        if rejection is not None:
            rejected.append(rejection)
            continue
        if candidate.suffix.lower() == _JAVA_SUFFIX:
            java_results.append(
                parse_file(candidate, max_bytes=max_bytes, timeout_seconds=timeout_seconds)
            )
        else:
            config_results.append(
                parse_config_file(candidate, max_bytes=max_bytes, timeout_seconds=timeout_seconds)
            )

    return ScanResult(
        root=resolved_root,
        java_files=tuple(java_results),
        config_files=tuple(config_results),
        rejected_paths=tuple(rejected),
    )


def _discover_candidate_files(
    resolved_root: Path, rejected: list[RejectedPath] | None = None
) -> list[Path]:
    """Walk iteratively, recording unreadable or excessively deep subtrees."""
    if rejected is None:
        rejected = []
    matches: list[Path] = []
    pending = [(resolved_root, 0)]
    while pending:
        directory, depth = pending.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    candidate = Path(entry.path)
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name.lower() in _EXCLUDED_DIR_NAMES or _is_conventional_test_root(
                            directory, entry.name, resolved_root
                        ):
                            continue
                        if depth >= 256:
                            rejected.append(RejectedPath(candidate, "directory depth exceeds 256"))
                        else:
                            pending.append((candidate, depth + 1))
                    elif candidate.suffix.lower() == _JAVA_SUFFIX or (
                        candidate.suffix.lower() in CONFIG_FILE_SUFFIXES
                        and is_conventional_config_path(candidate)
                    ):
                        matches.append(candidate)
        except OSError as exc:
            rejected.append(RejectedPath(directory, f"cannot enumerate directory: {exc}"))
    return sorted(matches)


def _is_conventional_test_root(dirpath: Path, dirname: str, resolved_root: Path) -> bool:
    """Whether ``dirpath/dirname`` is a conventional test source root.

    Only two shapes count: directly under a ``src`` directory (Maven/
    Gradle's ``src/test/...`` layout, including in a multi-module repo
    where ``src`` isn't at the scan root) or directly under the scan
    root itself (``<root>/test(s)/...``). Anything else - a nested
    package that happens to be named ``test``/``tests`` deeper in the
    tree without one of these two parents - is left alone and scanned
    like any other directory, since that shape is at least as likely to
    be production code as a real test root.
    """
    if dirname.lower() not in _TEST_DIR_NAMES:
        return False
    return dirpath == resolved_root or dirpath.name.lower() == "src"


def _containment_rejection(candidate: Path, resolved_root: Path) -> RejectedPath | None:
    """Return a RejectedPath if ``candidate`` resolves outside ``resolved_root``."""
    try:
        resolved_candidate = candidate.resolve()
    except (OSError, RuntimeError) as exc:
        logger.warning(
            "Rejecting %s: cannot resolve: %s",
            escape_controls(str(candidate)),
            escape_controls(str(exc)),
        )
        return RejectedPath(path=candidate, reason=f"cannot resolve path: {exc}")

    if resolved_candidate.is_relative_to(resolved_root):
        return None

    logger.warning(
        "Rejecting %s: resolves to %s, outside scan root %s (possible symlink escape)",
        escape_controls(str(candidate)),
        escape_controls(str(resolved_candidate)),
        escape_controls(str(resolved_root)),
    )
    return RejectedPath(
        path=candidate,
        reason=f"resolves to {resolved_candidate}, outside scan root {resolved_root}",
    )
