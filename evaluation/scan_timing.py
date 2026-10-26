"""Scan-time measurement for thesis Chapter 4 evaluation.

The approved proposal lists scan time per application on a 16GB MacBook
as an evaluation metric. This module measures it by timing the real,
user-facing command - ``python main.py <project>`` - once per project, in
a fresh subprocess. Each figure therefore includes everything a developer
waits for: interpreter start-up, imports, Layer 1 parsing and rules,
Layers 2-3, the Layer 4 retraining-based model contract and the Layer 5
SHAP report. Like ``main.py`` itself, nothing from a scanned project is
ever executed - only its text is parsed.

One untimed warm-up scan runs first, so the first project does not also
pay for Python bytecode compilation and a cold disk cache.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import resource
import signal
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from rich.console import Console
from rich.table import Table

from vibeguard.layer1_static.scanner import _discover_candidate_files

_REPO_ROOT = Path(__file__).resolve().parents[1]
_MAIN_SCRIPT = _REPO_ROOT / "main.py"
_DEFAULT_PROJECTS_JSON = _REPO_ROOT / "data" / "labeled" / "layer4_projects.json"
# main.py exits 0 (clean) or 1 (findings) after a complete run, but also 1
# after a scoring or reporting error. A run counts as completed only if it
# also printed the Layer 4 report and raised no uncaught exception: the
# marker is the report's first table, so a crash later in the report would
# otherwise still look complete.
_COMPLETED_EXIT_CODES = frozenset({0, 1})
_REPORT_MARKER = "VibeGuard Layer 4 - Project Risk Prediction"
_TRACEBACK_MARKER = "Traceback (most recent call last)"
# A backstop above main.py's own 300s supervisor budget, which fires first.
_DEFAULT_TIMEOUT_SECONDS = 600.0


@dataclass(frozen=True)
class ScanTiming:
    """Wall-clock time of one full ``main.py`` scan of one project."""

    project_path: Path
    java_file_count: int
    seconds: float
    exit_code: int | None
    completed: bool


@dataclass(frozen=True)
class MachineInfo:
    """The machine the timings were taken on."""

    platform: str
    processor: str
    cpu_count: int
    memory_bytes: int
    python_version: str


@dataclass(frozen=True)
class ScanTimingReport:
    """Per-project scan timings plus the machine they were measured on.

    ``peak_scan_memory_bytes`` is the largest resident memory reached by
    any scan subprocess this run started (the operating system's maximum
    across all waited-for child processes), not a per-project figure.
    """

    machine: MachineInfo
    timings: tuple[ScanTiming, ...]
    peak_scan_memory_bytes: int

    @property
    def completed_seconds(self) -> tuple[float, ...]:
        """Wall-clock seconds of every completed scan, in run order."""
        return tuple(timing.seconds for timing in self.timings if timing.completed)

    @property
    def failed_count(self) -> int:
        """Scans that did not complete (error, crash or timeout)."""
        return sum(1 for timing in self.timings if not timing.completed)


def labelled_dataset_project_paths(projects_json: Path) -> tuple[Path, ...]:
    """Resolve every project directory in the committed Layer 4 dataset.

    Args:
        projects_json: The labelled dataset file (``layer4_projects.json``).

    Returns:
        One resolved project directory per dataset entry, in file order.

    Raises:
        ValueError: If an entry's ``source_path`` is absolute, contains
            ``..``, or does not name an existing directory in the repo.
    """
    try:
        projects = json.loads(projects_json.read_text(encoding="utf-8"))["projects"]
    except (OSError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise ValueError(f"could not read labelled dataset projects: {exc}") from exc
    if not isinstance(projects, list):
        raise ValueError("labelled dataset 'projects' must be a list")
    paths: list[Path] = []
    for project in projects:
        if not isinstance(project, dict):
            raise ValueError("every labelled dataset project must be an object")
        relative = Path(str(project.get("source_path", "")))
        if not relative.parts or relative.is_absolute() or ".." in relative.parts:
            raise ValueError(f"dataset source_path must be a relative repo path: {relative}")
        resolved = (_REPO_ROOT / relative).resolve()
        if not resolved.is_relative_to(_REPO_ROOT):
            # A symlink inside the repo can still resolve outside it.
            raise ValueError(f"dataset source_path resolves outside the repo: {relative}")
        if not resolved.is_dir():
            raise ValueError(f"dataset project directory does not exist: {relative}")
        paths.append(resolved)
    return tuple(paths)


def time_project_scan(
    project_path: Path, *, timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS
) -> ScanTiming:
    """Time one full ``main.py`` scan of one project directory.

    Args:
        project_path: Project directory to scan.
        timeout_seconds: Hard wall-clock limit for this one scan.

    Returns:
        The timing, marked not completed if the scan errored, crashed or
        timed out - a failed scan is reported, never silently dropped.
    """
    resolved = project_path.resolve()
    java_file_count = _count_discovered_java_files(resolved)
    start = time.perf_counter()
    try:
        completed = _run_main(resolved, timeout_seconds)
    except subprocess.TimeoutExpired:
        return ScanTiming(resolved, java_file_count, time.perf_counter() - start, None, False)
    elapsed = time.perf_counter() - start
    finished = (
        completed.returncode in _COMPLETED_EXIT_CODES
        and _REPORT_MARKER in completed.stdout
        and _TRACEBACK_MARKER not in completed.stderr
    )
    return ScanTiming(resolved, java_file_count, elapsed, completed.returncode, finished)


def time_projects(
    project_paths: tuple[Path, ...],
    *,
    timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
    warm_up: bool = True,
) -> ScanTimingReport:
    """Time a full scan of each project, after one untimed warm-up scan.

    Args:
        project_paths: Project directories to time, in order.
        timeout_seconds: Hard wall-clock limit per scan.
        warm_up: Whether to run one untimed scan of the first project first.

    Returns:
        Every timing plus the machine description and peak scan memory.

    Raises:
        ValueError: If ``project_paths`` is empty.
    """
    if not project_paths:
        raise ValueError("no projects to time")
    if warm_up:
        try:
            _run_main(project_paths[0].resolve(), timeout_seconds)
        except subprocess.TimeoutExpired:
            pass  # The timed run of the same project reports the timeout.
    timings = tuple(
        time_project_scan(path, timeout_seconds=timeout_seconds) for path in project_paths
    )
    return ScanTimingReport(
        machine=describe_machine(),
        timings=timings,
        peak_scan_memory_bytes=_peak_child_memory_bytes(),
    )


def describe_machine() -> MachineInfo:
    """Describe the current machine for the thesis's evaluation setup."""
    return MachineInfo(
        platform=platform.platform(),
        processor=_processor_name(),
        cpu_count=os.cpu_count() or 0,
        memory_bytes=os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES"),
        python_version=platform.python_version(),
    )


def build_json_report(report: ScanTimingReport) -> dict[str, object]:
    """Convert a scan-timing report into a JSON-serializable mapping."""
    seconds = report.completed_seconds
    return {
        "machine": {
            "platform": report.machine.platform,
            "processor": report.machine.processor,
            "cpu_count": report.machine.cpu_count,
            "memory_bytes": report.machine.memory_bytes,
            "python_version": report.machine.python_version,
        },
        "timings": [
            {
                "project_path": _display_path(timing.project_path),
                "java_file_count": timing.java_file_count,
                "seconds": timing.seconds,
                "exit_code": timing.exit_code,
                "completed": timing.completed,
            }
            for timing in report.timings
        ],
        "summary": {
            "project_count": len(report.timings),
            "completed_count": len(seconds),
            "failed_count": report.failed_count,
            "median_seconds": statistics.median(seconds) if seconds else None,
            "mean_seconds": statistics.mean(seconds) if seconds else None,
            "min_seconds": min(seconds) if seconds else None,
            "max_seconds": max(seconds) if seconds else None,
            "total_seconds": sum(seconds),
            "peak_scan_memory_bytes": report.peak_scan_memory_bytes,
        },
    }


def render_console_report(report: ScanTimingReport, *, console: Console | None = None) -> None:
    """Render per-project timings and their summary to the console."""
    target_console = console or Console()
    machine = report.machine
    target_console.print(
        f"Machine: {machine.processor}, {machine.cpu_count} CPUs, "
        f"{machine.memory_bytes / 2**30:.0f} GiB RAM, {machine.platform}, "
        f"Python {machine.python_version}"
    )
    timing_table = Table(title="VibeGuard Scan Time - Per Project (full main.py run)")
    timing_table.add_column("Project", overflow="fold")
    timing_table.add_column("Java Files")
    timing_table.add_column("Seconds")
    timing_table.add_column("Status")
    for timing in report.timings:
        timing_table.add_row(
            _display_path(timing.project_path),
            str(timing.java_file_count),
            f"{timing.seconds:.2f}",
            "completed" if timing.completed else f"FAILED (exit {timing.exit_code})",
        )
    target_console.print(timing_table)

    seconds = report.completed_seconds
    summary_table = Table(title="VibeGuard Scan Time - Summary")
    for column in ("Projects", "Completed", "Failed", "Median s", "Max s", "Peak Memory"):
        summary_table.add_column(column)
    summary_table.add_row(
        str(len(report.timings)),
        str(len(seconds)),
        str(report.failed_count),
        f"{statistics.median(seconds):.2f}" if seconds else "-",
        f"{max(seconds):.2f}" if seconds else "-",
        f"{report.peak_scan_memory_bytes / 2**20:.0f} MiB",
    )
    target_console.print(summary_table)


def main(argv: list[str] | None = None) -> int:
    """Run the scan-time measurement from the command line."""
    args = _parse_args(argv)
    try:
        paths = tuple(path.resolve() for path in args.paths)
        if args.labelled_dataset:
            paths = labelled_dataset_project_paths(_DEFAULT_PROJECTS_JSON) + paths
        for path in paths:
            if not path.is_dir():
                raise ValueError(f"{path} is not a directory")
        report = time_projects(paths, timeout_seconds=args.timeout)
        if args.json_out is not None:
            args.json_out.write_text(
                json.dumps(build_json_report(report), indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
        else:
            render_console_report(report)
    except (ValueError, OSError) as exc:
        print(f"Scan-time measurement failed: {exc}", file=sys.stderr)
        return 1
    return 0 if report.failed_count == 0 else 1


def _run_main(project_path: Path, timeout_seconds: float) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, str(_MAIN_SCRIPT), str(project_path)]
    # Its own session, so a timeout can kill main.py's supervised worker
    # too: killing only the direct child (the supervisor) left the worker
    # running, still loading the CPU for every later timed scan. The same
    # session also keeps a terminal Ctrl+C from reaching the scan, so any
    # interruption, not only a timeout, must kill the group here.
    with subprocess.Popen(
        command,
        cwd=_REPO_ROOT,
        env=_child_environment(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        start_new_session=True,
    ) as process:
        try:
            stdout, stderr = process.communicate(timeout=timeout_seconds)
        except BaseException:
            _kill_process_group(process)
            process.communicate()
            raise
    return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)


def _child_environment() -> dict[str, str]:
    # Rich wraps the report title in a narrow inherited COLUMNS, which would
    # hide _REPORT_MARKER and mark a successful scan as failed.
    return {**os.environ, "COLUMNS": "200"}


def _kill_process_group(process: subprocess.Popen[str]) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass  # The whole group already exited.


def _count_discovered_java_files(project_path: Path) -> int:
    # Discovery only (same exclusions as a real scan), no parsing.
    if not project_path.is_dir():
        return 0
    return sum(
        1 for path in _discover_candidate_files(project_path) if path.suffix.lower() == ".java"
    )


def _peak_child_memory_bytes() -> int:
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    # ru_maxrss is in bytes on macOS but in kilobytes on Linux.
    return peak if sys.platform == "darwin" else peak * 1024


def _processor_name() -> str:
    if sys.platform == "darwin":
        try:
            completed = subprocess.run(
                ["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            completed = None
        if completed is not None and completed.returncode == 0 and completed.stdout.strip():
            return completed.stdout.strip()
    return platform.processor() or platform.machine()


def _display_path(path: Path) -> str:
    try:
        return str(path.relative_to(_REPO_ROOT))
    except ValueError:
        return str(path)


def _positive_finite_seconds(text: str) -> float:
    try:
        seconds = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError(f"must be a finite number above 0, got {text!r}")
    return seconds


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m evaluation.scan_timing",
        description=(
            "Time a full VibeGuard scan (python main.py <project>) of each "
            "project directory, one fresh subprocess per project."
        ),
    )
    parser.add_argument("paths", nargs="*", type=Path, help="Project directories to time.")
    parser.add_argument(
        "--labelled-dataset",
        action="store_true",
        help="Also time every project in data/labeled/layer4_projects.json (timed first).",
    )
    parser.add_argument(
        "--timeout",
        type=_positive_finite_seconds,
        default=_DEFAULT_TIMEOUT_SECONDS,
        help=f"Hard per-scan time limit in seconds (default: {_DEFAULT_TIMEOUT_SECONDS:.0f}).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        help="Write a machine-readable JSON report to this path instead of the console.",
    )
    return parser.parse_args(argv)


if __name__ == "__main__":
    raise SystemExit(main())
