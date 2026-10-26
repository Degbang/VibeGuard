"""Tests for the scan-time measurement harness."""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from evaluation import scan_timing

REPO_ROOT = Path(__file__).resolve().parents[1]
REAL_PROJECTS_JSON = REPO_ROOT / "data" / "labeled" / "layer4_projects.json"
SMALL_PROJECT = REPO_ROOT / "data" / "sample_apps" / "layer4_training" / "clean-orders-service"


def test_labelled_dataset_project_paths_resolves_every_dataset_project() -> None:
    paths = scan_timing.labelled_dataset_project_paths(REAL_PROJECTS_JSON)

    assert len(paths) == 64
    assert len(set(paths)) == 64
    for path in paths:
        assert path.is_dir()
        assert path.is_relative_to(REPO_ROOT)


@pytest.mark.parametrize(
    ("source_path", "message"),
    [
        ("../outside", "relative repo path"),
        ("/etc", "relative repo path"),
        ("", "relative repo path"),
        ("data/sample_apps/does-not-exist", "does not exist"),
    ],
)
def test_labelled_dataset_project_paths_fails_closed_for_bad_source_path(
    tmp_path: Path, source_path: str, message: str
) -> None:
    projects_json = tmp_path / "projects.json"
    projects_json.write_text(json.dumps({"projects": [{"source_path": source_path}]}))

    with pytest.raises(ValueError, match=message):
        scan_timing.labelled_dataset_project_paths(projects_json)


@pytest.mark.parametrize(
    "payload",
    ['{"projects": "not-a-list"}', '{"projects": ["not-an-object"]}', '{"other": []}', "{"],
)
def test_labelled_dataset_project_paths_fails_closed_for_malformed_file(
    tmp_path: Path, payload: str
) -> None:
    projects_json = tmp_path / "projects.json"
    projects_json.write_text(payload)

    with pytest.raises(ValueError):
        scan_timing.labelled_dataset_project_paths(projects_json)


def test_main_times_a_real_project_end_to_end(tmp_path: Path) -> None:
    """A genuine ``main.py`` subprocess run (plus the untimed warm-up),
    not a mock - the timing is only meaningful if it is the real command."""
    output_path = tmp_path / "timing.json"

    exit_code = scan_timing.main([str(SMALL_PROJECT), "--json-out", str(output_path)])

    assert exit_code == 0
    payload = json.loads(output_path.read_text(encoding="utf-8"))
    [timing] = payload["timings"]
    assert timing["project_path"] == "data/sample_apps/layer4_training/clean-orders-service"
    assert timing["completed"] is True
    assert timing["exit_code"] in (0, 1)
    assert timing["java_file_count"] > 0
    assert timing["seconds"] > 0
    summary = payload["summary"]
    assert summary["completed_count"] == 1
    assert summary["failed_count"] == 0
    assert summary["median_seconds"] == timing["seconds"]
    assert summary["peak_scan_memory_bytes"] > 0
    assert payload["machine"]["memory_bytes"] > 0
    assert payload["machine"]["cpu_count"] > 0


def test_time_project_scan_marks_a_scan_without_a_report_as_failed(tmp_path: Path) -> None:
    # An empty directory makes main.py exit 1 with no report - the same
    # exit code as a successful scan with findings, so the exit code alone
    # must not be read as "completed".
    timing = scan_timing.time_project_scan(tmp_path)

    assert timing.exit_code == 1
    assert timing.completed is False
    assert timing.java_file_count == 0


def test_time_projects_rejects_an_empty_project_list() -> None:
    with pytest.raises(ValueError, match="no projects to time"):
        scan_timing.time_projects(())


def test_main_fails_closed_for_a_path_that_is_not_a_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exit_code = scan_timing.main([str(tmp_path / "missing")])

    assert exit_code == 1
    assert "is not a directory" in capsys.readouterr().err


def test_main_returns_nonzero_when_any_scan_fails(tmp_path: Path) -> None:
    exit_code = scan_timing.main([str(tmp_path), "--json-out", str(tmp_path / "out.json")])

    assert exit_code == 1
    payload = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert payload["summary"]["failed_count"] == 1
    assert payload["summary"]["median_seconds"] is None


def test_report_statistics_ignore_failed_scans() -> None:
    report = _fake_report(
        [
            (Path("/a"), 2.0, True),
            (Path("/b"), 4.0, True),
            (Path("/c"), 100.0, False),
        ]
    )

    payload = scan_timing.build_json_report(report)
    summary = payload["summary"]

    assert isinstance(summary, dict)
    assert summary["completed_count"] == 2
    assert summary["failed_count"] == 1
    assert summary["median_seconds"] == 3.0
    assert summary["max_seconds"] == 4.0
    assert summary["total_seconds"] == 6.0


def test_render_console_report_shows_failed_scans() -> None:
    report = _fake_report([(Path("/a"), 2.0, True), (Path("/b"), 1.0, False)])
    console = Console(record=True, width=200)

    scan_timing.render_console_report(report, console=console)

    output = console.export_text()
    assert "Scan Time - Per Project" in output
    assert "FAILED (exit 1)" in output
    assert "Apple test chip" in output


def _fake_report(rows: list[tuple[Path, float, bool]]) -> scan_timing.ScanTimingReport:
    return scan_timing.ScanTimingReport(
        machine=scan_timing.MachineInfo(
            platform="test-platform",
            processor="Apple test chip",
            cpu_count=8,
            memory_bytes=16 * 2**30,
            python_version="3.10.0",
        ),
        timings=tuple(
            scan_timing.ScanTiming(
                project_path=path,
                java_file_count=1,
                seconds=seconds,
                exit_code=1,
                completed=completed,
            )
            for path, seconds, completed in rows
        ),
        peak_scan_memory_bytes=100 * 2**20,
    )


def test_timeout_kills_the_supervised_worker_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression (2026-10-26 QA): on timeout only the direct child (main.py's
    supervisor) was killed, and its worker kept running, loading the CPU for
    every later timed scan. A stand-in main.py spawns a grandchild the same
    way the supervisor does; both must be gone after the timeout."""
    fake_main = tmp_path / "fake_main.py"
    fake_main.write_text(
        "import pathlib, subprocess, sys, time\n"
        "worker = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "pathlib.Path(sys.argv[1], 'worker.pid').write_text(str(worker.pid))\n"
        "time.sleep(60)\n"
    )
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.setattr(scan_timing, "_MAIN_SCRIPT", fake_main)

    timing = scan_timing.time_project_scan(project, timeout_seconds=3)

    assert timing.completed is False
    assert timing.exit_code is None
    worker_pid = int((project / "worker.pid").read_text())
    assert _process_exits_within(worker_pid, seconds=10)


def test_completion_detection_ignores_a_narrow_inherited_terminal_width(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression (2026-10-26 QA): with COLUMNS=30 inherited, Rich wrapped the
    report title, the marker was not found, and a successful scan was
    recorded as failed."""
    monkeypatch.setenv("COLUMNS", "30")

    timing = scan_timing.time_project_scan(SMALL_PROJECT)

    assert timing.completed is True


def test_java_file_count_matches_the_scanner_case_insensitively(tmp_path: Path) -> None:
    (tmp_path / "Lower.java").write_text("class Lower {}\n")
    (tmp_path / "Upper.JAVA").write_text("class Upper {}\n")

    assert scan_timing._count_discovered_java_files(tmp_path) == 2


def test_labelled_dataset_project_paths_rejects_a_symlink_escaping_the_repo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = (tmp_path / "repo").resolve()
    outside = (tmp_path / "outside").resolve()
    repo.mkdir()
    outside.mkdir()
    (repo / "escape").symlink_to(outside, target_is_directory=True)
    projects_json = repo / "projects.json"
    projects_json.write_text(json.dumps({"projects": [{"source_path": "escape"}]}))
    monkeypatch.setattr(scan_timing, "_REPO_ROOT", repo)

    with pytest.raises(ValueError, match="resolves outside the repo"):
        scan_timing.labelled_dataset_project_paths(projects_json)


def _process_exits_within(pid: int, *, seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.1)
    return False


def test_ctrl_c_kills_the_supervised_worker_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression (2026-10-26 independent QA): the timeout fix put each scan
    in its own session, so a terminal Ctrl+C no longer reached it, and only
    a timeout killed the group. A KeyboardInterrupt while waiting must kill
    the whole scan too."""
    fake_main = tmp_path / "fake_main.py"
    fake_main.write_text(
        "import pathlib, subprocess, sys, time\n"
        "worker = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "pathlib.Path(sys.argv[1], 'worker.pid').write_text(str(worker.pid))\n"
        "time.sleep(60)\n"
    )
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.setattr(scan_timing, "_MAIN_SCRIPT", fake_main)
    real_communicate = subprocess.Popen.communicate
    interrupted = False

    def communicate_then_interrupt(
        self: subprocess.Popen[str], *args: Any, **kwargs: Any
    ) -> tuple[str, str]:
        nonlocal interrupted
        if not interrupted:
            interrupted = True
            deadline = time.monotonic() + 10
            while not (project / "worker.pid").exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            raise KeyboardInterrupt
        return real_communicate(self, *args, **kwargs)

    monkeypatch.setattr(subprocess.Popen, "communicate", communicate_then_interrupt)

    with pytest.raises(KeyboardInterrupt):
        scan_timing.time_project_scan(project, timeout_seconds=60)

    worker_pid = int((project / "worker.pid").read_text())
    assert _process_exits_within(worker_pid, seconds=10)


def test_a_traceback_after_the_report_marker_is_not_a_completed_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression (2026-10-26 independent QA): the marker is the report's
    first table, so a crash later in the report still exited 1 with the
    marker printed and was counted as completed."""
    fake_main = tmp_path / "fake_main.py"
    fake_main.write_text(
        "print('VibeGuard Layer 4 - Project Risk Prediction')\n"
        "raise RuntimeError('crash after the first table')\n"
    )
    monkeypatch.setattr(scan_timing, "_MAIN_SCRIPT", fake_main)

    timing = scan_timing.time_project_scan(tmp_path)

    assert timing.exit_code == 1
    assert timing.completed is False


@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf", "soon"])
def test_main_rejects_a_timeout_that_is_not_a_positive_finite_number(
    value: str, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exit_info:
        scan_timing.main([str(SMALL_PROJECT), "--timeout", value])

    assert exit_info.value.code == 2
    assert "--timeout" in capsys.readouterr().err
