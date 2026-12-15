"""Guards on .github/workflows/secret-scan.yml.

A full artifact quota must not turn a clean scan red, and loosening that must
never loosen the scan itself.
"""
import os
import re
import subprocess
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "secret-scan.yml"


def _steps() -> list[str]:
    body = WORKFLOW.read_text(encoding="utf-8").split("    steps:\n", 1)[1]
    return [s for s in re.split(r"(?m)^(?=      - )", body) if s.startswith("      - ")]


def _step(needle: str) -> str:
    found = [s for s in _steps() if needle in s]
    assert len(found) == 1, needle
    return found[0]


def _fail_on_red(tmp_path, scan_red: str | None) -> int:
    script = _step("- name: Fail on red").split("run: |\n", 1)[1]
    env = {"PATH": os.environ["PATH"], "RUNNER_TEMP": str(tmp_path)}
    if scan_red is not None:
        env["SCAN_RED"] = scan_red
    return subprocess.run(["bash", "-e", "-c", script], env=env, capture_output=True).returncode


def test_only_the_upload_step_may_fail_quietly():
    quiet = [s for s in _steps() if re.search(r"(?m)^\s+continue-on-error:", s)]
    assert quiet == [_step("actions/upload-artifact@")]


def test_failed_upload_leaves_a_warning():
    assert "id: upload\n" in _step("actions/upload-artifact@")
    warn = _step("- name: Warn if the summary was not uploaded")
    assert "steps.upload.outcome == 'failure'" in warn
    assert "::warning::" in warn


def test_fail_on_red_still_gates_the_job(tmp_path):
    step = _step("- name: Fail on red")
    assert "if: always()" in step
    assert step == _steps()[-1]

    assert _fail_on_red(tmp_path, None) == 1  # no summary written
    (tmp_path / "secret-scan-summary.json").write_text("{}", encoding="utf-8")
    assert _fail_on_red(tmp_path, None) == 0  # clean scan
    assert _fail_on_red(tmp_path, "1") == 1  # leaks found or scan failed
