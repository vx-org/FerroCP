"""Event-matrix regression tests for the CI workflows.

Label events must never emit check runs with the same names as the required
checks on ordinary PR events, and enabling `ci:macos` must trigger exactly the
optional macOS validation jobs.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"

MATRIX_JOBS = {
    "rust-test": "Rust test",
    "python-build": "Python extension build",
    "e2e": "E2E",
}
SINGLE_JOBS = {
    "rust-fmt": "Rust fmt",
    "rust-clippy": "Rust clippy",
    "cargo-deny": "cargo deny",
    "cargo-audit": "cargo audit",
    "python-lint": "Python lint",
    "python-test": "Python tests",
}
MACOS_MATRIX_OS = "macos-latest"
OPT_IN_LABEL = "ci:macos"
MACOS_OPT_IN_JOBS = {
    "rust-test-macos-opt-in": "Rust test (macos-latest, opt-in)",
    "python-build-macos-opt-in": "Python extension build (macos-latest, opt-in)",
    "e2e-macos-opt-in": "E2E (macos-latest, opt-in)",
}
ALL_PLATFORMS = ["ubuntu-latest", "windows-latest", MACOS_MATRIX_OS]
REQUIRED_CHECK_NAMES = set(SINGLE_JOBS.values()) | {
    f"{prefix} ({os_name})" for prefix in MATRIX_JOBS.values() for os_name in ALL_PLATFORMS
}


def load_workflow(name: str) -> dict[str, Any]:
    """Parse one GitHub Actions workflow file."""
    with (WORKFLOWS / name).open(encoding="utf-8") as stream:
        data = yaml.safe_load(stream)
    assert isinstance(data, dict)
    return data


def triggers(workflow: dict[str, Any]) -> dict[str, Any]:
    """Return the `on` block, normalising YAML 1.1's boolean `on` key."""
    on = workflow.get(True, workflow.get("on"))
    assert isinstance(on, dict)
    return on


def job_names(workflow: dict[str, Any]) -> set[str]:
    """Return the display names of all jobs in a workflow."""
    jobs = workflow["jobs"]
    assert isinstance(jobs, dict)
    return {job["name"] for job in jobs.values()}


def evaluate_guard(guard: str, action: str | None, label: str | None) -> bool:
    """Evaluate the supported subset of GitHub Actions `if` expressions."""
    expr = guard.removeprefix("${{").removesuffix("}}").strip()
    terms = [term.strip() for term in expr.split("&&")]
    for term in terms:
        match = re.fullmatch(r"github\.event\.([\w.]+)\s*==\s*'([^']+)'", term)
        assert match is not None, f"Unsupported guard expression: {term}"
        field, expected = match.groups()
        actual = action if field == "action" else label if field == "label.name" else None
        if actual != expected:
            return False
    return bool(terms)


def check_names_for_event(
    ci: dict[str, Any],
    macos: dict[str, Any],
    event_name: str,
    action: str | None,
    macos_label: str | None = None,
) -> set[str]:
    """Compute the check run names generated for a single GitHub event.

    Only the `if` guards on jobs are needed here: the test exercises the
    event/action/label matrix against the real workflow triggers and guards
    rather than duplicating them in a separate model.
    """
    if event_name == "pull_request":
        label = macos_label
        applicable_workflows = [
            workflow for workflow in (ci, macos) if action in triggers(workflow)["pull_request"]["types"]
        ]
    elif event_name in ("push", "workflow_dispatch"):
        label = None
        applicable_workflows = [ci] if event_name in triggers(ci) else []
    else:
        return set()

    emitted: set[str] = set()
    for workflow in applicable_workflows:
        for job in workflow["jobs"].values():
            guard = job.get("if")
            if guard is not None and not evaluate_guard(guard, action, label):
                continue
            name = job["name"]
            if "${{ matrix.os }}" in name:
                emitted.update(name.replace("${{ matrix.os }}", os_name) for os_name in job["strategy"]["matrix"]["os"])
            else:
                emitted.add(name)
    return emitted


@pytest.fixture(scope="module")
def workflows() -> tuple[dict[str, Any], dict[str, Any]]:
    """Load the required CI workflow and the optional macOS workflow."""
    return load_workflow("ci.yml"), load_workflow("ci-macos.yml")


def test_required_ci_triggers_exclude_label_events(workflows: tuple[dict[str, Any], dict[str, Any]]) -> None:
    """Ordinary PR check workflow must not subscribe to label events."""
    ci, _ = workflows
    pr_trigger = triggers(ci)["pull_request"]
    assert pr_trigger["branches"] == ["main"]
    assert set(pr_trigger["types"]) == {"opened", "synchronize", "reopened"}
    assert "push" in triggers(ci) and "workflow_dispatch" in triggers(ci)
    assert all("if" not in job for job in ci["jobs"].values())


def test_required_jobs_preserve_all_gates_on_all_platforms(workflows: tuple[dict[str, Any], dict[str, Any]]) -> None:
    """Every historical gate, including macOS, stays in the required workflow."""
    ci, _ = workflows
    jobs = ci["jobs"]
    assert set(SINGLE_JOBS) <= set(jobs)
    assert set(MATRIX_JOBS) <= set(jobs)
    for job_key, expected_name in SINGLE_JOBS.items():
        assert jobs[job_key]["name"] == expected_name
    for job_key, prefix in MATRIX_JOBS.items():
        assert jobs[job_key]["name"] == f"{prefix} (${{{{ matrix.os }}}})"
        assert jobs[job_key]["strategy"]["matrix"]["os"] == ALL_PLATFORMS


@pytest.mark.parametrize(
    ("event_name", "action", "macos_label"),
    [
        ("pull_request", "opened", None),
        ("pull_request", "synchronize", None),
        ("pull_request", "reopened", OPT_IN_LABEL),
        ("pull_request", "labeled", "documentation"),
        ("pull_request", "labeled", "bug"),
        ("pull_request", "labeled", OPT_IN_LABEL),
        ("pull_request", "unlabeled", OPT_IN_LABEL),
        ("pull_request", "edited", None),
        ("push", None, None),
        ("workflow_dispatch", None, None),
    ],
)
def test_required_check_names_are_stable_across_events(
    workflows: tuple[dict[str, Any], dict[str, Any]],
    event_name: str,
    action: str | None,
    macos_label: str | None,
) -> None:
    """The required workflow emits one stable check set per event, if any."""
    ci, macos = workflows
    pr_types = set(triggers(ci)["pull_request"]["types"])
    emitted = check_names_for_event(ci, macos, event_name, action, macos_label)
    if (event_name == "pull_request" and action in pr_types) or event_name in ("push", "workflow_dispatch"):
        assert emitted & REQUIRED_CHECK_NAMES == REQUIRED_CHECK_NAMES
    elif event_name == "pull_request":
        assert emitted == (
            set(MACOS_OPT_IN_JOBS.values()) if action == "labeled" and macos_label == OPT_IN_LABEL else set()
        )
    else:
        assert emitted == set()


@pytest.mark.parametrize(
    ("action", "label", "expected"),
    [
        ("labeled", OPT_IN_LABEL, set(MACOS_OPT_IN_JOBS.values())),
        ("labeled", "documentation", set()),
        ("unlabeled", OPT_IN_LABEL, set()),
        ("unlabeled", "bug", set()),
    ],
)
def test_macos_opt_in_workflow_event_matrix(
    workflows: tuple[dict[str, Any], dict[str, Any]],
    action: str,
    label: str,
    expected: set[str],
) -> None:
    """Only the `ci:macos` label event runs optional macOS validation."""
    _, macos = workflows
    pr_trigger = triggers(macos)["pull_request"]
    assert pr_trigger["branches"] == ["main"]
    assert set(pr_trigger["types"]) == {"labeled", "unlabeled"}
    assert macos["jobs"].keys() == MACOS_OPT_IN_JOBS.keys()
    expected_guard = "${{ github.event.action == 'labeled' && github.event.label.name == 'ci:macos' }}"
    for key, name in MACOS_OPT_IN_JOBS.items():
        assert macos["jobs"][key]["name"] == name
        assert macos["jobs"][key]["if"].strip() == expected_guard
    emitted = check_names_for_event(*workflows, "pull_request", action, label)
    assert emitted == expected
    assert emitted.isdisjoint(REQUIRED_CHECK_NAMES)


@pytest.mark.parametrize("label", ["documentation", "bug", OPT_IN_LABEL])
def test_macos_opt_in_concurrency_isolates_unrelated_labels(
    workflows: tuple[dict[str, Any], dict[str, Any]],
    label: str,
) -> None:
    """Adding or removing unrelated labels must not cancel running `ci:macos` jobs."""
    _, macos = workflows
    group = macos["concurrency"]["group"]
    assert group == "ci-macos-${{ github.ref }}-${{ github.event.label.name }}"
    assert macos["concurrency"]["cancel-in-progress"] is True


def test_no_check_name_collision_between_workflows(workflows: tuple[dict[str, Any], dict[str, Any]]) -> None:
    """Optional macOS checks never reuse a required check name."""
    ci, macos = workflows
    assert job_names(ci).isdisjoint(job_names(macos))
