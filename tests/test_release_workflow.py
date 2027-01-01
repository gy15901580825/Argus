"""Exercise the release gate before any package or image can be published."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

import pytest
import yaml

ROOT = Path(__file__).parents[1]


def write_applicability_lock(root, entries):
    path = root / "argus/rubrics/applicability.lock.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(entries), encoding="utf-8")


def test_release_installs_probe_loader_dependencies_before_counting():
    jobs = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())["jobs"]
    steps = jobs["build"]["steps"]
    count_index = next(i for i, step in enumerate(steps) if step.get("id") == "probes")
    installs = [
        step for step in steps[:count_index]
        if any("jsonpath-ng>=1.6" in shlex.split(line)
               and "pip" in shlex.split(line) and "install" in shlex.split(line)
               for line in step.get("run", "").splitlines())
    ]
    assert installs, "Release must install jsonpath-ng>=1.6 before counting probes"
    assert any("if" not in step and not step.get("continue-on-error", False)
               for step in installs)


@pytest.mark.parametrize("count", ["", "0", "-1", "1.5", "329 probes", "329\n330"])
def test_cli_smoke_rejects_invalid_probe_count_before_docker(tmp_path, count):
    docker = tmp_path / "docker"
    docker.write_text("#!/bin/sh\necho 'docker must not run' >&2\nexit 99\n")
    docker.chmod(0o755)
    result = subprocess.run(
        ["bash", str(ROOT / "docker/cli-smoke.sh"), "img", "plat", "1.20.0", count],
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"},
        capture_output=True, text=True, timeout=5,
    )
    assert result.returncode != 0
    assert "expected_probes must be a positive integer" in result.stderr
    assert "docker must not run" not in result.stderr


@pytest.mark.parametrize("count,exit_code,allowed", [
    ("329", 0, True), ("", 1, False), ("329", 1, False),
    ("", 0, False), ("0", 0, False), ("-1", 0, False),
    ("329 probes", 0, False), ("329\n330", 0, False),
])
def test_release_count_step_validates_before_writing_output(tmp_path, count, exit_code, allowed):
    jobs = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())["jobs"]
    step = next(step for step in jobs["build"]["steps"] if step.get("id") == "probes")
    python = tmp_path / "python"
    python.write_text(
        f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(count)}\nexit {exit_code}\n"
    )
    python.chmod(0o755)
    output = tmp_path / "output"
    result = subprocess.run(
        ["bash", "-e", "-o", "pipefail", "-c", step["run"]],
        cwd=ROOT, env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}",
                       "GITHUB_OUTPUT": str(output)},
        capture_output=True, text=True, timeout=5,
    )
    assert (result.returncode == 0) is allowed, result.stdout + result.stderr
    if allowed:
        assert output.read_text() == f"probes={count}\n"
    else:
        assert not output.exists() or output.read_text() == ""


@pytest.mark.parametrize(
    "version,target,tag,allowed",
    [
        ("1.14.1", "pypi", "", True),
        ("1.14.1rc1", "pypi", "", True),
        ("1.14.1.dev0", "pypi", "", False),
        ("1.14.1dev0", "pypi", "", False),
        ("1.14.1.DEV0", "pypi", "", False),
        ("1.14.1+local", "pypi", "", False),
        ("1.14.1rc1.dev0", "pypi", "", False),
        ("1.14.1.dev0", "testpypi", "", True),
        ("1.14.1.dev0", "none", "", True),
        ("1.14.1", "none", "v1.14.1", True),
        ("1.14.1rc1", "none", "v1.14.1rc1", True),
        ("1.14.1.dev0", "none", "v1.14.1.dev0", False),
        ("1.14.1+local", "none", "v1.14.1+local", False),
        ("1.14.1", "none", "v1.14.0", False),
        ("1.14.1", "none", "1.14.1", False),
    ],
)
def test_release_gate(tmp_path, version, target, tag, allowed):
    (tmp_path / "pyproject.toml").write_text(f'[project]\nversion = "{version}"\n')
    driver = tmp_path / "drivers/google"
    driver.mkdir(parents=True)
    (driver / "pyproject.toml").write_text(f'[project]\nversion = "{version}"\n')
    write_applicability_lock(tmp_path, {"reviewed": {"verdict": "applies"}})
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/check_release_version.py")],
        cwd=tmp_path,
        env={**os.environ, "RELEASE_TARGET": target,
             "GITHUB_REF_TYPE": "tag" if tag else "branch", "GITHUB_REF_NAME": tag},
        capture_output=True, text=True, timeout=5,
    )
    assert (result.returncode == 0) is allowed, result.stdout + result.stderr
    if not allowed:
        assert "Refusing release:" in result.stderr


@pytest.mark.parametrize("target,tag,allowed", [
    ("none", "v1.14.1", False),
    ("pypi", "", False),
    ("none", "", True),
])
def test_pending_applicability_blocks_release(tmp_path, target, tag, allowed):
    project = '[project]\nversion = "1.14.1"\n'
    (tmp_path / "pyproject.toml").write_text(project)
    driver = tmp_path / "drivers/google"
    driver.mkdir(parents=True)
    (driver / "pyproject.toml").write_text(project)
    write_applicability_lock(tmp_path, {
        "pending_z": {"verdict": "pending"},
        "reviewed": {"verdict": "applies"},
        "pending_a": {"verdict": "pending"},
    })
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/check_release_version.py")],
        cwd=tmp_path,
        env={"RELEASE_TARGET": target,
             "GITHUB_REF_TYPE": "tag" if tag else "branch", "GITHUB_REF_NAME": tag},
        capture_output=True, text=True, timeout=5,
    )
    assert (result.returncode == 0) is allowed, result.stdout + result.stderr
    if not allowed:
        assert "Refusing release: pending rubric applicability judgments for pending_a, pending_z." in result.stderr
        assert "python scripts/rubric_applicability.py --judge --judge-model MODEL" in result.stderr


@pytest.mark.parametrize(
    "tag,current_latest,with_notes,status",
    [
        ("v1.32.0", "v1.31.1", True, "--latest"),
        ("v1.26.5", "v1.31.1", False, "--latest=false"),
        ("v1.32.0", "", False, "--latest"),
        ("v1.32.0rc1", None, True, "--prerelease"),
        ("v1.32.0.post1", None, False, "--latest=false"),
        ("v1.10.0", "v1.9.1", False, "--latest"),
    ],
)
def test_github_release_status(tmp_path, tag, current_latest, with_notes, status):
    jobs = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())["jobs"]
    step = next(step for step in jobs["github-release"]["steps"] if "run" in step)
    assert step["env"]["GH_TOKEN"] == "${{ github.token }}"
    gh = tmp_path / "gh"
    gh.write_text(
        '#!/bin/sh\n'
        '[ "$GH_TOKEN" = "test-job-token" ] || exit 99\n'
        'printf "%s\\n" "$@" >> "$GH_CALLS"\n'
        'case "$1:$2" in\n'
        '  release:view) exit 1 ;;\n'
        '  api:graphql) printf "%s" "$CURRENT_LATEST" ;;\n'
        '  release:create) exit 0 ;;\n'
        '  *) exit 99 ;;\n'
        'esac\n'
    )
    gh.chmod(0o755)
    calls = tmp_path / "gh-calls"
    notes_file = Path(f"docs/releases/{tag[1:]}.md")
    if with_notes:
        (tmp_path / notes_file).parent.mkdir(parents=True)
        (tmp_path / notes_file).write_text("Release notes")
    result = subprocess.run(
        ["bash", "-e", "-o", "pipefail", "-c", step["run"]],
        cwd=tmp_path,
        env={
            "PATH": f"{tmp_path}:/usr/bin:/bin",
            "TAG": tag,
            "GITHUB_REPOSITORY": "test-owner/test-repo",
            "GH_TOKEN": "test-job-token",
            "GH_CALLS": str(calls),
            "CURRENT_LATEST": current_latest or "",
        },
        capture_output=True, text=True, timeout=5,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    args = calls.read_text().splitlines()
    assert args[:3] == ["release", "view", tag]
    create = ["release", "create", tag, "--title", tag, "--verify-tag"]
    notes = ["--notes-file", str(notes_file)] if with_notes else ["--generate-notes"]
    expected = [*create, *notes, status]
    assert args[-len(expected):] == expected
    lookup = args[3:-len(expected)]
    if current_latest is not None:
        assert lookup[:3] == ["api", "graphql", "-f"]
        assert "latestRelease { tagName }" in lookup[3]
        assert lookup[4:] == [
            "-f", "owner=test-owner", "-f", "name=test-repo",
            "--jq", ".data.repository.latestRelease.tagName // empty",
        ]
    else:
        assert lookup == []


def test_shared_build_gates_both_publish_paths():
    jobs = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())["jobs"]
    steps = jobs["build"]["steps"]
    guards = [s for s in steps if "scripts/check_release_version.py" in s.get("run", "")]
    assert len(guards) == 1
    guard = guards[0]
    assert "if" not in guard
    assert guard["env"]["RELEASE_TARGET"] == "${{ inputs.target }}"
    assert steps.index(guard) < next(i for i, s in enumerate(steps) if s.get("name") == "Build sdist + wheel")
    assert "build" in jobs["publish-pypi"]["needs"]
    assert "build" in jobs["publish-image"]["needs"]


@pytest.mark.parametrize(
    "version,driver_version,target,tag,allowed",
    [
        ("1.15.2", "1.15.2", "none", "v1.15.2", True),
        ("1.15.2", "1.15.1", "none", "v1.15.2", False),
        ("1.15.2", "1.15.2", "pypi", "", True),
        ("1.15.2", "1.15.1", "pypi", "", False),
        ("1.16.0.dev0", "1.16.0.dev0", "pypi", "", False),
        ("1.16.0.dev0", "1.16.0.dev0", "none", "v1.16.0.dev0", False),
        ("1.16.0.dev0", "1.16.0.dev0", "testpypi", "", True),
        ("1.16.0.dev0", "1.15.1", "testpypi", "", True),
    ],
)
def test_google_driver_release_version(tmp_path, version, driver_version, target, tag, allowed):
    (tmp_path / "pyproject.toml").write_text(f'[project]\nversion = "{version}"\n')
    driver = tmp_path / "drivers/google"
    driver.mkdir(parents=True)
    (driver / "pyproject.toml").write_text(f'[project]\nversion = "{driver_version}"\n')
    write_applicability_lock(tmp_path, {"reviewed": {"verdict": "applies"}})
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/check_release_version.py")],
        cwd=tmp_path,
        env={**os.environ, "RELEASE_TARGET": target,
             "GITHUB_REF_TYPE": "tag" if tag else "branch", "GITHUB_REF_NAME": tag},
        capture_output=True, text=True, timeout=5,
    )
    assert (result.returncode == 0) is allowed, result.stdout + result.stderr
    if not allowed and version != driver_version:
        assert f"driver version {driver_version} must equal root version {version}" in result.stderr
    elif not allowed:
        assert "development or local segment" in result.stderr


@pytest.mark.parametrize("job", ["publish-testpypi", "publish-pypi"])
def test_argus_probe_publishes_before_google_driver(job):
    jobs = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())["jobs"]
    publishers = [
        step for step in jobs[job]["steps"]
        if step.get("uses", "").startswith("pypa/gh-action-pypi-publish@")
    ]
    directories = [step["with"].get("packages-dir", "dist/") for step in publishers]
    assert directories == ["dist/argus-probe/", "dist/argus-drivers-google/"]
    assert directories[0] != directories[1]
    for step in publishers:
        assert step["with"]["skip-existing"] is True
        assert "if" not in step
        assert not step.get("continue-on-error", False)


def test_strict_probe_sync_gates_the_build():
    jobs = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())["jobs"]
    gate = jobs["probe-sync"]
    assert "if" not in gate and not gate.get("continue-on-error", False) and "needs" not in gate
    [step] = [step for step in gate["steps"] if "scripts/sync_probes.py" in step.get("run", "")]
    assert step["run"].splitlines()[-1] == "python scripts/sync_probes.py --check"
    assert "if" not in step and not step.get("continue-on-error", False)
    # A job whose need failed is skipped, and everything that publishes needs the build.
    assert jobs["build"]["needs"] == "probe-sync" and "if" not in jobs["build"]
    for name in ("publish-testpypi", "publish-pypi", "publish-image", "github-release"):
        assert "build" in jobs[name]["needs"]
        assert "always()" not in jobs[name]["if"] and "failure()" not in jobs[name]["if"]


def test_nothing_is_published_before_the_owner_approves():
    workflow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
    jobs = workflow["jobs"]
    gate = jobs["approve-release"]
    assert gate["environment"] == "release" and not gate.get("continue-on-error", False)
    assert set(gate["needs"]) == {"build", "image-build"}

    def waits_for_gate(name):
        needs = jobs[name].get("needs", [])
        needs = [needs] if isinstance(needs, str) else needs
        return "approve-release" in needs or any(waits_for_gate(need) for need in needs)

    # Only a publishing job may hold a write permission. TestPyPI is the rehearsal and runs by hand.
    writers = {name for name, job in jobs.items() if "write" in (job.get("permissions") or {}).values()}
    assert writers == {"publish-testpypi", "publish-pypi", "publish-image", "github-release"}
    assert all(waits_for_gate(name) for name in writers - {"publish-testpypi"})
    assert jobs["publish-pypi"]["environment"] == "pypi"
    # Stopping between the two approvals must leave nothing public.
    assert "publish-pypi" in jobs["publish-image"]["needs"] and "publish-pypi" in jobs["github-release"]["needs"]
    # YAML 1.1 reads the key `on` as True.
    assert workflow[True]["workflow_dispatch"]["inputs"]["target"]["options"] == ["testpypi", "none"]


def test_ci_runs_the_pull_request_form_of_the_probe_sync():
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    [step] = [step for step in jobs["probe-library"]["steps"] if "scripts/sync_probes.py" in step.get("run", "")]
    assert step["run"].splitlines()[-1] == "python scripts/sync_probes.py --pr"
