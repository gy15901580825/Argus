"""Reject unreleased builds before the release workflow publishes artifacts."""
import json
import os
from pathlib import Path
import sys
import tomllib


def main() -> None:
    version = tomllib.loads(Path("pyproject.toml").read_text())["project"]["version"]
    tagged = os.environ.get("GITHUB_REF_TYPE") == "tag"
    if tagged:
        tag = os.environ["GITHUB_REF_NAME"]
        if tag != f"v{version}":
            sys.exit(f"Refusing release: tag {tag} must equal v{version}")
    if tagged or os.environ.get("RELEASE_TARGET") == "pypi":
        driver_version = tomllib.loads(
            Path("drivers/google/pyproject.toml").read_text()
        )["project"]["version"]
        if driver_version != version:
            sys.exit(
                f"Refusing release: Google driver version {driver_version} "
                f"must equal root version {version}"
            )
        if "dev" in version.lower() or "+" in version:
            sys.exit(
                f"Refusing release: version {version} has a development or local segment; "
                "PyPI and GHCR publishing require a planned release version"
            )
        lock = json.loads(Path("argus/rubrics/applicability.lock.json").read_text(encoding="utf-8"))
        pending = sorted(probe_id for probe_id, entry in lock.items() if entry["verdict"] == "pending")
        if pending:
            sys.exit(
                f"Refusing release: pending rubric applicability judgments for {', '.join(pending)}. "
                "Run python scripts/rubric_applicability.py --judge --judge-model MODEL."
            )
    print(f"Release version check passed for {version}")


if __name__ == "__main__":
    main()
