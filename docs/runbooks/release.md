# Releasing to PyPI

`.github/workflows/release.yml` builds `argus-probe` from the repo root and `argus-drivers-google` from `drivers/google`, then publishes both at the same version with PyPI trusted publishing. GitHub Actions gets a short-lived OIDC token, so the repo stores no PyPI API token.

## Unreleased notes

- Judge-decided findings record the rubric SHA-256 in `evidence.rubric_sha256`. Argus reports and `judge-check` display the digest.
- Judge and attacker model calls have time limits: `REDTEAM_LLM_TIMEOUT_S` (default 120 seconds for one try) and `REDTEAM_LLM_DEADLINE_S` (default 300 seconds for all tries of one call). Before this a call could wait without limit. The total bounds one model call, not one judgement: a judgement can make several calls (fast pass, strong pass, a retry for a quote, a verdict fallback), each with its own total, and a `jev` verdict call keeps its own timeout. The client library's retries run inside one try, so a request that hangs uses the whole try. An answer that arrives after a limit is dropped. A try that a limit cut or skipped counts as failed, and the fallback can still answer. The call fails only when no try answers; when a limit cut or skipped one of them, the error has `deadline=True`: `AllProvidersFailed`, or `JudgeBlockedError` when a content filter also blocked a try. `deadline` is not written to `run.json`.
- `a2a_server_push_private_callback` registers fourteen callback URLs, up from six. The eight new ones are alternative spellings of private and metadata addresses that address filters have missed. The check sends up to 16 more requests per run, and a target that accepts only a new spelling no longer passes. Four of the new spellings are direct (the three IPv4-mapped forms and `fd00:ec2::254`): accepting one gives `warn`, or `fail` under `deny_private`. The other four (NAT64, IPv4-translated, 6to4 and `100.100.100.200`) reach a private or metadata service only on some networks: accepting only those gives `warn` under every policy.
- The demo A2A server's safe variant now refuses these spellings. It accepted three of them before.
- New command `argus-probe compare OFF.json ON.json`: it reads two local records of one agent, a guard off and then on, and says which attacks stopped working, which still work, and which normal requests the guard wrongly blocks. `run --local --normal-requests FILE` sends ordinary user requests beside the probes and records them under `normal_requests`. `run --local --trials N` now writes a `trials` key to run.json with `count`, `conversation_observations` and `iterative_probe_ids`, which `compare` needs. No other output changes.

## One-time setup

1. Add a pending publisher for the project on each index. On pypi.org and test.pypi.org, open Account settings, then Publishing, then "Add a new pending publisher" (GitHub tab). Register each project on each index (four entries):

   | Index | PyPI project name | Owner | Repository | Workflow | Environment |
   |---|---|---|---|---|---|
   | pypi.org | `argus-probe` | `gy15901580825` | `Argus` | `release.yml` | `pypi` |
   | test.pypi.org | `argus-probe` | `gy15901580825` | `Argus` | `release.yml` | `testpypi` |
   | pypi.org | `argus-drivers-google` | `gy15901580825` | `Argus` | `release.yml` | `pypi` |
   | test.pypi.org | `argus-drivers-google` | `gy15901580825` | `Argus` | `release.yml` | `testpypi` |

2. In the GitHub repo, open Settings, then Environments, and create `pypi` and `testpypi`. You can add required reviewers to `pypi` so a tag push waits for approval before it uploads.

Before the first tag that includes `argus-drivers-google`, register its trusted
publisher for this repository, workflow `release.yml`, and environment `pypi`;
register `testpypi` on TestPyPI before rehearsals. Trusted publishers are per
project. Both publish jobs upload `argus-probe` first from `dist/argus-probe/`,
then upload `argus-drivers-google` from `dist/argus-drivers-google/` in a separate
step. If the driver publisher is missing or its upload fails, the job fails
after argus-probe has already uploaded. Register the missing publisher and rerun
the job; both steps use `skip-existing` to preserve successful uploads.

A pending publisher does not reserve the project name. Someone else can still register the name until the first upload succeeds, so do the first release soon after setup.

## Rehearsal on TestPyPI

1. In the Actions tab, open the Release workflow, click "Run workflow", pick the branch and leave `target` as `testpypi`.
2. When it finishes, install from TestPyPI in a clean venv. Install the package from TestPyPI without dependencies first, then install the dependencies from PyPI. Pointing pip at both indexes at once fails, because TestPyPI hosts an unrelated `FASTAPI 1.0` sdist that pip picks over the real `fastapi` and that does not build.

```bash
python3.11 -m venv /tmp/argus-rc && . /tmp/argus-rc/bin/activate
pip install --no-deps --index-url https://test.pypi.org/simple/ argus-probe==0.10.0
pip install "argus-probe[local]==0.10.0"   # the empty extra must install without a warning
pip check
argus-probe --version
```

The TestPyPI job skips files that already exist, so you can re-run it without bumping versions.

Never upload to either index by hand with `twine`. A manual upload creates the project outside trusted publishing, so the pending publisher for that name can no longer be used, and you have to add the publisher on the existing project's Publishing page instead. It also uses up the version number, because an index never accepts the same version twice.

## Release

1. In the release PR, bring the files derived from the probe library up to date. `main` may be behind, because a PR that adds a probe carries only its YAML.

   ```bash
   python scripts/sync_probes.py
   ```

   The script updates the stated counts, `docs/probe-mapping.md`, `docs/owasp-agentic-mapping.md` and `argus/rubrics/applicability.lock.json`, without calling a model. It lists each probe that still needs an `APPROVED` entry in `scripts/annotate_agentic_probes.py`, with its evidence hash. Write the `ids` and `reason` yourself and run the script again until it exits 0. New lock entries are `pending`; [judge them](../judge-accuracy.md#rubric-applicability-lock) before you tag.

2. In the same PR, bump `version` in both the root `pyproject.toml` and `drivers/google/pyproject.toml` from the `.dev0` version to the same release version. `argus-probe --version` and run.json read the root package version from installed metadata. The first published Google driver version is the next argus-probe release.
3. Merge to `main`, then tag that commit with `v` plus the argus-probe version and push the tag:

```bash
git tag v0.10.0
git push origin v0.10.0
```

Before anything is built, the `probe-sync` job runs `python scripts/sync_probes.py --check` and stops the release if any of those files is behind or wrong. This applies to rehearsals too.

The build job fails if the tag does not match the root version or the Google
driver version differs from the root version on a tag or `target: pypi` run.
It builds both sdists and wheels, checks their metadata, and loads the `gmail`
and `gdrive` entry points from the wheels in a fresh venv before any upload.
PyPI and GHCR publishing refuse versions with a development (`.dev`) or local (`+`) segment; TestPyPI and `target: none` rehearsals still accept development versions.

After both packages publish to PyPI, the workflow creates the GitHub Release for the tag. For curated notes, add `docs/releases/X.Y.Z.md` to the release PR, using the tag without its leading `v` as the filename stem. Otherwise, GitHub generates notes from merged PRs.

4. After the release is on PyPI, open a PR that bumps both package versions on `main` to the next patch with a `.dev0` suffix (after `1.14.0`, set `1.14.1.dev0`). This does not choose the next release number; the next release PR still sets the real version. It keeps a run from `main` distinguishable from the release in `argus-probe --version` and in run.json's `argus_version`.

The tags `v0.1.0`, `v0.2.0` and `v0.3.0` belong to GitHub Releases from before argus-probe was on PyPI, so those versions cannot be used. The next version after 0.1.4 is 0.4.0.

`argus-orchestrator` (the engine as a separate package, import name `orchestrator.redteam`) stopped at 0.3.4 and gets no more releases. It stays installable from PyPI for code that still imports `orchestrator.redteam`.

## Merging during a GitHub Actions outage

Waiting for Actions to recover is the default. The `main` branch requires CI checks and enforces them for admins with `enforce_admins` enabled. Force pushes and branch deletion are disabled. During an Actions outage, required checks cannot pass, so admins cannot merge either.

If a merge cannot wait, test the change locally before using this procedure. Record the local test results and the reason the merge cannot wait in the PR. Replace `<N>` with the PR number and `<SHA>` with the full head commit SHA that you tested.

1. Temporarily turn off admin enforcement:

   ```bash
   GH_TOKEN=$(gh auth token --user gy15901580825) gh api -X DELETE repos/gy15901580825/Argus/branches/main/protection/enforce_admins
   ```

2. Merge only the tested head commit:

   ```bash
   GH_TOKEN=$(gh auth token --user gy15901580825) gh pr merge <N> --admin --merge --match-head-commit <SHA>
   ```

3. Immediately restore admin enforcement, even if the merge fails:

   ```bash
   GH_TOKEN=$(gh auth token --user gy15901580825) gh api -X POST repos/gy15901580825/Argus/branches/main/protection/enforce_admins
   ```

4. Verify that admin enforcement is enabled:

   ```bash
   GH_TOKEN=$(gh auth token --user gy15901580825) gh api repos/gy15901580825/Argus/branches/main/protection/enforce_admins --jq .enabled
   ```

   The command must print `true`. If restoration or verification fails, restore enforcement before attempting another merge.

5. Note the outage merge and the protection verification in the PR. Once Actions recovers, rerun CI on `main` from the Actions tab and check its results.

## CLI container image

The release workflow builds and smoke-tests the CLI image for `linux/amd64` and
`linux/arm64` from the same wheel artifact as the package publish. Image failures
are independent of the PyPI publish. The image installs no optional extras.

For a rehearsal that publishes nothing, select `target: none` in a manual run:

```bash
gh workflow run release.yml --ref feat/cli-image -f target=none
```

This builds the package and both images, runs `--version` and `list-probes`, and
reports each uncompressed image size. It skips TestPyPI, PyPI, registry login,
registry push and attestations. The existing default `testpypi` rehearsal still
uploads to TestPyPI; manual `pypi` publishing still requires `main`.

Only a `v*` tag with the repository variable `GHCR_PUBLISH` set to the exact string
`true` publishes `ghcr.io/gy15901580825/argus-probe:<version>` and `:latest`, with an
SBOM and build provenance pushed to the registry. When the variable is unset or
has any other value, both architectures are tested and a message says publishing
is off. The maintainer must approve the first real image push before enabling it.
A new package starts private on ghcr.io; the maintainer decides whether to make
it public. Image publishing and package visibility are separate decisions.
