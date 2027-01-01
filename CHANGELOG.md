# Changelog

## [Unreleased]
- README: the Fuzzing badge now reads "Fuzzing" instead of the workflow name.
- README: PyPI badge and `pip install soc-log-analyser` instructions; corrected the minimum Python version to 3.10.
- Added a PyPI publishing workflow (Trusted Publishing, no stored token).

## [1.0.1] - 2027-01-01
- Installing the package now provides a `soc-log-analyser` command.
- Added the ClusterFuzzLite (fuzzing) badge to the README.
- CodeQL now also analyses the GitHub Actions workflows (matrix: python, actions).
- Added the OpenSSF Best Practices (passing) badge to the README.
- Added a Bandit workflow (hash-pinned `requirements-bandit.txt`) and README badge; audit found 0 issues.
- Added `.env.example` (documents that no configuration is needed).
- Added the Ruff badge to the README.
- Detection fixes (found via new detection-rule tests, `tests/test_detection_rules.py`):
  - sshd logs two lines per attempt by a non-existent user ("Invalid user" +
    "Failed password"); both were counted, so 3 attempts tripped the
    5-attempt brute-force threshold. Attempts are now de-duplicated per
    connection (ip, user, port).
  - A successful login *before* the failures was escalated to CRITICAL
    "compromise"; only logins after the burst begins are escalated now.
  - IPv6 source addresses were ignored entirely; now parsed.
  - `Accepted keyboard-interactive/pam` (and other auth methods) logins were
    ignored; now parsed.
  - Classic-syslog timestamps assumed the current year, so a burst spanning
    31 Dec -> 1 Jan was missed (and "Feb 29" lines were dropped); the year is
    now inferred.
  - Correlation was O(n^2) on large logs; now a sliding window.
- SonarQube Cloud findings: least-privilege workflow `permissions`,
  `--only-binary :all:` / `--no-build` / `--frozen` on installs, and the fuzz
  Dockerfile copies only the files it needs instead of `COPY .`.
- Added separate `Gitleaks` (full-history secret scan), `Semgrep` (pinned rule
  set) and `Detection Rule Tests` workflows, with a README badge for each plus
  CodeQL, Dependabot and SonarQube quality-gate badges.
- Security: CSV export now neutralises spreadsheet formula injection
  (CWE-1236) — attacker-chosen usernames/descriptions beginning with
  `=`, `+`, `-`, `@` are prefixed with `'`. Terminal output strips control
  characters (incl. ANSI escapes) from log-derived fields. Found by the
  Semgrep audit; covered by new tests.
- Hardening: explicit UTF-8 on file I/O; release workflow passes tag/output
  values via env vars instead of inline `${{ }}`; `--no-cache-dir` in the
  fuzz Dockerfile.
- CI now runs the suite via `pytest` with coverage reporting
  (`--cov=log_analyser --cov-report=term-missing --cov-report=xml`) and
  adds a `mypy` type-checking step, both installed with `uv sync --locked`
  against `uv.lock` for hash-verified, reproducible dev dependencies.
- Expanded `CONTRIBUTING.md` with fuller setup, style, and test/PR guidance,
  and added `CODE_OF_CONDUCT.md` (Contributor Covenant v2.1).
- Added `authors` and `[project.urls]` (Homepage, Repository, Issues) to
  `pyproject.toml`.
- Added the RepoGrade badge to the README.
- Added real unit test suite (`tests/test_log_analyser.py`, stdlib
  `unittest`) covering timestamp parsing, auth log parsing, OSSEC parsing,
  and brute-force/compromise correlation.
- Added GitHub Actions CI (`.github/workflows/ci.yml`) running tests + lint
  on every push across Python 3.10–3.12.
- Added `ruff.toml` lint config; codebase passes clean.
- Added `pyproject.toml` (zero runtime dependencies, declared explicitly)
  and `uv.lock` for a reproducible dev environment.
- Added `CONTRIBUTING.md`, issue templates, and a PR template.
- Added a sample output screenshot and documentation index to the README.
- Patched ISO8601 timestamp parsing (modern rsyslog default) alongside the
  original classic BSD syslog format.

## Initial release
- auth.log + OSSEC alerts.json parsing, brute-force correlation, CSV
  export, watch mode.
