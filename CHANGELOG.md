# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] - 2026-12-23

### Added

- `dep-radar diff <base> <head>`: compares two dependency trees and reports added,
  removed and changed packages (upgraded / downgraded / changed), packages that newly
  run install-time scripts, new and resolved findings, and the score delta. Exits 1 on
  a regression (score drop, new high/critical finding, new install script); `--json`
  emits the `dep-radar/diff@1` document and `--no-fail` turns it into a report-only
  check. Rules and schema: `docs/DIFF.md`.
- `dep-radar scan --sarif FILE`: writes a SARIF 2.1.0 log of the findings - one rule per
  category, severity-mapped levels (`critical`/`high` -> `error`, `medium` ->
  `warning`, `low`/`info` -> `note`) and stable `depRadarFinding/v1` fingerprints for
  code scanning. Mapping: `docs/REPORT.md`.
- Interactive HTML report (`--html`): score ring, KPI cards, dependency-depth
  histogram, licence distribution, penalty breakdown, duplicate versions, scan
  coverage, severity filter chips with counts, search (`/` focuses, `Esc` clears),
  category filter, sorting, live result count, expandable evidence and a light/dark
  toggle. Still one self-contained file with no external assets, readable with
  JavaScript disabled, every value escaped, byte-identical for identical input.
- Terminal report prints a `points lost` line under the score: the points each finding
  category removed, from the new `analyzer.penalty_breakdown()`.
- JSON report gains `score_penalties`: the same breakdown per category.
- `docs/REPORT.md`: the report formats, the HTML interaction contract, the SARIF
  mapping and the edge cases they pin down.

### Changed

- `display_path` lives in `dep_radar.paths` and is shared by the terminal and HTML
  reports, so both show a target inside the working directory as a relative path.
- `docs/ARCHITECTURE.md`, `docs/ROADMAP.md` and `docs/SCORING.md` cover the new modules
  and report surfaces; `docs/ROADMAP.md` drops the two items that shipped (diff, SARIF).

### Fixed

- `pyproject.toml` and `poetry.lock` are now parsed on Python 3.10. The stdlib `tomllib`
  module only exists from 3.11, and dep-radar advertises `requires-python >=3.10`, so
  `src/dep_radar/toml_lite.py` now implements the TOML subset manifests use (tables,
  arrays of tables, dotted and quoted keys, all four string forms, integers, floats,
  booleans, arrays, inline tables) and the parser falls back to it when `tomllib` is
  missing. A document outside that subset still fails with the file name and line number
  instead of a traceback. `tests/test_toml_lite.py` exercises both paths and asserts they
  build the same graph.

## [1.0.0] - 2026-01-20

First public release.

### Added

- `dep-radar scan <path>`: dependency graph statistics (packages, direct, transitive,
  max/mean depth, depth histogram, duplicate versions), nine risk checks, and a 0-100
  supply-chain score with grades A-F.
- `dep-radar explain <package>`: shortest dependency paths from the project root, the
  parent packages, depth and licence - text or `--json`.
- `dep-radar sbom`: CycloneDX-like and SPDX-like JSON with Package URLs, licences from
  lockfile metadata, hashes from the lockfile `integrity` field, and `--validate`.
- Parsers: `package.json`, `package-lock.json` v1/v2/v3, `yarn.lock` v1,
  `pyproject.toml` (PEP 621 and Poetry), `requirements.txt` (`-r` includes, extras,
  PEP 508 markers, hashes, editable installs), `poetry.lock`.
- Risk checks: unpinned and unbounded version specs, duplicate versions, licence
  classification (56 SPDX identifiers, six risk classes, OR/AND expressions), committed
  advisory snapshot matching, Damerau-Levenshtein typosquat detection against 282 popular
  packages, install-script detection, git/tarball/file source references, deprecated
  packages, and direct dependencies never imported by the source tree.
- Output: prioritised terminal report with ANSI colours and an ASCII fallback, stable
  `--json` schema (`dep-radar/scan@1`), self-contained `--html` report.
- `--fail-under` for CI gating; exit codes 0/1/2 documented in the README.
- `benchmarks/run.py` generating deterministic lockfiles and writing
  `benchmarks/results.json` plus `benchmarks/RESULTS.md`.
- Zero runtime dependencies; Python 3.10+.

[1.1.0]: https://github.com/kele-tao/dep-radar/releases/tag/v1.1.0
[1.0.0]: https://github.com/kele-tao/dep-radar/releases/tag/v1.0.0
