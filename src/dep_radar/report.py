"""Rendering: the prioritised terminal report, JSON output and HTML.

Rendering is pure: it takes an :class:`dep_radar.analyzer.Analysis` and a
:class:`dep_radar.render.Theme` and returns a string. That keeps the CLI thin
and the report snapshottable in tests.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass

from .analyzer import Analysis, Finding
from .diff import DiffResult
from .html_report import render_html as render_html
from .model import Severity
from .paths import display_path
from .version import __version__

RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"

SEVERITY_COLORS = {
    Severity.CRITICAL: "\x1b[1;91m",
    Severity.HIGH: "\x1b[1;31m",
    Severity.MEDIUM: "\x1b[1;33m",
    Severity.LOW: "\x1b[36m",
    Severity.INFO: "\x1b[90m",
}

GRADE_COLORS = {
    "A": "\x1b[1;92m",
    "B": "\x1b[1;92m",
    "C": "\x1b[1;33m",
    "D": "\x1b[1;91m",
    "F": "\x1b[1;91m",
}

BAR_WIDTH = 24


@dataclass
class Theme:
    """Colour and width settings for the terminal report."""

    color: bool = True
    width: int = 112
    unicode: bool = True

    def paint(self, text: str, code: str) -> str:
        if not self.color:
            return text
        return code + text + RESET

    def heading(self, text: str) -> str:
        return self.paint(text, BOLD)

    def dim(self, text: str) -> str:
        return self.paint(text, DIM)


def supports_color(stream=None) -> bool:
    """Honour NO_COLOR, FORCE_COLOR and tty detection."""
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    forced = os.environ.get("FORCE_COLOR", "")
    if forced and forced != "0":
        return True
    return bool(getattr(stream, "isatty", lambda: False)())


def score_bar(score: int, unicode: bool = True) -> str:
    """A 24-cell bar; falls back to ASCII on terminals that cannot encode blocks."""
    filled = round(BAR_WIDTH * score / 100)
    full, empty = ("\u2588", "\u2591") if unicode else ("#", "-")
    return full * filled + empty * (BAR_WIDTH - filled)


def headline(analysis: Analysis, theme: Theme | None = None) -> str:
    theme = theme or Theme(color=False)
    score, grade = analysis.score, analysis.grade
    colour = GRADE_COLORS[grade]
    verdict = {
        "A": "ship it",
        "B": "minor cleanup",
        "C": "needs work",
        "D": "risky",
        "F": "do not ship",
    }[grade]
    line = (
        theme.paint(str(score).rjust(3) + "/100", colour)
        + "  "
        + theme.paint(score_bar(score, theme.unicode), colour)
        + "  grade "
        + theme.paint(grade, colour)
        + theme.dim("  " + verdict)
    )
    return line


def _short(text: str, width: int, unicode: bool = True) -> str:
    if len(text) <= width:
        return text
    tail = "\u2026" if unicode else "..."
    return text[: max(0, width - len(tail))] + tail


def _penalty_lines(analysis: Analysis, theme: Theme) -> list[str]:
    """Word-wrap the penalty line so a long category list never breaks mid-word."""
    limit = min(theme.width, 100)
    prefix = "  points lost " + str(100 - analysis.score) + ": "
    indent = " " * len(prefix)
    lines: list[str] = []
    visible = prefix
    rendered = theme.dim(prefix)
    fresh = True
    for category, points in analysis.penalties:
        label = category + " -" + str(points)
        painted = theme.paint(category, "\x1b[36m") + theme.dim(" -" + str(points))
        gap = "" if fresh else "  "
        if not fresh and len(visible) + len(gap) + len(label) > limit:
            lines.append(rendered)
            visible = indent
            rendered = indent
            gap = ""
        visible += gap + label
        rendered += gap + painted
        fresh = False
    lines.append(rendered)
    return lines


def render_terminal(analysis: Analysis, theme: Theme | None = None, top: int = 25) -> str:
    """Render the prioritised report shown in the README screenshot."""
    theme = theme or Theme(color=False)
    project = analysis.project
    stats = analysis.stats
    out: list[str] = []
    out.append(theme.heading("dep-radar " + __version__))
    out.append(theme.dim("  target     ") + display_path(project.root))
    lock = project.lockfile or "none"
    if project.lockfile_version:
        lock += " (v" + str(project.lockfile_version) + ")"
    out.append(theme.dim("  manifests  ") + ", ".join(project.manifests) + "  lockfile: " + lock)
    out.append("")
    out.append(
        "  packages "
        + theme.heading(str(stats.total))
        + "   direct "
        + theme.heading(str(stats.direct))
        + "   transitive "
        + theme.heading(str(stats.transitive))
        + "   max depth "
        + theme.heading(str(stats.max_depth))
        + "   duplicates "
        + theme.heading(str(len(stats.duplicates)))
    )
    out.append(
        "  licences "
        + "  ".join(
            key + " " + str(value)
            for key, value in sorted(analysis.licence_summary.items(), key=lambda kv: -kv[1])
        )
        + "   advisories checked "
        + str(analysis.advisories_checked)
    )
    out.append("")
    out.append("  supply-chain score")
    out.append("  " + headline(analysis, theme))
    if analysis.penalties:
        out.extend(_penalty_lines(analysis, theme))
    out.append("")

    if not analysis.findings:
        out.append(theme.paint("  no findings - this tree is clean", "\x1b[92m"))
        return "\n".join(out)

    by_severity: dict[Severity, int] = {}
    for finding in analysis.findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
    counts = "  ".join(
        theme.paint(sev.value + " " + str(by_severity[sev]), SEVERITY_COLORS[sev])
        for sev in Severity
        if sev in by_severity
    )
    out.append("  findings " + counts)
    out.append("")

    for finding in analysis.findings[:top]:
        out.extend(_render_finding(finding, theme))
    remaining = len(analysis.findings) - top
    if remaining > 0:
        out.append(
            theme.dim(
                "  ... "
                + str(remaining)
                + " more finding(s); raise --top or use --json for the full list"
            )
        )
    out.append("")
    out.append(
        theme.dim(
            "  score = 100 - sum of per-category penalties, each capped and "
            "diminishing (see docs/SCORING.md)"
        )
    )
    for warning in project.warnings[:6]:
        out.append(theme.dim("  note: " + _short(warning, theme.width - 10)))
    return "\n".join(out)


def _render_finding(finding: Finding, theme: Theme) -> list[str]:
    colour = SEVERITY_COLORS[finding.severity]
    label = finding.severity.value.upper().ljust(8)
    lines = [
        "  "
        + theme.paint(label, colour)
        + " "
        + theme.heading(_short(finding.title, theme.width - 14, theme.unicode))
    ]
    if finding.package:
        lines.append("  " + " " * 9 + theme.dim("package  " + finding.package))
    if finding.detail:
        lines.append(
            "  " + " " * 9 + _short(finding.detail, theme.width - 11, theme.unicode)
        )
    if finding.suggestion:
        lines.append(
            "  "
            + " " * 9
            + theme.paint("fix: ", "\x1b[32m")
            + _short(finding.suggestion, theme.width - 16, theme.unicode)
        )
    lines.append("")
    return lines


def analysis_to_dict(analysis: Analysis) -> dict:
    """The stable JSON schema documented in README."""
    project = analysis.project
    stats = analysis.stats
    return {
        "schema": "dep-radar/scan@1",
        "version": __version__,
        "root": str(project.root),
        "ecosystem": project.ecosystem.value,
        "manifests": list(project.manifests),
        "lockfile": project.lockfile,
        "score": analysis.score,
        "grade": analysis.grade,
        "stats": {
            "packages": stats.total,
            "direct": stats.direct,
            "transitive": stats.transitive,
            "max_depth": stats.max_depth,
            "mean_depth": stats.mean_depth,
            "duplicate_packages": len(stats.duplicates),
            "duplicate_versions": stats.duplicate_versions,
            "depth_histogram": {str(k): v for k, v in sorted(stats.depth_histogram.items())},
            "by_ecosystem": dict(sorted(stats.by_ecosystem.items())),
        },
        "licenses": dict(sorted(analysis.licence_summary.items())),
        "score_penalties": {category: points for category, points in analysis.penalties},
        "advisories_checked": analysis.advisories_checked,
        "findings": [finding.as_dict() for finding in analysis.findings],
        "severity_counts": _severity_counts(analysis),
        "warnings": list(project.warnings),
        "source_scan": {
            "files": analysis.import_scan.files_scanned,
            "python_files": analysis.import_scan.python_files,
            "js_files": analysis.import_scan.js_files,
            "modules": len(analysis.import_scan.modules),
        },
    }


def _severity_counts(analysis: Analysis) -> dict[str, int]:
    counts = {severity.value: 0 for severity in Severity}
    for finding in analysis.findings:
        counts[finding.severity.value] += 1
    return counts


def render_json(analysis: Analysis, indent: int = 2) -> str:
    return json.dumps(analysis_to_dict(analysis), indent=indent, ensure_ascii=False, sort_keys=False)


def _signed(value: int) -> str:
    return ("+" + str(value)) if value > 0 else str(value)


def _diff_tree_line(label: str, analysis: Analysis, theme: Theme) -> str:
    stats = analysis.stats
    return (
        theme.dim("  " + label.ljust(6))
        + display_path(analysis.project.root)
        + theme.dim("   ")
        + str(stats.total)
        + " packages   "
        + theme.paint(str(analysis.score) + "/100", GRADE_COLORS[analysis.grade])
        + theme.dim(" grade " + analysis.grade + "   ")
        + str(len(analysis.findings))
        + " findings"
    )


DIFF_LIST_LIMIT = 20


def _diff_section(
    title: str, colour: str, items: list[str], theme: Theme, limit: int = DIFF_LIST_LIMIT
) -> list[str]:
    lines = ["  " + theme.paint(title + " (" + str(len(items)) + ")", colour)]
    lines.extend("      " + item for item in items[:limit])
    hidden = len(items) - limit
    if hidden > 0:
        lines.append(
            theme.dim(
                "      \u2026 " + str(hidden) + " more; use --json for the full list"
            )
        )
    lines.append("")
    return lines


def _diff_finding_line(finding: Finding, theme: Theme) -> str:
    label = finding.severity.value.upper().ljust(8)
    return (
        theme.paint(label, SEVERITY_COLORS[finding.severity])
        + " "
        + theme.heading(_short(finding.title, theme.width - 52, theme.unicode))
        + theme.dim("  " + finding.category + " \u00b7 " + finding.package)
    )


def render_diff_terminal(result: DiffResult, theme: Theme | None = None) -> str:
    """The text report of ``dep-radar diff`` (semantics in docs/DIFF.md)."""
    theme = theme or Theme(color=False)
    base, head = result.base, result.head
    out: list[str] = [
        theme.heading("dep-radar diff")
        + theme.dim(
            "  "
            + display_path(base.project.root)
            + " \u2192 "
            + display_path(head.project.root)
        ),
        _diff_tree_line("base", base, theme),
        _diff_tree_line("head", head, theme),
        "",
    ]

    score_delta = head.score - base.score
    if score_delta > 0:
        score_change = theme.paint(_signed(score_delta), "\x1b[32m")
    elif score_delta < 0:
        score_change = theme.paint(_signed(score_delta), "\x1b[31m")
    else:
        score_change = theme.dim("0")
    out.append(
        "  "
        + theme.dim("score".ljust(10))
        + theme.paint(str(base.score), GRADE_COLORS[base.grade])
        + theme.dim(" \u2192 ")
        + theme.paint(str(head.score), GRADE_COLORS[head.grade])
        + "  ("
        + score_change
        + ")"
        + theme.dim("   grade " + base.grade + " \u2192 " + head.grade)
    )

    before_stats, after_stats = base.stats, head.stats
    out.append(
        "  "
        + theme.dim("packages".ljust(10))
        + str(before_stats.total)
        + theme.dim(" \u2192 ")
        + str(after_stats.total)
        + " ("
        + _signed(after_stats.total - before_stats.total)
        + ")"
        + theme.dim(
            "   direct "
            + str(before_stats.direct)
            + " \u2192 "
            + str(after_stats.direct)
            + "   max depth "
            + str(before_stats.max_depth)
            + " \u2192 "
            + str(after_stats.max_depth)
            + "   duplicates "
            + str(len(before_stats.duplicates))
            + " \u2192 "
            + str(len(after_stats.duplicates))
        )
    )

    before_counts = _severity_counts(base)
    after_counts = _severity_counts(head)
    severity_parts: list[str] = []
    for severity in Severity:
        before = before_counts[severity.value]
        after = after_counts[severity.value]
        if before == 0 and after == 0:
            continue
        text = severity.value + " " + str(before) + " \u2192 " + str(after)
        if after != before:
            text += " (" + _signed(after - before) + ")"
        severity_parts.append(theme.paint(text, SEVERITY_COLORS[severity]))
    out.append("  " + theme.dim("findings".ljust(10)) + "  ".join(severity_parts))
    out.append("")

    if not result.has_changes:
        out.append(theme.dim("  no dependency changes between the two trees"))
        out.append("")
    if result.added:
        items = [
            entry.key
            + (theme.dim("   runs install-time scripts") if entry.has_install_script else "")
            for entry in result.added
        ]
        out.extend(_diff_section("+ added", "\x1b[32m", items, theme))
    if result.removed:
        out.extend(
            _diff_section("- removed", "\x1b[31m", [entry.key for entry in result.removed], theme)
        )
    if result.changed:
        items = [
            theme.heading(change.name)
            + "  "
            + _short(", ".join(change.before), 32, theme.unicode)
            + theme.dim(" \u2192 ")
            + _short(", ".join(change.after), 32, theme.unicode)
            + theme.dim("  (" + change.direction + ")")
            for change in result.changed
        ]
        out.extend(_diff_section("~ changed", "\x1b[33m", items, theme))
    if result.new_install_scripts:
        items = [
            entry["package"] + theme.dim("  " + ", ".join(entry["scripts"]))
            for entry in result.new_install_scripts
        ]
        out.extend(_diff_section("! new install scripts", "\x1b[1;91m", items, theme))
    if result.new_findings:
        items = [_diff_finding_line(finding, theme) for finding in result.new_findings]
        out.extend(_diff_section("! new findings", "\x1b[1;91m", items, theme))
    if result.resolved_findings:
        items = [_diff_finding_line(finding, theme) for finding in result.resolved_findings]
        out.extend(_diff_section("\u2713 resolved findings", "\x1b[32m", items, theme))

    if result.regression:
        out.append("  " + theme.paint("verdict".ljust(10) + "REGRESSION", "\x1b[1;91m"))
        for reason in result.reasons:
            out.append("  " + " " * 10 + theme.dim("- ") + reason)
    else:
        out.append(
            "  " + theme.dim("verdict".ljust(10)) + theme.paint("no regression", "\x1b[1;32m")
        )
    out.append(
        theme.dim(
            "  diff compares lockfile-derived checks only; source import scanning is not "
            "run (see docs/DIFF.md)"
        )
    )
    return "\n".join(out)
