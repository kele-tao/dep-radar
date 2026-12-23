"""Dependency-tree diff: what changed between two trees and did it get worse.

The comparison runs on two :class:`dep_radar.analyzer.Analysis` objects produced with the
same pipeline as ``scan`` (source import scanning disabled, see docs/DIFF.md for why).
Nothing here mutates the analyses; the result is a plain dataclass that the text and
JSON renderers consume.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import cmp_to_key

from .analyzer import Analysis, Finding
from .model import Package, Severity, compare_versions, version_tuple
from .version import __version__

SCHEMA = "dep-radar/diff@1"


@dataclass
class PackageEntry:
    """One package that appeared in or disappeared from the tree."""

    name: str
    version: str | None
    key: str
    has_install_script: bool

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "version": self.version,
            "key": self.key,
            "has_install_script": self.has_install_script,
        }


@dataclass
class PackageChange:
    """A package present in both trees whose version set changed."""

    name: str
    before: list[str]
    after: list[str]
    direction: str  # upgraded | downgraded | changed

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "before": list(self.before),
            "after": list(self.after),
            "direction": self.direction,
        }


@dataclass
class DiffResult:
    """Everything ``dep-radar diff`` reports."""

    base: Analysis
    head: Analysis
    added: list[PackageEntry] = field(default_factory=list)
    removed: list[PackageEntry] = field(default_factory=list)
    changed: list[PackageChange] = field(default_factory=list)
    new_install_scripts: list[dict] = field(default_factory=list)
    new_findings: list[Finding] = field(default_factory=list)
    resolved_findings: list[Finding] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    @property
    def regression(self) -> bool:
        return bool(self.reasons)

    @property
    def has_changes(self) -> bool:
        return bool(
            self.added
            or self.removed
            or self.changed
            or self.new_install_scripts
            or self.new_findings
            or self.resolved_findings
        )


def _entry(package: Package) -> PackageEntry:
    return PackageEntry(
        name=package.name,
        version=package.version,
        key=package.key,
        has_install_script=package.has_install_script,
    )


def _grouped(analysis: Analysis) -> dict[str, list[Package]]:
    grouped: dict[str, list[Package]] = {}
    for package in analysis.project.packages.values():
        grouped.setdefault(package.name, []).append(package)
    for items in grouped.values():
        items.sort(key=lambda package: version_tuple(package.version or "0"))
    return grouped


def _versions(packages: list[Package]) -> list[str]:
    return [package.version or "" for package in packages]


def _direction(before: list[str], after: list[str]) -> str:
    key = cmp_to_key(compare_versions)
    highest_before = max(before, key=key) if before else ""
    highest_after = max(after, key=key) if after else ""
    order = compare_versions(highest_after, highest_before)
    if order > 0:
        return "upgraded"
    if order < 0:
        return "downgraded"
    return "changed"


def _finding_key(finding: Finding) -> tuple[str, str, str]:
    """Identity of a finding across trees; ids are positional and would shift."""
    return (finding.category, finding.package, finding.title)


def diff_analyses(base: Analysis, head: Analysis) -> DiffResult:
    """Compare two analysed trees and classify the change as a regression or not."""
    base_groups = _grouped(base)
    head_groups = _grouped(head)
    result = DiffResult(base=base, head=head)

    for name in sorted(set(head_groups) - set(base_groups)):
        result.added.extend(_entry(package) for package in head_groups[name])
    for name in sorted(set(base_groups) - set(head_groups)):
        result.removed.extend(_entry(package) for package in base_groups[name])
    for name in sorted(set(base_groups) & set(head_groups)):
        before = _versions(base_groups[name])
        after = _versions(head_groups[name])
        if sorted(before) != sorted(after):
            result.changed.append(
                PackageChange(
                    name=name,
                    before=before,
                    after=after,
                    direction=_direction(before, after),
                )
            )
    result.added.sort(key=lambda entry: entry.key)
    result.removed.sort(key=lambda entry: entry.key)

    base_scripts = {
        (package.name, package.version)
        for package in base.project.packages.values()
        if package.has_install_script
    }
    for package in sorted(head.project.packages.values(), key=lambda item: item.display):
        if not package.has_install_script:
            continue
        if (package.name, package.version) in base_scripts:
            continue
        result.new_install_scripts.append(
            {
                "package": package.display,
                "scripts": sorted(package.scripts) or ["install"],
            }
        )

    base_keys = {_finding_key(finding) for finding in base.findings}
    head_keys = {_finding_key(finding) for finding in head.findings}
    result.new_findings = [
        finding for finding in head.findings if _finding_key(finding) not in base_keys
    ]
    result.resolved_findings = [
        finding for finding in base.findings if _finding_key(finding) not in head_keys
    ]

    if head.score < base.score:
        result.reasons.append(
            "score dropped from "
            + str(base.score)
            + " to "
            + str(head.score)
            + " ("
            + str(head.score - base.score)
            + ")"
        )
    severe = [
        finding
        for finding in result.new_findings
        if finding.severity.rank <= Severity.HIGH.rank
    ]
    if severe:
        categories = ", ".join(sorted({finding.category for finding in severe}))
        result.reasons.append(
            str(len(severe)) + " new high or critical finding(s): " + categories
        )
    if result.new_install_scripts:
        names = ", ".join(entry["package"] for entry in result.new_install_scripts[:3])
        if len(result.new_install_scripts) > 3:
            names += ", ..."
        result.reasons.append(
            str(len(result.new_install_scripts))
            + " package(s) now run install-time scripts: "
            + names
        )
    return result


def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {severity.value: 0 for severity in Severity}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts


def _summary(analysis: Analysis) -> dict:
    return {
        "root": str(analysis.project.root),
        "ecosystem": analysis.project.ecosystem.value,
        "packages": analysis.stats.total,
        "score": analysis.score,
        "grade": analysis.grade,
        "findings": len(analysis.findings),
        "severity_counts": _severity_counts(analysis.findings),
    }


def diff_to_dict(result: DiffResult) -> dict:
    """The ``dep-radar/diff@1`` document documented in docs/DIFF.md."""
    base, head = result.base, result.head
    base_counts = _severity_counts(base.findings)
    head_counts = _severity_counts(head.findings)
    return {
        "schema": SCHEMA,
        "version": __version__,
        "base": _summary(base),
        "head": _summary(head),
        "delta": {
            "packages": head.stats.total - base.stats.total,
            "direct": head.stats.direct - base.stats.direct,
            "max_depth": head.stats.max_depth - base.stats.max_depth,
            "duplicates": len(head.stats.duplicates) - len(base.stats.duplicates),
            "score": head.score - base.score,
            "findings": len(head.findings) - len(base.findings),
            "severity_counts": {
                severity.value: head_counts[severity.value] - base_counts[severity.value]
                for severity in Severity
            },
        },
        "added": [entry.as_dict() for entry in result.added],
        "removed": [entry.as_dict() for entry in result.removed],
        "changed": [change.as_dict() for change in result.changed],
        "new_install_scripts": [dict(entry) for entry in result.new_install_scripts],
        "new_findings": [finding.as_dict() for finding in result.new_findings],
        "resolved_findings": [finding.as_dict() for finding in result.resolved_findings],
        "regression": result.regression,
        "regression_reasons": list(result.reasons),
    }
