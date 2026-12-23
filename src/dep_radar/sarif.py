"""SARIF 2.1.0 export: findings as static-analysis results for code scanning.

The mapping is documented in docs/REPORT.md. Results keep the finding order, rules are
sorted by category id, and each result carries a stable fingerprint derived from
``category|package|title`` so a consumer can track a finding across runs without line
numbers.
"""

from __future__ import annotations

import hashlib
import json

from .analyzer import CATEGORY_LABELS, Analysis, Finding
from .version import __version__

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
VERSION = "2.1.0"
INFORMATION_URI = "https://github.com/kele-tao/dep-radar"

LEVEL_BY_SEVERITY = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

CATEGORY_DESCRIPTIONS = {
    "version-pin": "Dependency version constraint allows unvetted upgrades.",
    "typosquat": "Package name is within edit distance 2 of a popular package.",
    "licence": "Licence terms restrict redistribution or need legal review.",
    "advisory": "Package matches an entry in the committed advisory snapshot.",
    "install-script": "Package runs code at install time.",
    "source-ref": "Package is installed from outside the package registry.",
    "duplicate": "The same package is installed at more than one version.",
    "unused": "Direct dependency is never imported by the scanned sources.",
    "abandoned": "Package is deprecated or unmaintained.",
}


def fingerprint(finding: Finding) -> str:
    """Stable finding identity: first 16 hex characters of SHA-256 over the key fields."""
    seed = "|".join([finding.category, finding.package, finding.title]).encode("utf-8")
    return hashlib.sha256(seed).hexdigest()[:16]


def _target(analysis: Analysis) -> str:
    project = analysis.project
    if project.lockfile:
        return project.lockfile
    return project.manifests[0] if project.manifests else ""


def _rule(category: str, level: str) -> dict:
    description = CATEGORY_DESCRIPTIONS.get(
        category, CATEGORY_LABELS.get(category, category)
    )
    return {
        "id": category,
        "shortDescription": {"text": description},
        "defaultConfiguration": {"level": level},
        "properties": {"tags": ["supply-chain", category]},
    }


def build(analysis: Analysis) -> dict:
    """Build the SARIF 2.1.0 log for *analysis*."""
    target = _target(analysis)
    level_by_category: dict[str, str] = {}
    results: list[dict] = []
    for finding in analysis.findings:
        level = LEVEL_BY_SEVERITY.get(finding.severity.value, "note")
        current = level_by_category.get(finding.category)
        if current is None or level == "error":
            level_by_category[finding.category] = level
        message = finding.title
        if finding.detail:
            message += ". " + finding.detail
        if finding.suggestion:
            message += " Fix: " + finding.suggestion
        results.append(
            {
                "ruleId": finding.category,
                "level": level,
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": target},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "partialFingerprints": {"depRadarFinding/v1": fingerprint(finding)},
                "properties": {
                    "id": finding.id,
                    "category": finding.category,
                    "severity": finding.severity.value,
                    "package": finding.package,
                },
            }
        )
    rules = [
        _rule(category, level_by_category[category])
        for category in sorted(level_by_category)
    ]
    return {
        "$schema": SCHEMA,
        "version": VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "dep-radar",
                        "version": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def render(analysis: Analysis, indent: int = 2) -> str:
    """Render the SARIF log as JSON."""
    return json.dumps(build(analysis), indent=indent, ensure_ascii=False)
