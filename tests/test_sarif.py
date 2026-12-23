"""SARIF 2.1.0 export (mapping documented in docs/REPORT.md)."""

from __future__ import annotations

import json

import pytest

import dep_radar
from dep_radar.analyzer import analyze
from dep_radar.cli import main
from dep_radar.parsers import parse_ecosystem
from dep_radar.sarif import build, fingerprint, render

LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


@pytest.fixture(scope="module")
def analysis(node_app):
    return analyze(parse_ecosystem(node_app, "npm"), root=node_app, scan_sources_flag=False)


def test_document_envelope(analysis):
    document = build(analysis)
    assert document["version"] == "2.1.0"
    assert document["$schema"].endswith("sarif-2.1.0.json")
    assert len(document["runs"]) == 1
    driver = document["runs"][0]["tool"]["driver"]
    assert driver["name"] == "dep-radar"
    assert driver["version"] == dep_radar.__version__
    assert driver["informationUri"] == "https://github.com/kele-tao/dep-radar"


def test_one_result_per_finding_with_matching_rule(analysis):
    run = build(analysis)["runs"][0]
    assert len(run["results"]) == len(analysis.findings)
    assert [result["ruleId"] for result in run["results"]] == [
        finding.category for finding in analysis.findings
    ]
    rule_ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert rule_ids == {finding.category for finding in analysis.findings}


def test_rules_are_sorted_and_described(analysis):
    rules = build(analysis)["runs"][0]["tool"]["driver"]["rules"]
    assert [rule["id"] for rule in rules] == sorted(rule["id"] for rule in rules)
    for rule in rules:
        assert rule["shortDescription"]["text"]
        assert rule["defaultConfiguration"]["level"] in {"error", "warning", "note"}
        assert rule["properties"]["tags"] == ["supply-chain", rule["id"]]


def test_levels_follow_severity(analysis):
    run = build(analysis)["runs"][0]
    for finding, result in zip(analysis.findings, run["results"], strict=True):
        assert result["level"] == LEVELS[finding.severity.value]


def test_message_carries_title_detail_and_fix(analysis):
    run = build(analysis)["runs"][0]
    first = analysis.findings[0]
    message = run["results"][0]["message"]["text"]
    assert first.title in message
    assert first.detail in message
    assert "Fix: " + first.suggestion in message


def test_locations_point_at_the_primary_artefact(analysis):
    run = build(analysis)["runs"][0]
    for result in run["results"]:
        location = result["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"] == "package-lock.json"
        assert location["region"]["startLine"] == 1
    assert run["results"][0]["properties"]["package"] == analysis.findings[0].package


def test_fingerprints_are_stable_unique_and_hex(analysis):
    run = build(analysis)["runs"][0]
    prints = [result["partialFingerprints"]["depRadarFinding/v1"] for result in run["results"]]
    assert all(len(value) == 16 and int(value, 16) >= 0 for value in prints)
    assert len(set(prints)) == len(prints)
    assert prints[0] == fingerprint(analysis.findings[0])
    assert build(analysis)["runs"][0]["results"] == run["results"]


def test_clean_tree_has_empty_results(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"name": "clean", "version": "1.0.0"}', encoding="utf-8"
    )
    clean = analyze(parse_ecosystem(tmp_path, "npm"), root=tmp_path, scan_sources_flag=False)
    run = build(clean)["runs"][0]
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []
    assert json.loads(render(clean))["runs"][0]["results"] == []


def test_cli_writes_the_sarif_file(node_app, tmp_path, capsys):
    out = tmp_path / "nested" / "findings.sarif"
    assert main(["scan", str(node_app), "--sarif", str(out), "--quiet"]) == 0
    document = json.loads(out.read_text(encoding="utf-8"))
    assert document["version"] == "2.1.0"
    assert len(document["runs"][0]["results"]) > 0
    assert capsys.readouterr().out == ""


def test_cli_sarif_output_is_deterministic(node_app, tmp_path, capsys):
    first = tmp_path / "a.sarif"
    second = tmp_path / "b.sarif"
    main(["scan", str(node_app), "--sarif", str(first), "--quiet"])
    main(["scan", str(node_app), "--sarif", str(second), "--quiet"])
    capsys.readouterr()
    assert first.read_text(encoding="utf-8") == second.read_text(encoding="utf-8")


def test_cli_sarif_and_html_can_be_written_together(node_app, tmp_path, capsys):
    html_out = tmp_path / "report.html"
    sarif_out = tmp_path / "findings.sarif"
    assert (
        main(
            [
                "scan",
                str(node_app),
                "--html",
                str(html_out),
                "--sarif",
                str(sarif_out),
                "--quiet",
            ]
        )
        == 0
    )
    assert html_out.read_text(encoding="utf-8").startswith("<!doctype html>")
    assert json.loads(sarif_out.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert capsys.readouterr().out == ""
