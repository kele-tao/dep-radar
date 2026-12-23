"""Lockfile diff semantics (docs/DIFF.md) at the API and CLI level."""

from __future__ import annotations

import json

from dep_radar.analyzer import analyze
from dep_radar.cli import main
from dep_radar.diff import diff_analyses, diff_to_dict
from dep_radar.model import Severity
from dep_radar.parsers import parse_ecosystem
from dep_radar.report import Theme, render_diff_terminal


def _analysis(path, ecosystem="npm"):
    return analyze(parse_ecosystem(path, ecosystem), root=path, scan_sources_flag=False)


def _add_entry(head, name, entry_fields):
    """Patch a package entry in a generated lockfile (scripts, resolved, ...)."""
    lock_path = head / "package-lock.json"
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    lock["packages"]["node_modules/" + name].update(entry_fields)
    lock_path.write_text(json.dumps(lock, indent=2), encoding="utf-8")


def test_identical_trees_have_no_changes(node_app):
    result = diff_analyses(_analysis(node_app), _analysis(node_app))
    assert not result.has_changes
    assert result.regression is False
    payload = diff_to_dict(result)
    assert payload["schema"] == "dep-radar/diff@1"
    assert payload["delta"]["score"] == 0
    assert payload["added"] == [] and payload["removed"] == [] and payload["changed"] == []
    text = render_diff_terminal(result, Theme(color=False))
    assert "no dependency changes between the two trees" in text
    assert "no regression" in text


def test_added_and_removed_packages(npm_builder, tmp_path):
    base = npm_builder(
        tmp_path / "base", {"left-pad": ("1.3.0", {}, "MIT"), "old": ("0.1.0", {}, "MIT")}
    )
    head = npm_builder(
        tmp_path / "head", {"left-pad": ("1.3.0", {}, "MIT"), "new-dep": ("2.0.0", {}, "MIT")}
    )
    result = diff_analyses(_analysis(base), _analysis(head))
    assert [entry.key for entry in result.added] == ["new-dep@2.0.0"]
    assert [entry.key for entry in result.removed] == ["old@0.1.0"]
    assert result.changed == []
    payload = diff_to_dict(result)
    assert payload["added"] == [
        {
            "name": "new-dep",
            "version": "2.0.0",
            "key": "new-dep@2.0.0",
            "has_install_script": False,
        }
    ]
    assert payload["removed"][0]["key"] == "old@0.1.0"


def test_upgrade_downgrade_and_swap_direction(npm_builder, tmp_path):
    base = npm_builder(
        tmp_path / "base",
        {
            "lodash": ("4.17.20", {}, "MIT"),
            "minimist": ("1.2.5", {}, "MIT"),
            "chalk": ("4.1.2", {}, "MIT"),
        },
    )
    head = npm_builder(
        tmp_path / "head",
        {
            "lodash": ("4.17.21", {}, "MIT"),
            "minimist": ("1.2.3", {}, "MIT"),
            "chalk": ("5.3.0", {}, "MIT"),
        },
    )
    result = diff_analyses(_analysis(base), _analysis(head))
    by_name = {change.name: change for change in result.changed}
    assert by_name["lodash"].direction == "upgraded"
    assert by_name["lodash"].before == ["4.17.20"]
    assert by_name["lodash"].after == ["4.17.21"]
    assert by_name["minimist"].direction == "downgraded"
    assert by_name["chalk"].direction == "upgraded"
    assert [change.name for change in result.changed] == ["chalk", "lodash", "minimist"]
    text = render_diff_terminal(result, Theme(color=False))
    assert "~ changed (3)" in text
    assert "(upgraded)" in text and "(downgraded)" in text


def test_fixing_a_typosquat_is_not_a_regression(npm_builder, tmp_path):
    base = npm_builder(
        tmp_path / "base",
        {"axios": ("1.6.8", {}, "MIT"), "axois": ("1.6.8", {}, "MIT")},
        manifest_deps={"axios": "^1.6.8", "axois": "^1.6.8"},
    )
    head = npm_builder(
        tmp_path / "head",
        {"axios": ("1.6.8", {}, "MIT")},
        manifest_deps={"axios": "^1.6.8"},
    )
    result = diff_analyses(_analysis(base), _analysis(head))
    assert result.head.score > result.base.score
    assert any(finding.category == "typosquat" for finding in result.resolved_findings)
    assert result.new_findings == []
    assert result.regression is False


def test_new_install_script_is_a_regression(npm_builder, tmp_path):
    base = npm_builder(tmp_path / "base", {"safe": ("1.0.0", {}, "MIT")})
    head = npm_builder(
        tmp_path / "head", {"safe": ("1.0.0", {}, "MIT"), "hooky": ("1.0.0", {}, "MIT")}
    )
    _add_entry(head, "hooky", {"hasInstallScript": True})
    result = diff_analyses(_analysis(base), _analysis(head))
    assert result.new_install_scripts == [
        {"package": "hooky@1.0.0", "scripts": ["install"]}
    ]
    assert result.regression is True
    assert any("install-time scripts" in reason for reason in result.reasons)
    payload = diff_to_dict(result)
    assert payload["regression"] is True
    assert payload["regression_reasons"] == result.reasons
    text = render_diff_terminal(result, Theme(color=False))
    assert "! new install scripts (1)" in text
    assert "hooky@1.0.0" in text
    assert "REGRESSION" in text


def test_existing_install_script_is_not_reported_again(npm_builder, tmp_path):
    base = npm_builder(tmp_path / "base", {"safe": ("1.0.0", {}, "MIT"), "hooky": ("1.0.0", {}, "MIT")})
    head = npm_builder(tmp_path / "head", {"safe": ("1.0.0", {}, "MIT"), "hooky": ("1.0.0", {}, "MIT")})
    _add_entry(base, "hooky", {"hasInstallScript": True})
    _add_entry(head, "hooky", {"hasInstallScript": True})
    result = diff_analyses(_analysis(base), _analysis(head))
    assert result.new_install_scripts == []


def test_new_critical_finding_is_a_regression(npm_builder, tmp_path):
    base = npm_builder(tmp_path / "base", {"lodash": ("4.17.21", {}, "MIT")})
    head = npm_builder(
        tmp_path / "head",
        {"lodash": ("4.17.21", {}, "MIT"), "axois": ("1.6.8", {}, "MIT")},
    )
    result = diff_analyses(_analysis(base), _analysis(head))
    assert result.regression is True
    assert result.head.score < result.base.score
    assert any(finding.category == "typosquat" for finding in result.new_findings)
    assert any("new high or critical finding" in reason for reason in result.reasons)
    assert any("score dropped from" in reason for reason in result.reasons)


def test_score_drop_from_medium_findings_alone_is_a_regression(npm_builder, tmp_path):
    base = npm_builder(
        tmp_path / "base",
        {"lodash": ("4.17.21", {}, "MIT")},
        manifest_deps={"lodash": ">=4.17.0"},
    )
    head = npm_builder(
        tmp_path / "head",
        {"lodash": ("4.17.21", {}, "MIT"), "left-pad": ("1.3.0", {}, "MIT")},
        manifest_deps={"lodash": ">=4.17.0", "left-pad": ">=1.3.0"},
    )
    result = diff_analyses(_analysis(base), _analysis(head))
    assert result.head.score < result.base.score
    assert result.new_install_scripts == []
    assert result.new_findings
    assert all(finding.severity.rank > Severity.HIGH.rank for finding in result.new_findings)
    assert result.regression is True
    assert len(result.reasons) == 1
    assert result.reasons[0].startswith("score dropped from")


def test_report_text_lists_every_section(node_app, py_app):
    result = diff_analyses(_analysis(py_app, "pypi"), _analysis(node_app))
    text = render_diff_terminal(result, Theme(color=False))
    assert "dep-radar diff" in text
    assert "score" in text and "grade B" in text
    assert "+ added" in text and "- removed" in text
    assert "! new findings" in text
    assert "resolved findings" in text
    assert "REGRESSION" in text
    assert "source import scanning is not run" in text


def test_diff_json_is_deterministic(node_app, py_app):
    first = json.dumps(
        diff_to_dict(diff_analyses(_analysis(py_app, "pypi"), _analysis(node_app))), indent=2
    )
    second = json.dumps(
        diff_to_dict(diff_analyses(_analysis(py_app, "pypi"), _analysis(node_app))), indent=2
    )
    assert first == second


def test_cli_diff_reports_regression(node_app, py_app, capsys):
    assert main(["diff", str(py_app), str(node_app), "--no-color"]) == 1
    out = capsys.readouterr().out
    assert "dep-radar diff" in out
    assert "REGRESSION" in out


def test_cli_diff_same_tree_exits_zero(node_app, capsys):
    assert main(["diff", str(node_app), str(node_app), "--no-color"]) == 0
    assert "no regression" in capsys.readouterr().out


def test_cli_diff_no_fail_flag_keeps_exit_zero(node_app, py_app, capsys):
    assert main(["diff", str(py_app), str(node_app), "--no-color", "--no-fail"]) == 0
    assert "REGRESSION" in capsys.readouterr().out


def test_cli_diff_json_payload(node_app, py_app, capsys):
    assert main(["diff", str(py_app), str(node_app), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"] == "dep-radar/diff@1"
    assert payload["base"]["ecosystem"] == "pypi"
    assert payload["head"]["ecosystem"] == "npm"
    assert payload["regression"] is True
    assert payload["delta"]["score"] == payload["head"]["score"] - payload["base"]["score"]
    assert payload["added"] and payload["removed"]
    assert set(payload["delta"]["severity_counts"]) == {"critical", "high", "medium", "low", "info"}


def test_cli_diff_text_lists_are_capped_with_a_json_hint(node_app, py_app, capsys):
    main(["diff", str(py_app), str(node_app), "--no-color"])
    out = capsys.readouterr().out
    assert "more; use --json for the full list" in out
    assert out.count("      ") > 0


def test_cli_diff_missing_path_is_usage_error(tmp_path, node_app, capsys):
    assert main(["diff", str(tmp_path / "nope"), str(node_app)]) == 2
    assert "path does not exist" in capsys.readouterr().err
