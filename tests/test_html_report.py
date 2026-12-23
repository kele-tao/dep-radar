"""The interactive HTML report: structure, data attributes, escaping, no-JS fallbacks."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

from dep_radar.analyzer import analyze
from dep_radar.parsers import parse_ecosystem
from dep_radar.report import render_html


@pytest.fixture(scope="module")
def analysis(node_app):
    project = parse_ecosystem(node_app, "npm")
    return analyze(project, root=node_app, scan_sources_flag=False)


@pytest.fixture(scope="module")
def page(analysis):
    return render_html(analysis)


def test_report_is_one_self_contained_file(page):
    assert page.startswith("<!doctype html>")
    assert page.count("<style>") == 1
    assert page.count("<script>") == 1
    assert "http://" not in page
    assert "rel=\"stylesheet\"" not in page
    assert "src=" not in page
    assert '<meta name="viewport"' in page
    assert 'lang="en"' in page


def test_report_is_deterministic(analysis, page):
    assert render_html(analysis) == page
    assert "2026-" not in page


def test_score_ring_grade_and_verdict(page, analysis):
    assert ">" + str(analysis.score) + "</span>" in page
    assert 'class="ring-fill g-' + analysis.grade.lower() + '"' in page
    assert "Grade " + analysis.grade in page
    assert "do not ship" in page
    assert "100 \u2212 " + str(100 - analysis.score) + " pts lost" in page


def test_kpi_cards_match_the_analysis(page, analysis):
    stats = analysis.stats
    expected = [
        ("Packages", stats.total),
        ("Direct", stats.direct),
        ("Transitive", stats.transitive),
        ("Max depth", stats.max_depth),
        ("Duplicates", stats.duplicate_versions),
        ("Advisories", analysis.advisories_checked),
        ("Findings", len(analysis.findings)),
    ]
    for label, value in expected:
        assert "<b>" + str(value) + "</b><span>" + label + "</span>" in page


def test_depth_histogram_has_one_bar_per_depth(page, analysis):
    depths = analysis.stats.depth_histogram
    for depth in depths:
        assert '<span class="bar-label">depth ' + str(depth) + "</span>" in page
    assert page.count('class="bar-fill"') == len(depths)


def test_licence_card_lists_every_category(page, analysis):
    for category in analysis.licence_summary:
        assert 'class="lc-' + category in page
    assert "Permissive" in page
    assert "Copyleft" in page
    assert "Proprietary" in page


def test_penalty_card_uses_the_penalty_breakdown(page, analysis):
    for category, points in analysis.penalties:
        assert ">" + category + "</span>" in page
        assert "\u2212" + str(points) + "</span>" in page
    assert (
        "100 \u2212 " + str(100 - analysis.score) + " = " + str(analysis.score) in page
    )


def test_duplicate_card_lists_names_and_versions(page, analysis):
    for name in analysis.stats.duplicates:
        assert "<code>" + name + "</code>" in page
    assert "4.1.2 / 5.3.0" in page


def test_coverage_card_reports_the_skipped_source_scan(page):
    assert "Scan coverage" in page
    assert "Source import scanning was not run" in page


def test_every_finding_is_a_filterable_row(page, analysis):
    assert page.count('<tr class="finding sev-') == len(analysis.findings)
    for severity in {finding.severity for finding in analysis.findings}:
        assert 'data-sev="' + severity.value + '"' in page
    for finding in analysis.findings:
        assert 'data-cat="' + finding.category + '"' in page
        assert 'data-pkg="' + finding.package + '"' in page
        assert 'data-rank="' + str(finding.severity.rank) + '"' in page
    assert 'data-idx="0"' in page
    assert 'data-idx="' + str(len(analysis.findings) - 1) + '"' in page


def test_severity_chips_carry_the_counts(page, analysis):
    counts = Counter(finding.severity for finding in analysis.findings)
    total = len(analysis.findings)
    assert 'data-sev="all" aria-pressed="true">All <b>' + str(total) + "</b>" in page
    for severity, count in counts.items():
        chip = (
            'data-sev="'
            + severity.value
            + '" aria-pressed="false">'
            + severity.value.capitalize()
            + " <b>"
            + str(count)
            + "</b>"
        )
        assert chip in page


def test_toolbar_exposes_search_filter_sort_and_count(page):
    assert 'id="q"' in page
    assert 'id="cat"' in page
    assert 'id="sort"' in page
    assert 'id="count" class="count" aria-live="polite"' in page
    assert 'id="empty-row"' in page
    assert 'id="theme-toggle"' in page
    assert 'id="findings-table"' in page
    assert '<option value="package">Package A\u2013Z</option>' in page
    assert '<option value="category">Category</option>' in page


def test_category_options_match_the_findings(page, analysis):
    for category in {finding.category for finding in analysis.findings}:
        assert '<option value="' + category + '">' in page


def test_search_text_and_evidence_are_rendered(page, analysis):
    assert 'data-search="' in page
    assert "possible typosquat: axois looks like axios" in page
    assert "<summary>Evidence</summary>" in page
    assert analysis.findings[0].suggestion in page


def test_hostile_strings_are_escaped_in_text_and_attributes(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "x",
                "dependencies": {'evil"><script>alert(1)</script>': "*"},
            }
        ),
        encoding="utf-8",
    )
    project = parse_ecosystem(tmp_path, "npm")
    page = render_html(analyze(project, root=tmp_path, scan_sources_flag=False))
    assert "<script>alert(1)</script>" not in page
    assert page.count("<script>") == 1
    assert "&lt;script&gt;" in page
    assert 'data-pkg="evil&quot;&gt;&lt;script&gt;' in page


def test_clean_tree_shows_the_clean_state(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"name": "clean", "version": "1.0.0"}', encoding="utf-8"
    )
    project = parse_ecosystem(tmp_path, "npm")
    page = render_html(analyze(project, root=tmp_path, scan_sources_flag=False))
    assert "No findings" in page
    assert "Every check ran and this tree came back clean." in page
    assert 'id="findings-table"' not in page
    assert "Nothing lost" in page
    assert "No duplicate versions." in page


def test_project_warnings_are_listed(analysis, page):
    analysis.project.warnings.append("lockfile missing <entries> for 2 packages")
    try:
        warning_page = render_html(analysis)
    finally:
        analysis.project.warnings.pop()
    assert "Scan notes" in warning_page
    assert "lockfile missing &lt;entries&gt; for 2 packages" in warning_page
    assert "lockfile missing" not in page


def test_relative_path_is_shown_for_a_target_inside_the_working_directory(node_app):
    project = parse_ecosystem(node_app, "npm")
    page = render_html(analyze(project, root=node_app, scan_sources_flag=False))
    assert '<p class="path">' + str(Path("examples") / "node-app") + "</p>" in page
