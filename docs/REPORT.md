# Reports

dep-radar renders four surfaces from one `Analysis` object. Every renderer is a pure
function of that object (`report.py`, `html_report.py`, `sbom.py`, `sarif.py`), so the
same scan always produces the same bytes. Nothing in a report is invented: every number
comes from the parsed graph or from the findings list.

## Terminal report

`render_terminal(analysis, theme, top)` prints the prioritised report: target and
manifests, graph totals, the 0-100 score with its grade and verdict, severity counts,
and the first `--top` findings (severity, package, detail, fix).

Immediately below the score the report prints the **penalty line**: the points each
finding category removed from 100, largest first, as computed by
`analyzer.penalty_breakdown()`. The rounded values add up to `100 - score` (to within
the 0.1 rounding step), so the score is auditable on the spot rather than a magic
number. `INFO` findings weigh 0 points and never appear on the line.

Colour is emitted only when `Theme.color` is true (`--no-color`, `NO_COLOR`,
`FORCE_COLOR`, tty detection). The 24-cell score bar falls back to `#`/`-` and `...`
when the console cannot encode block characters or the ellipsis.

## JSON report

`render_json()` emits the `dep-radar/scan@1` document. Alongside `score`, `grade`,
`stats`, `licenses`, `findings`, `severity_counts`, `warnings` and `source_scan` it
carries `score_penalties`: an object mapping each penalty-bearing category to the
points it removed (rounded to one decimal, largest first, the same order as the
terminal penalty line).

## HTML report

`dep-radar scan <path> --html report.html` writes one self-contained file: inline CSS,
inline JavaScript, no external fonts, scripts, images or stylesheets, and no network
requests. It opens from `file://`, prints correctly, and stays readable with JavaScript
disabled (the full findings table is server-rendered; the filter toolbar is hidden until
scripting is available).

### Layout, top to bottom

1. **Top bar** - radar mark, `dep-radar`, version pill, ecosystem badge, theme toggle.
2. **Hero** - project name, scan path (relative when the target is inside the working
   directory, absolute otherwise - the same rule as the terminal report), manifests and
   lockfile, the source-scan line,
   an SVG score ring (numeric score plus `/100`), grade pill and verdict, and KPI cards:
   packages, direct, transitive, max depth, mean depth, duplicates, advisories checked,
   findings.
3. **Tree shape and risk** - a two-column grid (one column on narrow screens):
   - *Dependency depth*: one horizontal bar per depth in `stats.depth_histogram`,
     scaled to the largest bucket, with the package count.
   - *Licences*: a stacked bar plus a legend of the licence categories in
     `licence_summary` (`public-domain`, `permissive`, `weak-copyleft`, `copyleft`,
     `proprietary`, `unknown`), each with count and share.
   - *Where the points went*: one bar per entry of `analysis.penalties` (same data as
     the terminal penalty line), scaled to the largest penalty, with the header
     `100 - <lost>` summing to the score.
   - *Duplicate versions*: name and the versions installed side by side, or an
     explicit "no duplicate versions" state.
    - *Scan coverage*: files scanned, python files, JS/TS files and modules imported
      from `analysis.import_scan`, or an explicit "not run" state when the source scan
      was skipped.
4. **Findings** - filter toolbar and table. Columns: severity pill, category tag,
   package (`code`), finding (title, detail, `fix:` line, and an expandable
   `<details>` element holding the finding's `evidence` object as JSON).

   The toolbar contains a search box, one severity chip per severity present (with its
   count; the chips double as the severity filter), a category `<select>`, a sort
   `<select>` (`Severity`, `Package A-Z`, `Category`) and a live `<output>` count
   (`"N of M findings"`).
5. **Scan notes** - `project.warnings`, plus a note when source import scanning was
   skipped (`import_scan.files_scanned == 0`).
6. **Footer** - generator version, the offline/deterministic statement and the link
   text for `docs/SCORING.md`.

With no findings the page shows a single clean-tree state instead of the table.

### Interaction contract

All behaviour is progressive enhancement over the server-rendered table:

| Control | Behaviour |
| --- | --- |
| Search box | Case-insensitive; whitespace-separated terms are ANDed against the row's `data-search` text (package, category, title, detail, fix, severity). `/` focuses the box, `Esc` clears it. |
| Severity chips | Single-select; clicking `All` clears the severity filter. `aria-pressed` mirrors state. |
| Category select | Single-select over the categories present in the findings. |
| Sort select | Reorders the existing rows in place (severity order is the server order). |
| Theme toggle | Switches `data-theme` between `dark` and `light` on `<html>`; the choice is stored in `localStorage` inside a `try/catch` so blocked storage cannot break the page. |
| Count | `aria-live="polite"`; shows `0 of M findings` and an empty-row message when filters exclude everything. |

Row markup carries the filter keys as data attributes so the script never parses text
for business meaning: `data-sev`, `data-cat`, `data-pkg`, `data-rank` (severity rank
from `Severity.rank`), `data-idx` (stable finding order) and `data-search`.

### Safety and determinism

- Every string that comes from a manifest, lockfile or finding is escaped with
  `html.escape(..., quote=True)`; the search blob is a separate escaped attribute.
- The document contains no timestamp, no random id and no clock-dependent output, so
  two renders of the same scan are byte-identical.
- The document contains no `http://` URL and no external resource reference; icons are
  inline SVG without an `xmlns` attribute (which would smuggle a `http://` URL in).
- The JSON document embedded for evidence uses `<pre>` text, never an inline script, so
  lockfile content cannot terminate a script block.

## SARIF

`dep-radar scan <path> --sarif findings.sarif` writes a SARIF 2.1.0 log for GitHub code
scanning and other SARIF consumers.

| SARIF field | Source |
| --- | --- |
| `runs[0].tool.driver` | `name: dep-radar`, `version`, `informationUri` (project URL) |
| `runs[0].tool.driver.rules[]` | one rule per finding category present; `id` is the category, `shortDescription` the category's plain-English purpose |
| `runs[0].results[].ruleId` | `finding.category` |
| `runs[0].results[].level` | `critical`/`high` -> `error`, `medium` -> `warning`, `low`/`info` -> `note` |
| `runs[0].results[].message.text` | finding title, detail and `Fix: <suggestion>` |
| `runs[0].results[].locations[0]` | `artifactLocation.uri` = the scan's primary artefact (lockfile when present, else the first manifest), `region.startLine` = 1 |
| `runs[0].results[].partialFingerprints` | `depRadarFinding/v1` = first 16 hex characters of SHA-256 over `category\|package\|title`, stable across runs and line moves |
| `runs[0].results[].properties` | `id`, `category`, `severity`, `package` |

The log is deterministic: rules are sorted by category id, results keep finding order,
and the fingerprint is a hash rather than a counter. A clean tree still produces a valid
log: `results` is an empty array and `rules` is empty.

## Edge cases the contract pins down

- **Hostile lockfile strings** - a package name, title or evidence value containing
  `<script>`, `</script>`, quotes or `&` is escaped as text and as an attribute value;
  the HTML never embeds scan data inside an executable script block.
- **JavaScript disabled** - the findings table, KPI cards and charts are server-rendered
  HTML; only the filter/sort/theme controls depend on script and are hidden without it.
- **No findings** - terminal, HTML and SARIF each have an explicit clean-tree state
  instead of an empty table or a broken chart.
- **Single-bucket charts** - a tree with one depth value or one licence category still
  renders a full-width bar rather than dividing by zero.
- **Rounding** - the penalty line and the *Where the points went* card use values rounded
  to one decimal; their sum matches `100 - score` to within half a point (the sum of the
  rounding steps), while the score itself is computed from unrounded penalties.
