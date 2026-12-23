# dep-radar diff

```console
$ dep-radar diff <base> <head> [--json] [--no-color] [--no-fail] [--ecosystem auto|npm|pypi]
```

`diff` answers the pull-request question: *what changed in the dependency tree between
the base branch and this branch, and did it make the tree worse?* It parses and
analyses both trees with the same pipeline as `scan` (minus source import scanning, see
below) and reports the difference.

## What is compared

| Aspect | Rule |
| --- | --- |
| Added packages | package names present in `head` and absent from `base`; every version of that name is listed |
| Removed packages | package names present in `base` and absent from `head` |
| Changed packages | names present in both trees whose version set differs; direction is `upgraded` when the highest version in `head` sorts above the highest version in `base`, `downgraded` when below, `changed` otherwise (for example a duplicate version swapped for another) |
| New install scripts | packages in `head` that run a `preinstall`/`install`/`postinstall` hook and are not the same `name@version` as an install-script package in `base` |
| New findings | findings in `head` with no finding of the same `(category, package, title)` in `base` |
| Resolved findings | findings in `base` that are absent from `head` |
| Score, grade, package counts, severity counts | reported as `base -> head` with the delta |

Findings are compared by `(category, package, title)` rather than by `id` because ids
are positional (`category-N`) and shift when a tree changes.

Source import scanning is **not** run by `diff`: an `unused` finding means "nothing
imports this direct dependency", and a package added on a branch is by definition not
imported yet. Running the source scan would report that artefact as a regression and
hide real differences, so both trees are analysed with `scan_sources_flag=False`.

## Regression rule

`diff` calls the change a regression when **any** of these holds:

1. the score went down (`head.score < base.score`);
2. a new finding is `critical` or `high`;
3. a package newly runs an install-time script.

Every triggered condition is listed under `reasons` (text) / `regression_reasons`
(JSON). A score drop caused only by new `low`/`medium` findings, or new `info`
findings, is therefore still a regression through rule 1; new install scripts are
flagged even when they cost no points yet.

## Exit codes

| Code | Meaning |
| ---: | --- |
| 0 | no regression between the two trees (or `--no-fail` was given) |
| 1 | regression detected |
| 2 | usage error: missing path, unreadable or malformed manifest, no supported manifest |

`--no-fail` turns the command into a report-only check that always exits 0 when both
trees parsed; it does not change the report or the JSON payload.

The text report prints at most 20 entries per list (`+ added`, `- removed`, `~ changed`,
`! new install scripts`, `! new findings`, `resolved findings`) and ends a longer list
with a pointer to `--json`, which always carries every entry. The list headings always
show the full count.

## JSON schema (`dep-radar/diff@1`)

```json
{
  "schema": "dep-radar/diff@1",
  "version": "1.1.0",
  "base": {
    "root": "/abs/path/base", "ecosystem": "npm",
    "packages": 134, "score": 28, "grade": "F",
    "severity_counts": {"critical": 2, "high": 3, "medium": 4, "low": 6, "info": 6},
    "findings": 21
  },
  "head": { "...": "same shape as base" },
  "delta": {
    "packages": 3, "direct": 0, "max_depth": 0, "duplicates": 1,
    "score": 3, "findings": 2,
    "severity_counts": {"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 1}
  },
  "added": [{"name": "left-pad", "version": "1.3.0", "key": "left-pad@1.3.0", "has_install_script": false}],
  "removed": [{"name": "...", "version": "...", "key": "...", "has_install_script": false}],
  "changed": [{"name": "lodash", "before": ["4.17.20"], "after": ["4.17.21"], "direction": "upgraded"}],
  "new_install_scripts": [{"package": "event-stream@3.3.6", "scripts": ["postinstall"]}],
  "new_findings": ["<finding object, same shape as in dep-radar/scan@1>"],
  "resolved_findings": ["<finding object>"],
  "regression": true,
  "regression_reasons": ["score dropped from 31 to 28 (-3)"]
}
```

Lists are sorted deterministically: `added`/`removed`/`new_install_scripts` by package
key, `changed` by name, `new_findings`/`resolved_findings` in finding order.

## Edge cases the contract pins down

- **Same tree twice** - every list is empty, `regression` is `false`, exit code 0, and
  the text report says so explicitly.
- **Ecosystem mismatch** - comparing an npm tree with a PyPI tree is not an error; it
  is reported as every name removed and every name added, and the per-ecosystem split
  is visible in the base/head blocks.
- **Multiple copies of one name** - a name that exists at two versions in `base` and
  one in `head` appears once in `changed` with both lists, never as duplicate entries.
- **Install script on an unchanged package** - only a `name@version` pair that is new as
  an install-script package is reported; a script that was already there is not.
- **Unversioned package** - a package without a version sorts as `0` and is shown by
  name alone, matching `Package.display`.
