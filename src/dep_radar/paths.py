"""Small display helpers shared by the terminal and HTML renderers."""

from __future__ import annotations

from pathlib import Path


def display_path(path: Path | str) -> str:
    """Show a path relative to the working directory when it is inside it.

    A report generated from the project's parent directory reads ``examples/node-app``
    instead of leaking the absolute path of the machine that ran the scan; a target
    outside the working directory is shown as given.
    """
    try:
        return str(Path(path).resolve().relative_to(Path.cwd()))
    except (ValueError, OSError):
        return str(path)
