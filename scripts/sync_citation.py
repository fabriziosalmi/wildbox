#!/usr/bin/env python3
"""Make CITATION.cff name the newest release in CHANGELOG.md.

GitHub's "Cite this repository" reads CITATION.cff. Each service has its own
version and the release has none in the code, so the changelog says which one is
the newest. Run this while preparing a release, once CHANGELOG.md has its section
and before the tag: the tagged tree is what people cite.
tests/scripts/test_citation.py fails until it has been run.

    python3 scripts/sync_citation.py
"""

import datetime
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHANGELOG = "CHANGELOG.md"


def newest_release(changelog):
    """(version, date) of the first dated section, the date as YYYY-MM-DD."""
    found = re.search(
        r"^## \[(\d+\.\d+\.\d+)\] - (\d{4}-\d{2}-\d{2})$", changelog, re.M
    )
    if not found:
        raise ValueError(f"{CHANGELOG} has no dated release section")
    version, day = found.groups()
    return version, datetime.date.fromisoformat(day).isoformat()


def cite(citation, version, date):
    """The text of CITATION.cff with its version and date moved, and no other line."""
    for field, value in (("version", version), ("date-released", date)):
        citation, found = re.subn(
            rf'^{field}: ".*"$', f'{field}: "{value}"', citation, flags=re.M
        )
        if found != 1:
            raise ValueError(f"CITATION.cff has {found} `{field}` lines, expected 1")
    return citation


def main(root=ROOT):
    """Rewrite CITATION.cff, or write nothing and return 1."""
    path = root / "CITATION.cff"
    try:
        changelog = (root / CHANGELOG).read_text(encoding="utf-8")
        version, date = newest_release(changelog)
        text = cite(path.read_text(encoding="utf-8"), version, date)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    path.write_text(text, encoding="utf-8")
    print(f"CITATION.cff cites {version} ({date})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
