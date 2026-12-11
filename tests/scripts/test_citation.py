"""CITATION.cff names the newest release in CHANGELOG.md.

GitHub's "Cite this repository" reads CITATION.cff, and a citation that names
the previous release points a reader at code that is not the code they ran.
scripts/sync_citation.py moves it.
"""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "sync_citation", ROOT / "scripts" / "sync_citation.py"
)
sync_citation = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sync_citation)

CITATION = (ROOT / "CITATION.cff").read_text(encoding="utf-8")
CHANGELOG = (ROOT / sync_citation.CHANGELOG).read_text(encoding="utf-8")
NEXT = "## [9.8.7] - 2031-02-03\n\n"


def copy(root, citation=CITATION, changelog=CHANGELOG):
    (root / "CITATION.cff").write_text(citation, encoding="utf-8")
    target = root / sync_citation.CHANGELOG
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(changelog, encoding="utf-8")


def test_the_citation_names_the_newest_release():
    version, date = sync_citation.newest_release(CHANGELOG)
    lines = CITATION.splitlines()
    fix = "run python3 scripts/sync_citation.py"
    assert [x for x in lines if x.startswith("version:")] == [
        f'version: "{version}"'
    ], fix
    assert [x for x in lines if x.startswith("date-released:")] == [
        f'date-released: "{date}"'
    ], fix


def test_the_script_moves_the_version_and_the_date_and_no_other_line(tmp_path):
    first = CHANGELOG.index(f"## [{sync_citation.newest_release(CHANGELOG)[0]}] - ")
    copy(tmp_path, changelog=CHANGELOG[:first] + NEXT + CHANGELOG[first:])
    assert sync_citation.main(tmp_path) == 0
    moved = {"version": "9.8.7", "date-released": "2031-02-03"}
    expected = [
        (
            f'{field}: "{moved[field]}"'
            if (field := line.partition(":")[0]) in moved
            else line
        )
        for line in CITATION.splitlines()
    ]
    assert (tmp_path / "CITATION.cff").read_text(
        encoding="utf-8"
    ).splitlines() == expected


def test_the_script_writes_nothing_when_it_cannot_tell(tmp_path):
    copy(tmp_path, changelog="# Changelog\n")
    assert sync_citation.main(tmp_path) == 1
    assert (tmp_path / "CITATION.cff").read_text(encoding="utf-8") == CITATION

    broken = CITATION.replace("date-released:", "released:")
    copy(tmp_path, citation=broken)
    assert sync_citation.main(tmp_path) == 1
    assert (tmp_path / "CITATION.cff").read_text(encoding="utf-8") == broken
