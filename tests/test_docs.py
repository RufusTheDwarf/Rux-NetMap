"""The documentation: what it links to exists, and it follows the rules of CONTRIBUTING.md."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PAGES = sorted([*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md"), *(ROOT / "assets").glob("*.md"),
                *(ROOT / "website").glob("*.md")])
LINK = re.compile(r'\]\(([^)\s]+)\)|(?:src|srcset|href)="([^"]+)"')


@pytest.mark.parametrize("page", PAGES, ids=lambda p: str(p.relative_to(ROOT)))
def test_a_page_is_complete_and_follows_the_style(page):
    text = page.read_text("utf-8")
    written = re.sub(r"```.*?```", "", text, flags=re.S)
    for found in LINK.finditer(written):
        target = (found[1] or found[2]).split("#")[0]
        if target and not re.match(r"[a-z]+:", target):
            assert (page.parent / target).resolve().exists(), f"{target} does not exist"
    assert not re.search("[\u2013\u2014]", written), "no en dash and no em dash"
    assert not re.search("[\U0001f000-\U0001faff\u2600-\u27bf]", written), "no emoji"
    titles = re.findall(r"^<h[12][^>]*>(.*?)</h[12]>$", text, re.M)
    assert titles and all(re.fullmatch(r"[^/]+ // [^/].*", t) for t in titles), titles
    assert all('align="center"' in line for line in text.splitlines() if re.match(r"<h[12]", line))


def test_every_document_can_be_found_from_the_readme():
    seen, waiting = set(), [ROOT / "README.md"]
    while waiting:
        page = waiting.pop()
        if page in seen:
            continue
        seen.add(page)
        for found in LINK.finditer(page.read_text("utf-8")):
            target = (page.parent / (found[1] or found[2]).split("#")[0]).resolve()
            if target.suffix == ".md" and target.exists():
                waiting.append(target)
    assert {p for p in PAGES if "docs" in p.parts} <= seen


def test_the_site_is_built_from_the_program(tmp_path):
    done = subprocess.run([sys.executable, str(ROOT / "website" / "build.py"), "--output", str(tmp_path)],
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr[-1000:]
    english, french = ((tmp_path / name).read_text("utf-8") for name in ("index.html", "fr/index.html"))
    assert english.count('class="device') == french.count('class="device') == 37
    assert "An unmanaged switch can exist between them." in english and 'lang="fr"' in french
    for page, folder in ((english, tmp_path), (french, tmp_path / "fr")):
        for target in re.findall(r'(?:src|srcset|href)="([^"#]+)"', page):
            assert target.startswith("https://github.com/RufusTheDwarf/") or (folder / target).exists(), target
