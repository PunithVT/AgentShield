"""Search engines need each page of the site to be distinct, addressed and listed."""

import re
from pathlib import Path

SITE = Path(__file__).parents[2] / "site"
BASE = "https://punithvt.github.io/bufferstop/"
PAGES = {BASE + ("" if p.name == "index.html" else p.name): p for p in SITE.glob("*.html")}


def _only(pattern: str, page: Path) -> str:
    [found] = re.findall(pattern, page.read_text(encoding="utf-8"), re.DOTALL)
    return str(found)


def test_every_page_has_its_own_title_and_description() -> None:
    titles = [_only(r"<head>.*?<title>(.*?)</title>", page) for page in PAGES.values()]
    descriptions = [_only(r'<meta name="description" content="(.*?)">', p) for p in PAGES.values()]
    assert len(set(titles)) == len(set(descriptions)) == len(PAGES) > 1


def test_every_page_names_its_own_address_and_one_heading() -> None:
    for address, page in PAGES.items():
        assert _only(r'<link rel="canonical" href="(.*?)">', page) == address
        assert _only(r"<h1>(.*?)</h1>", page)


def test_sitemap_lists_every_page() -> None:
    sitemap = (SITE / "sitemap.xml").read_text(encoding="utf-8")
    assert sorted(re.findall(r"<loc>(.*?)</loc>", sitemap)) == sorted(PAGES)


def test_links_between_pages_work() -> None:
    for page in PAGES.values():
        for link in re.findall(r'(?:href|src)="([^":]+)"', page.read_text(encoding="utf-8")):
            name, _, anchor = link.partition("#")
            target = page if not name else SITE / ("index.html" if name == "./" else name)
            assert target.is_file(), link
            if anchor:
                assert f'id="{anchor}"' in target.read_text(encoding="utf-8"), link
