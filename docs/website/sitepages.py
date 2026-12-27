"""Pages outside the books: the map of corresponding pages, used by the
language switch, and the root page of the site, which opens the book in
the reader's language."""
from __future__ import annotations

import json
from pathlib import Path

from outline import Outline

LANG_NAMES = {"ja": "日本語", "en": "English"}


def page_map(outlines: dict[str, Outline]) -> list[dict[str, str]]:
    """Corresponding pages, as paths inside each language's book, paired by
    position in the outlines: every page, every chapter page and the print
    page."""
    rows = [
        {lang: page.staged_path[:-3] + ".html" for lang, page in zip(outlines, pages)}
        for pages in zip(*(o.pages() for o in outlines.values()))
    ]
    for chapters in zip(*(o.chapters() for o in outlines.values())):
        rows.append({lang: ch.staged_path[:-3] + ".html" for lang, ch in zip(outlines, chapters)})
    rows.append({lang: "print.html" for lang in outlines})
    return rows


def switch_targets(rows: list[dict[str, str]], lang: str) -> dict[str, str]:
    """For the language switch of one book: its page paths mapped to the
    paths of the same pages in the other language's book."""
    other = next(other for other in rows[0] if other != lang)
    return {row[lang]: row[other] for row in rows}


def write_root_page(site_dir: Path, languages: list[str]) -> None:
    (site_dir / "index.html").write_text(root_page(languages), encoding="utf-8")


def root_page(languages: list[str]) -> str:
    """Open the book in the browser's preferred language at a
    language-neutral URL, English when no book matches or without
    JavaScript."""
    languages = sorted(languages, key=lambda lang: lang != "en")
    target = f"{languages[0]}/"
    choose = (
        f"const books = {json.dumps(languages)};\n"
        "const preferred = (navigator.languages || [navigator.language || ''])\n"
        "  .map(tag => tag.toLowerCase().split('-')[0]).find(lang => books.includes(lang));\n"
        f"location.replace((preferred || {json.dumps(languages[0])}) + '/' + location.search + location.hash);"
    )
    links = " / ".join(
        f'<a href="{lang}/" hreflang="{lang}" lang="{lang}">{LANG_NAMES[lang]}</a>'
        for lang in languages
    )
    alternates = "".join(
        f'<link rel="alternate" hreflang="{lang}" href="{lang}/">\n' for lang in languages
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>XDPerf documentation</title>
{alternates}<script>
{choose}
</script>
<noscript><meta http-equiv="refresh" content="0; url={target}"></noscript>
</head>
<body>
<p>XDPerf documentation: {links}</p>
</body>
</html>
"""
