#!/usr/bin/env python3
"""Build the XDPerf documentation site with mdBook.

The site has a Japanese book built from docs/OUTLINE.md in ja/ and an English
book built from docs/OUTLINE.en.md in en/. Entries of the two outlines
correspond by position; an entry whose file exists in only one language gets
a stub page that links to the other language. The site root redirects to the
Japanese book.

The build prints the language parity of the outlines (parity.py) as a report;
a missing translation never fails the build. Outlines that differ in shape, an
entry with a file in neither language and a fatal mdBook error always fail it.
A broken relative link, anchor or image, Markdown left unrendered in a page
and an error that mdBook only logs fail it too, unless --warn-only turns them
into warnings for a local preview.

Images that a page embeds are copied into the book. Links to other files of
the repository go to GitHub. The site is written to out/site/. The builder
derives from bpf-ninja's docs/website/; see README.md next to this file.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, unquote

import parity
import sitepages
from outline import LANGS, Outline, PageEntry, check_files, fence_step, parse_outline

ROOT = Path(__file__).resolve().parents[2]
REPO_URL = "https://github.com/takehaya/xdperf"
WEBSITE_DIR = ROOT / "docs" / "website"
SITE_DIR = ROOT / "out" / "site"
WORK_DIR = ROOT / "out" / "mdbook-work"
# Also pinned, with its checksum, in Dockerfile and .github/workflows/pages.yaml.
MDBOOK_VERSION = "0.4.43"
THEME_FILES = ("custom.css", "home.css", "sidebar-fold.js", "figures.js")
VERSIONED_ASSETS = (*THEME_FILES, "toc.js", "lang-switch.js", "favicon.png")
IMAGE_EXTS = (".png", ".jpg", ".jpeg", ".svg", ".gif")
# Images from outside docs/<lang>/ of a book keep their repository path below
# this directory of the book, so that two images never share a path.
REPO_IMAGES_DIR = "repo-images"
STRINGS = {
    "ja": {
        "figure": "図",
        "enlarge": "拡大",
        "chapter_contents": "この章の構成",
        "page": "ページ",
        "summary": "概要",
        "stub": "このページの日本語版はまだありません。[英語のページ]({other})をご覧ください。",
        "see": "日本語では [{title}]({see}) で同じ内容を説明しています。",
        "not_found": "# ページが見つかりません\n\nこの URL のページはありません。目次か検索から、読みたいページを探してください。\n",
        # mdBook writes some text of its built files in English: for each file
        # of the book, pairs of that text and its replacement.
        "built_text": {"404.html": [("<title>Page not found - ", "<title>ページが見つかりません - ")], "searcher.js": [
            (
                "return count + \" search result for '\" + searchterm + \"':\";",
                "return searchterm + \" の検索結果は \" + count + \" 件です。\";",
            ),
            (
                "return \"No search results for '\" + searchterm + \"'.\";",
                "return searchterm + \" に一致するページはありません。\";",
            ),
            (
                "return count + \" search results for '\" + searchterm + \"':\";",
                "return searchterm + \" の検索結果は \" + count + \" 件です。\";",
            ),
        ]},
    },
    "en": {
        "figure": "Figure",
        "enlarge": "Enlarge",
        "chapter_contents": "In this chapter",
        "page": "Page",
        "summary": "Summary",
        "stub": "This page is not available in English yet. Read the [Japanese page]({other}).",
        "see": "Until then, [{title}]({see}) covers the same subject in English.",
        "not_found": "# Page not found\n\nThere is no page at this URL. Use the table of contents or search to find the page.\n",
        "built_text": {},
    },
}

LABEL = r'(?:[^\]`]|`+[^`]*?`+)*'
TARGET = r'[^)\s]+(?:\s+"[^"]*")?'
# A line that is a single image becomes a figure with a caption; the figure
# ends the paragraph the line is in.
IMAGE_LINE_RE = re.compile(rf'^!\[({LABEL})\]\(({TARGET})\)\s*$')
MD_LINK_RE = re.compile(rf'^(!?)\[({LABEL})\]\(({TARGET})\)$')
# An image inside a link, such as a badge: [![alt](image)](target).
LINKED_IMAGE_RE = re.compile(rf'^\[(!\[{LABEL}\]\({TARGET}\))\]\(({TARGET})\)$')
INLINE_TOKEN_RE = re.compile(
    r'(`+[^`]*?`+)'
    rf'|(\[!\[{LABEL}\]\({TARGET}\)\]\({TARGET}\))'
    rf'|(!?\[{LABEL}\]\({TARGET}\))'
    r'|(<img\b[^>]*>)'
)
IMG_SRC_RE = re.compile(r'((?<![\w-])src=)(["\'])(.*?)\2')
EXTERNAL_PREFIXES = ("http://", "https://", "mailto:", "data:", "//")


@dataclass(frozen=True)
class Source:
    """The tree a book is built from and the git ref its repository links use."""
    root: Path
    ref: str = "main"


@dataclass
class Links:
    """Where the pages of both languages are staged, for rewriting links, and
    what rewriting the pages of one book collects. One Links serves one book.

    own and other hold only pages whose file exists. A link to a page of this
    book's outline stays in the book. A link to a page of the other
    language's outline goes to that page in the other language's book, which
    is the sibling directory other_lang/. images maps the path inside the
    book of each image the pages embed to its path in the repository; staging
    fills it in. problems lists the links and images that do not resolve.
    """
    lang: str
    own: dict[str, str]
    other_lang: str = ""
    other: dict[str, str] = field(default_factory=dict)
    images: dict[str, str] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)

    def resolve(self, rel_repo: str, current_staged: str) -> str | None:
        if rel_repo in self.own:
            return posix_relpath(self.own[rel_repo], current_staged)
        if rel_repo in self.other:
            return cross_book_relpath(
                self.other_lang, html_path(self.other[rel_repo]), self.lang, current_staged
            )
        return None


def url_path(path: str) -> str:
    """Percent-encode a path for a Markdown or HTML target. Targets are
    decoded to find their files, so they must be encoded again when written."""
    return quote(path, safe="/")


def html_path(staged_path: str) -> str:
    return staged_path[:-len(".md")] + ".html"


def posix_relpath(target_staged: str, current_staged: str) -> str:
    cur_dir = posixpath.dirname(current_staged) or "."
    return posixpath.relpath(target_staged, cur_dir)


def cross_book_relpath(target_lang: str, target: str, current_lang: str, current: str) -> str:
    """Relative path from a page of one book to a page of the sibling book.
    v/ stands for the directory that holds both books."""
    cur_dir = posixpath.dirname(f"v/{current_lang}/{current}")
    return posixpath.relpath(f"v/{target_lang}/{target}", cur_dir)


def split_target(raw_target: str) -> tuple[str, str]:
    """Split a Markdown link target into the path and an optional title."""
    target = raw_target.strip()
    title_suffix = ""
    m_title = re.match(r'^(\S+)(\s+"[^"]*")$', target)
    if m_title:
        target, title_suffix = m_title.group(1), m_title.group(2)
    if target.startswith("<") and target.endswith(">"):
        target = target[1:-1]
    return target, title_suffix


def repo_path_of(target: str, orig_repo_path: str, src: Source) -> tuple[Path, str] | None:
    """The file a relative target of a page names, and its repository path,
    or None when the target leaves the repository."""
    resolved = ((src.root / orig_repo_path).parent / unquote(target)).resolve()
    try:
        return resolved, resolved.relative_to(src.root.resolve()).as_posix()
    except ValueError:
        return None


def staged_image_path(rel_repo: str, lang: str) -> str:
    """Path of an image inside the book of lang. An image under docs/<lang>/
    keeps its place relative to the pages there, which are staged without
    that prefix. Any other image goes below REPO_IMAGES_DIR with its whole
    repository path."""
    prefix = f"docs/{lang}/"
    if rel_repo.startswith(prefix):
        return rel_repo[len(prefix):]
    return f"{REPO_IMAGES_DIR}/{rel_repo}"


def stage_image(
    raw_target: str, orig_repo_path: str, current_staged: str, links: Links, src: Source
) -> str:
    """Rewrite the target of an embedded image to the copy that build_book
    places in the book, and record the image in links.images."""
    target, title_suffix = split_target(raw_target)
    if not target or target.startswith(EXTERNAL_PREFIXES):
        return raw_target
    path_part = re.split(r"[?#]", target, maxsplit=1)[0]
    found = repo_path_of(path_part, orig_repo_path, src)
    if found is None:
        # An empty target: the problem is reported here and not again by
        # the check of the built site.
        links.problems.append(f"{orig_repo_path}: image outside the repository: {raw_target!r}")
        return ""
    resolved, rel_repo = found
    if not resolved.is_file():
        links.problems.append(f"{orig_repo_path}: missing image {raw_target!r} (resolved to {rel_repo})")
        return ""
    if resolved.suffix.lower() not in IMAGE_EXTS:
        links.problems.append(f"{orig_repo_path}: embedded file is not an image: {raw_target!r}")
        return ""
    staged = staged_image_path(rel_repo, links.lang)
    previous = links.images.setdefault(staged, rel_repo)
    if previous != rel_repo:
        links.problems.append(
            f"{orig_repo_path}: image {rel_repo} and {previous} share the book path {staged}"
        )
    return url_path(posix_relpath(staged, current_staged)) + title_suffix


def rewrite_link_target(
    raw_target: str,
    orig_repo_path: str,
    current_staged: str,
    links: Links,
    src: Source,
) -> str:
    target, title_suffix = split_target(raw_target)
    if not target or target.startswith("#") or target.startswith(EXTERNAL_PREFIXES):
        return raw_target

    if "#" in target:
        path_part, frag = target.split("#", 1)
        frag_suffix = f"#{frag}"
    else:
        path_part = target
        frag_suffix = ""

    if not path_part:
        return raw_target

    found = repo_path_of(path_part, orig_repo_path, src)
    if found is None:
        # An inert target: the problem is reported here and not again by
        # the check of the built site.
        links.problems.append(f"{orig_repo_path}: link escapes repository root: {raw_target!r}")
        return f"#{title_suffix}"
    resolved, rel_repo = found

    rel_staged = links.resolve(rel_repo, current_staged)
    if rel_staged is not None:
        return f"{url_path(rel_staged)}{frag_suffix}{title_suffix}"

    if resolved.is_dir():
        readme_rel = f"{rel_repo}/README.md" if rel_repo != "." else "README.md"
        if rel_repo.startswith("docs/"):
            rel_staged = links.resolve(readme_rel, current_staged)
            if rel_staged is not None:
                return f"{url_path(rel_staged)}{frag_suffix}{title_suffix}"
        if rel_repo == ".":
            return f"{REPO_URL}{title_suffix}"
        return f"{REPO_URL}/tree/{src.ref}/{url_path(rel_repo)}{frag_suffix}{title_suffix}"

    if not resolved.is_file():
        links.problems.append(
            f"{orig_repo_path}: broken relative link target {raw_target!r} (resolved to {rel_repo})"
        )
    return f"{REPO_URL}/blob/{src.ref}/{url_path(rel_repo)}{frag_suffix}{title_suffix}"


def transform_inline_line(
    line: str, orig_repo_path: str, current_staged: str, links: Links, src: Source
) -> str:
    def md_token(token: str) -> str:
        m_link = MD_LINK_RE.match(token)
        assert m_link is not None
        bang, label, target = m_link.group(1), m_link.group(2), m_link.group(3)
        if bang == "!":
            new_target = stage_image(target, orig_repo_path, current_staged, links, src)
        else:
            new_target = rewrite_link_target(target, orig_repo_path, current_staged, links, src)
        return f"{bang}[{label}]({new_target})"

    def img_tag(tag: str) -> str:
        def repl_src(m: re.Match[str]) -> str:
            staged = stage_image(html.unescape(m.group(3)), orig_repo_path, current_staged, links, src)
            return f"{m.group(1)}{m.group(2)}{html.escape(staged, quote=True)}{m.group(2)}"

        new_tag, count = IMG_SRC_RE.subn(repl_src, tag)
        if count == 0:
            links.problems.append(f"{orig_repo_path}: <img> without a quoted src: {tag!r}")
        return new_tag

    def repl_token(match: re.Match[str]) -> str:
        code_span, linked_image, md_link, tag = match.groups()
        if code_span is not None:
            return code_span
        if tag is not None:
            return img_tag(tag)
        if linked_image is not None:
            m_linked = LINKED_IMAGE_RE.match(linked_image)
            assert m_linked is not None
            image = md_token(m_linked.group(1))
            target = rewrite_link_target(m_linked.group(2), orig_repo_path, current_staged, links, src)
            return f"[{image}]({target})"
        return md_token(md_link)

    return INLINE_TOKEN_RE.sub(repl_token, line)


def format_caption_html(caption: str) -> str:
    escaped = html.escape(caption, quote=False)
    return re.sub(r'`([^`]+)`', r'<code>\1</code>', escaped)


def render_figure_html(caption: str, rel_src: str, fig_num: int, lang: str) -> str:
    """A figure whose image opens at full size, in the viewer of figures.js
    when JavaScript runs."""
    src_attr = html.escape(rel_src, quote=True)
    alt_escaped = html.escape(caption, quote=True)
    return (
        f'<figure class="book-figure">\n'
        f'  <a class="figure-link" href="{src_attr}">'
        f'<img src="{src_attr}" alt="{alt_escaped}" loading="lazy"></a>\n'
        f'  <figcaption><span class="fig-num">{STRINGS[lang]["figure"]} {fig_num}</span>'
        f'<span>{format_caption_html(caption)}</span>'
        f'<a href="{src_attr}" class="figure-zoom"><i class="fa fa-search-plus" aria-hidden="true"></i> '
        f'{STRINGS[lang]["enlarge"]}</a></figcaption>\n'
        f'</figure>'
    )


def transform_markdown(
    md_text: str, orig_repo_path: str, current_staged: str, links: Links, src: Source
) -> str:
    """Stage one page: rewrite its links and images for the book and turn
    each image that stands alone on its line into a numbered figure."""
    out_lines: list[str] = []
    fence: str | None = None
    figures = 0

    for line in md_text.splitlines():
        opened, is_fence = fence_step(fence, line)
        if is_fence or fence is not None:
            fence = opened
            out_lines.append(line)
            continue

        m_image = IMAGE_LINE_RE.match(line)
        if m_image:
            caption = m_image.group(1)
            target, _ = split_target(m_image.group(2))
            rel_src = stage_image(target, orig_repo_path, current_staged, links, src)
            figures += 1
            # Blank lines keep the figure a block of its own: an HTML block
            # would otherwise swallow the Markdown that follows it.
            out_lines += ["", render_figure_html(caption, rel_src, figures, links.lang), ""]
            continue

        out_lines.append(transform_inline_line(line, orig_repo_path, current_staged, links, src))

    return "\n".join(out_lines) + "\n"


def version_asset_urls(book_dir: Path, images: set[str]) -> None:
    """Keep a newly deployed book from loading an older cached theme or image.

    Run after link verification so the original paths are still checked. Keep
    mdBook's highlight stylesheet URLs intact because book.js selects by suffix.
    """
    assets = [*VERSIONED_ASSETS, *images]
    versions = {
        path: hashlib.sha256((book_dir / path).read_bytes()).hexdigest()[:12]
        for path in assets
    }
    attr = re.compile(r'\b(?:href|src)="([^"?#:]+)"')
    for page in book_dir.rglob("*.html"):
        parent = page.parent.relative_to(book_dir).as_posix()

        def version(match: re.Match[str]) -> str:
            # print.html can contain paths like benchmarks/../imgs/example.png.
            path = posixpath.normpath(posixpath.join(parent, unquote(match.group(1))))
            if path not in versions:
                return match.group(0)
            return f'{match.group(0)[:-1]}?v={versions[path]}"'

        content = page.read_text(encoding="utf-8")
        page.write_text(attr.sub(version, content), encoding="utf-8")


def normalize_and_verify_built_site(site_dir: Path, languages: list[str]) -> list[str]:
    """Check the books together, so that links between the languages are
    checked too, and return the problems found. Every relative href and src
    must name a file of the site and every fragment an id of its page. The
    text of a page must not show Markdown link syntax that was left
    unrendered, and no image may load from a GitHub page. A fragment that
    matches an id once runs of hyphens are collapsed is rewritten in place to
    that id, since GitHub and mdBook derive some ids differently.
    """
    html_files = sorted(f for lang in languages for f in (site_dir / lang).rglob("*.html"))
    assert html_files, f"No HTML files generated in {site_dir}"

    def in_book(rel_html: str) -> str:
        return rel_html.split("/", 1)[1]

    ids_by_page: dict[str, set[str]] = {}
    collapsed_id_map: dict[str, dict[str, str]] = {}
    errors: list[str] = []

    for html_file in html_files:
        rel_html = html_file.relative_to(site_dir).as_posix()
        if in_book(rel_html) == "print.html":
            continue
        content = html_file.read_text(encoding="utf-8")
        page_ids = set(re.findall(r'\bid="([^"]+)"', content))
        ids_by_page[rel_html] = page_ids
        cmap: dict[str, str] = {}
        for pid in page_ids:
            cmap.setdefault(re.sub(r'-+', '-', pid), pid)
        collapsed_id_map[rel_html] = cmap

    ref_re = re.compile(r'(?<![\w-])(href|src)=(["\'])(.*?)\2')
    for html_file in html_files:
        rel_html = html_file.relative_to(site_dir).as_posix()
        # index.html is mdBook's copy of the front page, intro.html.
        if in_book(rel_html) in ("print.html", "404.html", "index.html"):
            continue
        content = html_file.read_text(encoding="utf-8")
        changed = False
        errors += leftover_markdown(rel_html, content)

        def check_and_fix(match: re.Match[str]) -> str:
            nonlocal changed
            attr, quote_char, ref = match.group(1), match.group(2), html.unescape(match.group(3))
            if ref.startswith((*EXTERNAL_PREFIXES, "javascript:")):
                return match.group(0)

            if "#" in ref:
                page_part, raw_frag = ref.split("#", 1)
            else:
                page_part, raw_frag = ref, ""
            page_part = page_part.split("?", 1)[0]

            if not page_part:
                target_rel = rel_html
            else:
                if page_part.startswith("/"):
                    return match.group(0)
                cur_dir = posixpath.dirname(rel_html)
                joined = posixpath.normpath(posixpath.join(cur_dir, unquote(page_part)))
                if not (site_dir / joined).is_file():
                    errors.append(f"{rel_html}: broken internal {attr} {ref!r}")
                    return match.group(0)
                if not joined.endswith(".html"):
                    return match.group(0)
                target_rel = joined

            if not raw_frag or attr != "href":
                return match.group(0)

            frag = unquote(raw_frag)
            if frag in ids_by_page.get(target_rel, set()):
                return match.group(0)

            mapped = collapsed_id_map.get(target_rel, {}).get(re.sub(r'-+', '-', frag))
            if mapped:
                changed = True
                encoded = quote(mapped, safe="-_.:")
                new_ref = f"{page_part}#{encoded}" if page_part else f"#{encoded}"
                return f'href={quote_char}{html.escape(new_ref, quote=True)}{quote_char}'

            errors.append(f"{rel_html}: broken anchor {ref!r} (target={target_rel}, fragment={frag!r})")
            return match.group(0)

        new_content = ref_re.sub(check_and_fix, content)
        if changed:
            html_file.write_text(new_content, encoding="utf-8")

    return errors


def leftover_markdown(rel_html: str, content: str) -> list[str]:
    """Problems in the page text that the rewriting of links and images did
    not catch: Markdown link or image syntax that mdBook printed as text, and
    images that load from a GitHub page, which is HTML and never an image."""
    problems = [
        f"{rel_html}: image from a GitHub page: {m.group(0)!r}"
        for m in re.finditer(r'<img\b[^>]*?src=["\']https://github\.com/[^"\']*/blob/[^"\']*["\']', content)
    ]
    m_main = re.search(r'<main>(.*)</main>', content, re.S)
    if m_main:
        body = re.sub(r'<(pre|code|script|style)\b.*?</\1>', '', m_main.group(1), flags=re.S)
        text = html.unescape(re.sub(r'<[^>]+>', '', body))
        for m in re.finditer(r'!?\[[^\]\n]*\]\([^)\n]*\)?', text):
            problems.append(f"{rel_html}: Markdown left in the page text: {m.group(0)!r}")
    return problems


def stub_markdown(
    page: PageEntry, counterpart: PageEntry, outline: Outline, other_lang: str
) -> str:
    """Page for an entry whose file does not exist in this language: the
    title, a sentence saying so, and links to the other language's page and
    to the page named by `see:`."""
    strings = STRINGS[outline.lang]
    other = cross_book_relpath(
        other_lang, html_path(counterpart.staged_path), outline.lang, page.staged_path
    )
    lines = [f"# {page.title}", "", strings["stub"].format(other=other)]
    if page.see:
        see = next(p for p in outline.pages() if p.repo_path == page.see)
        lines.append(strings["see"].format(
            title=see.title, see=posix_relpath(see.staged_path, page.staged_path)
        ))
    return "\n".join(lines) + "\n"


JA_LABEL_RE = re.compile(r"^\s+'([^']+)': '[^']+',$", re.M)


def localize_built_text(book_dir: Path, built_text: dict[str, list[tuple[str, str]]], links: Links) -> None:
    """Replace English text that mdBook writes into the built files of a book.
    Text that is missing, say after an mdBook upgrade, is reported as a
    problem, and so is an English label of lang-switch.js that no longer
    appears in the page or book.js it is meant to replace."""
    for name, replacements in built_text.items():
        path = book_dir / name
        text = path.read_text(encoding="utf-8")
        for old, new in replacements:
            if old not in text:
                links.problems.append(f"{links.lang}: {name} has no text {old!r}")
                continue
            text = text.replace(old, new)
        path.write_text(text, encoding="utf-8")
    if links.lang != "ja":
        return
    # The first page has no previous chapter, so look at every page.
    built = "".join(p.read_text(encoding="utf-8") for p in sorted(book_dir.rglob("*.html")))
    built += (book_dir / "book.js").read_text(encoding="utf-8")
    for label in JA_LABEL_RE.findall((WEBSITE_DIR / "lang-switch.js").read_text(encoding="utf-8")):
        if label not in built:
            links.problems.append(f"{links.lang}: mdBook no longer writes the label {label!r} that lang-switch.js translates")


def build_book(
    src: Source,
    outline: Outline,
    other: Outline,
    book_dir: Path,
    work_dir: Path,
    site_url: str,
    lang_switch_config: dict,
) -> Links:
    """Build the book of one language from src into book_dir.

    other is the outline of the other language: its pages receive links that
    leave this book, and its existing pages are where this book's stubs
    point. Returns the links of the book, with the images it copied and the
    problems found while staging its pages and building the book.
    """
    lang = outline.lang
    strings = STRINGS[lang]
    all_pages = outline.pages()
    # A link to an entry whose file does not exist is broken on GitHub, even
    # though the book has a stub for it, so neither map holds such entries.
    links = Links(
        lang,
        {page.repo_path: page.staged_path for page in all_pages if page.exists},
        other.lang,
        {page.repo_path: page.staged_path for page in other.pages() if page.exists},
    )
    counterparts = {page.repo_path: theirs for page, theirs in zip(all_pages, other.pages())}

    src_dir = work_dir / "src"
    if work_dir.exists():
        shutil.rmtree(work_dir)
    if book_dir.exists():
        shutil.rmtree(book_dir)
    src_dir.mkdir(parents=True)

    # Stage transformed Markdown files, and stubs for missing ones
    for page in all_pages:
        if page.exists:
            rendered = transform_markdown(
                (src.root / page.repo_path).read_text(encoding="utf-8"),
                page.repo_path,
                page.staged_path,
                links,
                src,
            )
        else:
            rendered = stub_markdown(page, counterparts[page.repo_path], outline, links.other_lang)
        dest = src_dir / page.staged_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(rendered, encoding="utf-8")

    # mdBook copies every other file of src/ into the book.
    for staged, rel_repo in sorted(links.images.items()):
        dest = src_dir / staged
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src.root / rel_repo, dest)

    # Generate chapter overview landing pages
    for ch in outline.chapters():
        ch_lines = [
            f"# {ch.title}",
            "",
            f"## {strings['chapter_contents']}",
            "",
            f"| {strings['page']} | {strings['summary']} |",
            "|---|---|",
        ]
        for page in ch.pages:
            rel_link = posix_relpath(page.staged_path, ch.staged_path)
            ch_lines.append(f"| [{page.title}]({rel_link}) | {page.summary} |")
        ch_lines.append("")
        dest = src_dir / ch.staged_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text("\n".join(ch_lines), encoding="utf-8")

    # Theme: custom CSS and scripts, the favicon, and the language switch
    # with this book's settings. With only favicon.png in theme/, mdBook
    # leaves out its own favicon.svg.
    for asset in THEME_FILES:
        shutil.copy2(WEBSITE_DIR / asset, work_dir / asset)
    (work_dir / "theme").mkdir()
    shutil.copy2(WEBSITE_DIR / "favicon.png", work_dir / "theme" / "favicon.png")
    (work_dir / "lang-switch.js").write_text(
        f"const docsBook = {json.dumps(lang_switch_config, ensure_ascii=False)};\n"
        + (WEBSITE_DIR / "lang-switch.js").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    # Write SUMMARY.md. Each part is a draft chapter (it has no page of its
    # own) so that mdBook renders a fold toggle for it; `# Part` headings
    # cannot be folded.
    intro = outline.intro
    summary_lines = [
        "# Summary",
        "",
        f"[{intro.title}]({intro.staged_path})",
        "",
    ]
    for part in outline.parts:
        summary_lines.append(f"- [{part.title}]()")
        for page in part.pages:
            summary_lines.append(f"  - [{page.title}]({page.staged_path})")
        for ch in part.chapters:
            summary_lines.append(f"  - [{ch.title}]({ch.staged_path})")
            for page in ch.pages:
                summary_lines.append(f"    - [{page.title}]({page.staged_path})")
    summary_lines.append("")
    (src_dir / "SUMMARY.md").write_text("\n".join(summary_lines), encoding="utf-8")
    # mdBook renders src/404.md as the 404 page; its own text is English.
    (src_dir / "404.md").write_text(strings["not_found"], encoding="utf-8")

    book_toml = f'''[book]
title = "{outline.title}"
authors = ["Takeru Hayasaka"]
language = "{lang}"
src = "src"

[build]
build-dir = "{book_dir}"
create-missing = false

[output.html]
no-section-label = true
site-url = "{site_url}"
git-repository-url = "{REPO_URL}"
additional-css = ["custom.css", "home.css"]
additional-js = ["lang-switch.js", "sidebar-fold.js", "figures.js"]
default-theme = "light"
preferred-dark-theme = "navy"

[output.html.fold]
enable = true
level = 1

[output.html.search]
enable = true
limit-results = 30
'''
    (work_dir / "book.toml").write_text(book_toml, encoding="utf-8")

    result = subprocess.run(
        ["mdbook", "build", str(work_dir)], stderr=subprocess.PIPE, text=True, check=False
    )
    sys.stderr.write(result.stderr)
    if result.returncode != 0:
        raise subprocess.CalledProcessError(result.returncode, result.args)
    localize_built_text(book_dir, strings["built_text"], links)
    # mdBook only logs some errors, such as a failed {{#include}}.
    links.problems += [
        f"{lang}: mdBook: {line.strip()}" for line in result.stderr.splitlines() if "[ERROR]" in line
    ]

    stubs = sum(not page.exists for page in all_pages)
    print(
        f"mdBook build complete: {len(all_pages) - stubs} pages, {stubs} stubs, "
        f"{len(links.images)} images -> {os.path.relpath(book_dir, ROOT)}/"
    )
    return links


def build_site(src: Source, site_dir: Path, work_dir: Path, site_url: str) -> list[str]:
    """Build every language into site_dir/<lang>/, with the root page.
    site_url is the URL path of site_dir. Returns the broken links, anchors
    and images found; a problem that leaves no site to deploy raises."""
    outlines = {lang: parse_outline(src.root, lang) for lang in LANGS}
    parity.run(src.root)
    check_files(outlines)

    page_map = sitepages.page_map(outlines)
    if site_dir.exists():
        shutil.rmtree(site_dir)
    images: dict[str, set[str]] = {}
    problems: list[str] = []
    for lang, outline in outlines.items():
        other = next(o for o in outlines.values() if o is not outline)
        config = {
            "lang": lang,
            "languages": list(outlines),
            "pages": sitepages.switch_targets(page_map, lang),
        }
        links = build_book(
            src, outline, other, site_dir / lang, work_dir / lang, f"{site_url}{lang}/", config,
        )
        images[lang] = set(links.images)
        problems += links.problems
    problems += normalize_and_verify_built_site(site_dir, list(outlines))
    for lang, staged in images.items():
        version_asset_urls(site_dir / lang, staged)
    sitepages.write_root_page(site_dir, list(outlines))
    # GitHub Pages serves the root 404.html for every missing path: the
    # English one, which sends a missing Japanese path to the Japanese one.
    english_404 = (site_dir / "en" / "404.html").read_text(encoding="utf-8")
    to_japanese = (
        "<script>if (/\\/ja\\//.test(location.pathname)) "
        "location.replace(new URL('../ja/404.html', document.baseURI).href);</script>\n"
    )
    (site_dir / "404.html").write_text(english_404.replace("</head>", to_japanese + "</head>", 1), encoding="utf-8")
    (site_dir / "robots.txt").write_text("User-agent: *\nAllow: /\n", encoding="utf-8")
    (site_dir / ".nojekyll").write_text("", encoding="utf-8")
    return problems


def report_problems(problems: list[str], strict: bool) -> None:
    """Print the problems of a finished build; with strict, fail."""
    if not problems:
        return
    kind = "error" if strict else "warning"
    for problem in problems:
        print(f"::{kind}::{problem}", flush=True)
    if strict:
        sys.exit(f"{len(problems)} problems with links, images or mdBook (use --warn-only to preview anyway)")


def check_mdbook_version() -> None:
    """Fail unless the mdbook on PATH is MDBOOK_VERSION: the theme and the
    checks of the built site depend on the files mdBook writes."""
    try:
        found = subprocess.run(
            ["mdbook", "--version"], capture_output=True, text=True, check=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError) as exc:
        sys.exit(f"mdbook {MDBOOK_VERSION} is required: {exc}")
    if found.split()[-1].lstrip("v") != MDBOOK_VERSION:
        sys.exit(f"mdbook {MDBOOK_VERSION} is required, found {found!r}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--warn-only",
        action="store_true",
        help="print broken links, anchors and images as warnings instead of failing",
    )
    args = parser.parse_args()

    check_mdbook_version()
    site_url = os.environ.get("MDBOOK_SITE_URL", "/")
    if not site_url.endswith("/"):
        site_url += "/"
    try:
        problems = build_site(Source(ROOT), SITE_DIR, WORK_DIR, site_url)
    except (ValueError, FileNotFoundError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
    report_problems(problems, strict=not args.warn_only)
    print(f"Site: {os.path.relpath(SITE_DIR, ROOT)}/ (site URL {site_url})")


if __name__ == "__main__":
    main()
