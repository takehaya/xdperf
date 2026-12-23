"""Read the documentation outlines (docs/OUTLINE.md and docs/OUTLINE.en.md).

The Japanese outline and the English outline have the same shape. Entries
correspond by position: the n-th page of one outline is the n-th page of the
other, and both must derive the same path inside their books. An entry may
name a file that does not exist yet when the entry at the same position of the
other outline exists; the build then writes a stub page.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

LANGS = ("ja", "en")
OUTLINE_FILES = {"ja": "docs/OUTLINE.md", "en": "docs/OUTLINE.en.md"}
DEFAULT_TITLES = {"ja": "xdperf ドキュメント", "en": "xdperf documentation"}
# "# xdperf ドキュメント構成" names the book "xdperf ドキュメント".
TITLE_SUFFIX_RE = {"ja": re.compile(r"構成$"), "en": re.compile(r"\s+outline$", re.I)}
# An entry is "- [title](path) | summary", optionally followed by
# "| see: path" naming another page of the same outline that covers the
# subject until this page exists.
ITEM_RE = re.compile(r'^-\s+\[([^\]]+)\]\(([^)]+)\)(?:\s*\|\s*(.*))?$')
# Keep a chapter's published URL when it moves to another part or position.
CHAPTER_RE = re.compile(r'^###\s+(.+?)(?:\s+<!-- page: (part[0-9]+-ch[0-9]+) -->)?$')
SEE_RE = re.compile(r'^(.*?)\s*\|\s*see:\s*(\S+)$')
FENCE_RE = re.compile(r'^\s*(`{3,}|~{3,})')


def fence_step(fence: str | None, line: str) -> tuple[str | None, bool]:
    """Follow fenced code blocks line by line. fence is the marker of the
    open block, or None outside one. Returns the marker open after line and
    whether line opens or closes a block. As in CommonMark, a block closes
    only on a line of the same character, at least as long as the opening
    marker and with nothing after it."""
    m_fence = FENCE_RE.match(line)
    if fence is None:
        return (m_fence.group(1), True) if m_fence else (None, False)
    if m_fence:
        marker = m_fence.group(1)
        if marker[0] == fence[0] and len(marker) >= len(fence) and not line.strip()[len(marker):]:
            return None, True
    return fence, False


@dataclass
class PageEntry:
    title: str
    repo_path: str
    summary: str
    staged_path: str
    exists: bool = True
    see: str = ""


@dataclass
class ChapterGroup:
    title: str
    staged_path: str
    pages: list[PageEntry] = field(default_factory=list)


@dataclass
class PartEntry:
    number: int
    title: str
    chapters: list[ChapterGroup] = field(default_factory=list)
    pages: list[PageEntry] = field(default_factory=list)


@dataclass
class Outline:
    lang: str
    title: str
    intro: PageEntry
    parts: list[PartEntry]

    def pages(self) -> list[PageEntry]:
        """Every page in reading order: the intro, then each part's pages
        followed by its chapters' pages."""
        result = [self.intro]
        for part in self.parts:
            result.extend(part.pages)
            for ch in part.chapters:
                result.extend(ch.pages)
        return result

    def chapters(self) -> list[ChapterGroup]:
        return [ch for part in self.parts for ch in part.chapters]

    def shape(self) -> list[tuple[int, int, list[int]]]:
        return [
            (part.number, len(part.pages), [len(ch.pages) for ch in part.chapters])
            for part in self.parts
        ]


def derive_staged_path(repo_path: str) -> str:
    """Path of a page inside its book, from the path of its source file."""
    p = Path(repo_path)
    parts = p.parts

    if len(parts) >= 3 and parts[0] == "docs" and parts[1] in LANGS:
        rel = Path(*parts[2:])
        if rel.name == "README.md":
            return (rel.parent / "overview.md").as_posix()
        return rel.as_posix()
    # A page kept at the top of docs/, such as the English docs/cli.md.
    if len(parts) == 2 and parts[0] == "docs" and parts[1] != "README.md":
        return parts[1]

    clean = p.with_suffix(".md").as_posix()
    if clean.endswith("/README.md") or clean == "README.md":
        clean = clean[:-len("README.md")] + "overview.md"
    return clean


def parse_outline(src_root: Path, lang: str) -> Outline:
    """Parse one outline. Missing files are recorded, not rejected: see
    check_files for the rules that apply to them."""
    name = OUTLINE_FILES[lang]
    return parse_text((src_root / name).read_text(encoding="utf-8"), lang,
                      lambda path: (src_root / path).is_file())


def parse_text(text: str, lang: str, exists: Callable[[str], bool]) -> Outline:
    """Read a book outline from its text; exists tells whether a repository
    path names a file."""
    name = OUTLINE_FILES[lang]
    lines = text.splitlines()
    book_title = DEFAULT_TITLES[lang]
    if lines and lines[0].startswith("# "):
        raw_title = lines[0][2:].strip()
        book_title = TITLE_SUFFIX_RE[lang].sub("", raw_title).strip() or book_title

    intro: PageEntry | None = None
    parts: list[PartEntry] = []
    current_part: PartEntry | None = None
    current_chapter: ChapterGroup | None = None
    chapter_counter = 0

    def entry(title: str, repo_path: str, rest: str, part_num: int) -> PageEntry:
        summary, see = rest.strip(), ""
        m_see = SEE_RE.match(summary)
        if m_see:
            summary, see = m_see.group(1).strip(), m_see.group(2)
        return PageEntry(
            title=title.strip(),
            repo_path=repo_path.strip(),
            summary=summary,
            # The front page is intro.html in every book.
            staged_path="intro.md" if part_num == 0 else derive_staged_path(repo_path.strip()),
            exists=exists(repo_path.strip()),
            see=see,
        )

    for line in lines[1:]:
        stripped = line.strip()
        if not stripped:
            continue

        if current_part is None and intro is None:
            m_intro = re.match(r'^\[([^\]]+)\]\(([^)]+)\)$', stripped)
            if m_intro:
                intro = entry(m_intro.group(1), m_intro.group(2), "", 0)
                continue

        m_part = re.match(r'^##\s+Part\s+(\d+):\s+(.+)$', stripped)
        if m_part:
            current_part = PartEntry(
                number=int(m_part.group(1)),
                title=f"Part {m_part.group(1)}: {m_part.group(2).strip()}",
            )
            parts.append(current_part)
            current_chapter = None
            chapter_counter = 0
            continue

        m_ch = CHAPTER_RE.match(stripped)
        if m_ch and current_part is not None:
            chapter_counter += 1
            current_chapter = ChapterGroup(
                title=m_ch.group(1).strip(),
                staged_path=(m_ch.group(2) or f"part{current_part.number}-ch{chapter_counter}") + ".md",
            )
            current_part.chapters.append(current_chapter)
            continue

        m_item = ITEM_RE.match(stripped)
        if m_item and current_part is not None:
            page = entry(m_item.group(1), m_item.group(2), m_item.group(3) or "", current_part.number)
            if current_chapter is not None:
                current_chapter.pages.append(page)
            else:
                current_part.pages.append(page)
            continue

    if intro is None:
        raise ValueError(f"{name} missing intro entry [title](path)")
    if not parts:
        raise ValueError(f"{name} has no Part sections")

    outline = Outline(lang, book_title, intro, parts)
    seen_repo: set[str] = set()
    seen_staged: set[str] = set()
    for chapter in outline.chapters():
        if chapter.staged_path in seen_staged:
            raise ValueError(f"Duplicate chapter path in {name}: {chapter.staged_path}")
        seen_staged.add(chapter.staged_path)
    for page in outline.pages():
        if page.repo_path in seen_repo:
            raise ValueError(f"Duplicate repo path in {name}: {page.repo_path}")
        if page.staged_path in seen_staged:
            raise ValueError(f"Duplicate staged path derived in {name}: {page.staged_path} ({page.repo_path})")
        seen_repo.add(page.repo_path)
        seen_staged.add(page.staged_path)
        if page.see and page.see not in {p.repo_path for p in outline.pages()}:
            raise ValueError(f"{name}: {page.repo_path}: see: {page.see} is not a page of this outline")
    return outline


def check_shape(ja: Outline, en: Outline) -> None:
    """Fail unless both outlines have the same parts, chapters and number of
    entries in the same order, and entries at the same position derive the
    same path inside their books. The second rule catches two entries listed
    in a different order in one outline."""
    if ja.shape() != en.shape():
        lines = ["docs/OUTLINE.md and docs/OUTLINE.en.md differ in shape:"]
        for lang, outline in (("ja", ja), ("en", en)):
            for number, pages, chapters in outline.shape():
                lines.append(f"  {lang}: Part {number}: {pages} pages, chapters {chapters}")
        raise ValueError("\n".join(lines))
    pairs = [*zip(ja.pages(), en.pages()), *zip(ja.chapters(), en.chapters())]
    mismatched = [
        f"  {a.staged_path} ({getattr(a, 'repo_path', a.title)}) <-> "
        f"{b.staged_path} ({getattr(b, 'repo_path', b.title)})"
        for a, b in pairs if a.staged_path != b.staged_path
    ]
    if mismatched:
        raise ValueError(
            "docs/OUTLINE.md and docs/OUTLINE.en.md pair entries with different book paths:\n"
            + "\n".join(mismatched)
        )


def check_files(outlines: dict[str, Outline]) -> None:
    """A missing file is allowed only when the other language has the page."""
    columns = list(zip(*(o.pages() for o in outlines.values())))
    for row in columns:
        if not any(page.exists for page in row):
            missing = ", ".join(page.repo_path for page in row)
            raise FileNotFoundError(f"outline references missing file: {missing}")
