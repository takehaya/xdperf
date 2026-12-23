#!/usr/bin/env python3
"""Compare the Japanese and English documentation page by page.

Fails when docs/OUTLINE.md and docs/OUTLINE.en.md differ in shape or when an
entry has a file in neither language. Otherwise prints a report: pages that
exist in only one language, and for pages that exist in both, differences in
the number of headings per level and in the fenced code blocks (compared in
order). Code blocks must be the same line for line, except that a line with
Japanese text in it may differ after its code: the comment or note on such a
line is translated, the code before it is not. An English code block that
still has Japanese text is reported too. The report never fails the build:
most pages are written in Japanese first and translated later.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from outline import Outline, check_files, check_shape, has_outline, parse_outline

FENCE_RE = re.compile(r'^\s*(`{3,}|~{3,})')
HEADING_RE = re.compile(r'^(#{1,6})\s')
JAPANESE_RE = re.compile(r'[\u3000-\u30ff\u3400-\u9fff\uff00-\uffef]')
# Where the comment or note of a code-block line starts.
NOTE_RE = re.compile(r'(?:^|(?<=\s))(?:#|//)|/\*|\(\*|←')
GAP_RE = re.compile(r'\S\s{2,}(?=\S)')


def scan(text: str) -> tuple[dict[int, int], list[str]]:
    """Count ATX headings per level and collect fenced code blocks (the
    opening line, the body and the closing line) outside of fences."""
    headings: dict[int, int] = {}
    blocks: list[str] = []
    fence: str | None = None
    current: list[str] = []
    for line in text.splitlines(keepends=True):
        m_fence = FENCE_RE.match(line)
        if fence is None:
            if m_fence:
                fence = m_fence.group(1)
                current = [line]
                continue
            m_head = HEADING_RE.match(line)
            if m_head:
                level = len(m_head.group(1))
                headings[level] = headings.get(level, 0) + 1
            continue
        current.append(line)
        if m_fence and m_fence.group(1)[0] == fence[0] and len(m_fence.group(1)) >= len(fence) \
                and not line.strip()[len(m_fence.group(1)):]:
            blocks.append("".join(current))
            fence = None
    if fence is not None:
        blocks.append("".join(current))
    return headings, blocks


def code_of(line: str) -> str:
    """The code of a line that has Japanese text: what stands before its
    comment mark, or else before the last wide gap ahead of the Japanese
    text. Whitespace runs are collapsed."""
    head = line[:JAPANESE_RE.search(line).start()]
    mark = NOTE_RE.search(head)
    if mark:
        head = head[:mark.start()]
    else:
        gaps = list(GAP_RE.finditer(head))
        head = head[:gaps[-1].start() + 1] if gaps else ""
    return " ".join(head.split())


def same_block(ja: str, en: str) -> bool:
    """True when two code blocks agree line for line, allowing the comment
    or note of a line with Japanese text to be translated."""
    ja_lines, en_lines = ja.splitlines(), en.splitlines()
    if len(ja_lines) != len(en_lines):
        return False
    for a, b in zip(ja_lines, en_lines):
        if a == b:
            continue
        if not JAPANESE_RE.search(a) or not " ".join(b.split()).startswith(code_of(a)):
            return False
    return True


def compare(src_root: Path, ja: Outline, en: Outline) -> list[str]:
    """Return the report lines; an empty list means no differences."""
    only: list[str] = []
    diffs: list[str] = []
    for jp, ep in zip(ja.pages(), en.pages()):
        if not (jp.exists and ep.exists):
            have, lack = ("ja", "en") if jp.exists else ("en", "ja")
            page = jp if jp.exists else ep
            only.append(f"  {have} only: {page.repo_path} (no {lack} page)")
            continue
        if jp.repo_path == ep.repo_path:
            continue
        jh, jb = scan((src_root / jp.repo_path).read_text(encoding="utf-8"))
        eh, eb = scan((src_root / ep.repo_path).read_text(encoding="utf-8"))
        notes: list[str] = []
        for level in sorted(set(jh) | set(eh)):
            if jh.get(level, 0) != eh.get(level, 0):
                notes.append(f"h{level}: ja {jh.get(level, 0)}, en {eh.get(level, 0)}")
        differing = [str(i + 1) for i, (a, b) in enumerate(zip(jb, eb)) if not same_block(a, b)]
        if len(jb) != len(eb) or differing:
            note = f"code blocks: ja {len(jb)}, en {len(eb)}"
            if differing:
                shown = ", ".join(differing[:10]) + (", ..." if len(differing) > 10 else "")
                note += f"; differing in order: #{shown}"
            notes.append(note)
        untranslated = [str(i + 1) for i, b in enumerate(eb) if JAPANESE_RE.search(b)]
        if untranslated:
            shown = ", ".join(untranslated[:10]) + (", ..." if len(untranslated) > 10 else "")
            notes.append(f"Japanese text in en code blocks: #{shown}")
        if notes:
            diffs.append(f"  {jp.repo_path} <-> {ep.repo_path}")
            diffs.extend(f"    {n}" for n in notes)
    report: list[str] = []
    if only:
        report += [f"Pages in one language only ({len(only)}):"] + only
    if diffs:
        report += ["Pages in both languages that differ in structure:"] + diffs
    return report


def run(src_root: Path) -> None:
    """Check the outlines of src_root and print the report. Raises on a shape
    mismatch or an entry without a file in either language."""
    if not has_outline(src_root, "en"):
        return
    ja = parse_outline(src_root, "ja")
    en = parse_outline(src_root, "en")
    check_shape(ja, en)
    check_files({"ja": ja, "en": en})
    report = compare(src_root, ja, en)
    print("\n".join(["Language parity:"] + (report or ["  no differences"])), flush=True)


def main() -> None:
    argparse.ArgumentParser(description=__doc__.splitlines()[0]).parse_args()
    try:
        run(Path(__file__).resolve().parents[2])
    except (ValueError, FileNotFoundError) as exc:
        sys.exit(str(exc))


if __name__ == "__main__":
    main()
