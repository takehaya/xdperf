#!/usr/bin/env python3
"""Unit tests for the documentation site builder in docs/website/."""
from __future__ import annotations

import contextlib
import io
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WEBSITE_DIR = ROOT / "docs" / "website"
if str(WEBSITE_DIR) not in sys.path:
    sys.path.insert(0, str(WEBSITE_DIR))

import build  # noqa: E402
import outline  # noqa: E402
import parity  # noqa: E402
import sitepages  # noqa: E402

PNG = b"\x89PNG\r\n\x1a\n"
BLOB = f"{build.REPO_URL}/blob/main"
HAS_MDBOOK = shutil.which("mdbook") is not None


def write(root: Path, rel: str, text: str | bytes) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text, encoding="utf-8")


def quietly(func, *args):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return func(*args)


def temp_dir(case: unittest.TestCase) -> Path:
    tmp = tempfile.TemporaryDirectory()
    case.addCleanup(tmp.cleanup)
    return Path(tmp.name)


class TestImages(unittest.TestCase):
    def setUp(self) -> None:
        # The repository is a subdirectory, so that a file can exist outside it.
        self.root = temp_dir(self) / "repo"
        self.src = build.Source(self.root)
        write(self.root, "docs/ja/imgs/chart.png", PNG)
        write(self.root, "docs/ja/benchmarks/run/plot.svg", "<svg/>")
        write(self.root, "docs/imgs/logo.png", PNG)
        write(self.root, "docs/ja/benchmarks/run/summary.csv", "a,b\n")

    def stage(self, text: str, repo_path: str, staged: str, lang: str = "ja"):
        links = build.Links(lang=lang, own={})
        return build.transform_markdown(text, repo_path, staged, links, self.src), links

    def test_lone_image_becomes_a_figure_next_to_the_page(self) -> None:
        rendered, links = self.stage(
            "Text\n![A & `B`](../imgs/chart.png)\nMore text\n",
            "docs/ja/benchmarks/report.md", "benchmarks/report.md",
        )
        self.assertEqual(links.images, {"imgs/chart.png": "docs/ja/imgs/chart.png"})
        self.assertIn('<figure class="book-figure">', rendered)
        self.assertIn('href="../imgs/chart.png"', rendered)
        self.assertIn('src="../imgs/chart.png"', rendered)
        self.assertIn('alt="A &amp; `B`"', rendered)
        self.assertIn("A &amp; <code>B</code>", rendered)
        self.assertIn("拡大", rendered)
        # The figure is a block of its own, so the text after it stays Markdown.
        self.assertIn("</figure>\n\nMore text", rendered)
        self.assertEqual(links.problems, [])

    def test_image_of_the_other_language_keeps_its_repository_path(self) -> None:
        rendered, links = self.stage(
            "![chart](../../ja/imgs/chart.png)\n",
            "docs/en/benchmarks/report.md", "benchmarks/report.md", lang="en",
        )
        self.assertEqual(links.images, {"repo-images/docs/ja/imgs/chart.png": "docs/ja/imgs/chart.png"})
        self.assertIn('src="../repo-images/docs/ja/imgs/chart.png"', rendered)
        self.assertIn("Enlarge", rendered)

    def test_inline_and_html_images_are_copied_too(self) -> None:
        text = (
            'See ![plot](plot.svg "Plot") inline.\n'
            '<img src="../../../imgs/logo.png" width="240" alt="">\n'
            "<img alt='' src='plot.svg'>\n"
        )
        rendered, links = self.stage(text, "docs/ja/benchmarks/run/README.md", "benchmarks/run/overview.md")
        self.assertIn('![plot](plot.svg "Plot")', rendered)
        self.assertIn('<img src="../../repo-images/docs/imgs/logo.png" width="240" alt="">', rendered)
        self.assertIn("<img alt='' src='plot.svg'>", rendered)
        self.assertEqual(links.images, {
            "benchmarks/run/plot.svg": "docs/ja/benchmarks/run/plot.svg",
            "repo-images/docs/imgs/logo.png": "docs/imgs/logo.png",
        })
        self.assertEqual(links.problems, [])

    def test_img_without_a_quoted_src_is_a_problem(self) -> None:
        rendered, links = self.stage('<img data-src="imgs/chart.png" src=imgs/chart.png>\n', "docs/ja/page.md", "page.md")
        self.assertIn('data-src="imgs/chart.png"', rendered)
        self.assertEqual(links.images, {})
        self.assertEqual(len(links.problems), 1)
        self.assertIn("<img> without a quoted src", links.problems[0])

    def test_linked_image_keeps_its_image(self) -> None:
        rendered, links = self.stage("[![badge](imgs/chart.png)](imgs/chart.png)\n", "docs/ja/page.md", "page.md")
        self.assertEqual(rendered, f"[![badge](imgs/chart.png)]({BLOB}/docs/ja/imgs/chart.png)\n")
        self.assertEqual(links.images, {"imgs/chart.png": "docs/ja/imgs/chart.png"})
        self.assertEqual(links.problems, [])

    def test_encoded_paths_are_encoded_again(self) -> None:
        write(self.root, "docs/ja/imgs/my chart.png", PNG)
        write(self.root, "docs/ja/data dir/x.csv", "a\n")
        rendered, links = self.stage(
            "See ![c](imgs/my%20chart.png) and [csv](data%20dir/x.csv).\n![c](imgs/my%20chart.png)\n",
            "docs/ja/page.md", "page.md",
        )
        self.assertIn("![c](imgs/my%20chart.png)", rendered)
        self.assertIn(f"[csv]({BLOB}/docs/ja/data%20dir/x.csv)", rendered)
        self.assertIn('src="imgs/my%20chart.png"', rendered)
        self.assertEqual(links.images, {"imgs/my chart.png": "docs/ja/imgs/my chart.png"})
        self.assertEqual(links.problems, [])

    def test_images_in_code_and_external_images_stay(self) -> None:
        text = (
            "`![x](missing.png)` and ![badge](https://example.org/b.svg)\n"
            "```md\n![x](missing.png)\n```\n"
        )
        rendered, links = self.stage(text, "docs/ja/page.md", "page.md")
        self.assertEqual(rendered, text)
        self.assertEqual(links.images, {})
        self.assertEqual(links.problems, [])

    def test_links_to_data_files_go_to_github(self) -> None:
        rendered, links = self.stage(
            "[CSV](benchmarks/run/summary.csv) and [image](imgs/chart.png)\n",
            "docs/ja/page.md", "page.md",
        )
        self.assertIn(f"({BLOB}/docs/ja/benchmarks/run/summary.csv)", rendered)
        self.assertIn(f"({BLOB}/docs/ja/imgs/chart.png)", rendered)
        self.assertEqual(links.images, {})

    def test_bad_images_are_problems(self) -> None:
        write(self.root.parent, "outside.png", PNG)
        cases = {
            "![gone](imgs/gone.png)": "missing image",
            "![data](benchmarks/run/summary.csv)": "embedded file is not an image",
            "![outside](../../../outside.png)": "image outside the repository",
            '<img src="../../../outside.png">': "image outside the repository",
        }
        for text, message in cases.items():
            with self.subTest(text=text):
                rendered, links = self.stage(text + "\n", "docs/ja/page.md", "page.md")
                self.assertEqual(len(links.problems), 1, links.problems)
                self.assertIn(message, links.problems[0])
                self.assertEqual(links.images, {})
                # The page gets an empty target, so the check of the built
                # site does not report the image a second time.
                self.assertNotIn("outside.png", rendered.replace(text, ""))

    def test_same_named_images_get_their_own_copies(self) -> None:
        write(self.root, "docs/imgs/chart.png", PNG)
        write(self.root, "docs/en/imgs/chart.png", PNG)
        _, links = self.stage("![a](imgs/chart.png)\n![b](../imgs/chart.png)\n", "docs/ja/page.md", "page.md")
        self.assertEqual(links.images, {
            "imgs/chart.png": "docs/ja/imgs/chart.png",
            "repo-images/docs/imgs/chart.png": "docs/imgs/chart.png",
        })
        _, links = self.stage("![a](imgs/chart.png)\n![b](../ja/imgs/chart.png)\n", "docs/en/page.md", "page.md", "en")
        self.assertEqual(links.images, {
            "imgs/chart.png": "docs/en/imgs/chart.png",
            "repo-images/docs/ja/imgs/chart.png": "docs/ja/imgs/chart.png",
        })
        self.assertEqual(links.problems, [])

    def test_image_used_twice_is_copied_once(self) -> None:
        _, links = self.stage("![a](imgs/chart.png)\nSee ![b](imgs/chart.png).\n", "docs/ja/page.md", "page.md")
        self.assertEqual(links.images, {"imgs/chart.png": "docs/ja/imgs/chart.png"})
        self.assertEqual(links.problems, [])


class TestFences(unittest.TestCase):
    def test_fence_step(self) -> None:
        cases = [
            # (open fence, line, open fence after it, fence line)
            (None, "```go", "```", True),
            (None, "  ~~~~", "~~~~", True),
            (None, "text", None, False),
            ("```", "```", None, True),
            ("```", "````", None, True),
            ("````", "```", "````", False),
            ("```", "~~~", "```", False),
            ("```", "```go", "```", False),
            ("~~~", "~~~  ", None, True),
        ]
        for fence, line, opened, is_fence in cases:
            with self.subTest(fence=fence, line=line):
                self.assertEqual(outline.fence_step(fence, line), (opened, is_fence))

    def test_builder_and_parity_agree_on_code_blocks(self) -> None:
        text = "```\n```go\n[see](missing.md)\n```\n[after](../cli.md)\n"
        links = build.Links(lang="ja", own={}, other_lang="en", other={"docs/cli.md": "cli.md"})
        rendered = build.transform_markdown(text, "docs/ja/page.md", "page.md", links, build.Source(ROOT))
        self.assertIn("```go\n[see](missing.md)\n```\n[after](../en/cli.html)", rendered)
        self.assertEqual(links.problems, [])
        _, blocks = parity.scan(text)
        self.assertEqual(blocks, ["```\n```go\n[see](missing.md)\n```\n"])


class TestLinks(unittest.TestCase):
    def test_code_dir_links_go_to_github_and_docs_dirs_to_their_readme(self) -> None:
        root = temp_dir(self)
        write(root, "plugins/tcpflow.go/README.md", "# tcpflow\n")
        write(root, "docs/ja/benchmarks/run/README.md", "# run\n")
        write(root, "docs/en/benchmarks/run/README.md", "# run\n")
        src = build.Source(root)
        # Even a README that a book has stays on GitHub when its directory is
        # not under docs/.
        links = build.Links(
            lang="ja",
            own={"docs/ja/benchmarks/run/README.md": "benchmarks/run/overview.md"},
            other_lang="en",
            other={
                "docs/en/benchmarks/run/README.md": "benchmarks/run/overview.md",
                "plugins/tcpflow.go/README.md": "plugins/tcpflow.go/overview.md",
            },
        )
        rewrite = build.rewrite_link_target
        self.assertEqual(
            rewrite("../../plugins/tcpflow.go/", "docs/ja/page.md", "page.md", links, src),
            f"{build.REPO_URL}/tree/main/plugins/tcpflow.go",
        )
        self.assertEqual(
            rewrite("benchmarks/run/", "docs/ja/page.md", "page.md", links, src),
            "benchmarks/run/overview.md",
        )
        self.assertEqual(
            rewrite("../en/benchmarks/run/README.md#summary", "docs/ja/page.md", "page.md", links, src),
            "../en/benchmarks/run/overview.html#summary",
        )
        self.assertEqual(links.problems, [])

    def test_links_from_nested_pages(self) -> None:
        links = build.Links(
            lang="en",
            own={"docs/en/benchmarks/x/README.md": "benchmarks/x/overview.md", "docs/en/tips.md": "tips.md"},
            other_lang="ja",
            other={"docs/ja/benchmarks/y/README.md": "benchmarks/y/overview.md"},
        )
        src, page, staged = build.Source(ROOT), "docs/en/benchmarks/x/README.md", "benchmarks/x/overview.md"
        rewrite = build.rewrite_link_target
        self.assertEqual(rewrite("../../tips.md#a", page, staged, links, src), "../../tips.md#a")
        self.assertEqual(
            rewrite("../../../ja/benchmarks/y/README.md", page, staged, links, src),
            "../../../ja/benchmarks/y/overview.html",
        )

    def test_page_at_the_top_of_docs_is_staged_in_place(self) -> None:
        self.assertEqual(outline.derive_staged_path("docs/cli.md"), "cli.md")
        self.assertEqual(outline.derive_staged_path("docs/ja/benchmarks/x/README.md"), "benchmarks/x/overview.md")
        links = build.Links(lang="ja", own={}, other_lang="en", other={"docs/cli.md": "cli.md"})
        self.assertEqual(
            build.rewrite_link_target(
                "../cli.md#--summary-json", "docs/ja/tcp_stream.md", "tcp_stream.md",
                links, build.Source(ROOT),
            ),
            "../en/cli.html#--summary-json",
        )

    def test_broken_link_is_a_problem_with_a_github_fallback(self) -> None:
        links = build.Links(lang="ja", own={})
        target = build.rewrite_link_target(
            "missing.md#x", "docs/ja/tcp_stream.md", "tcp_stream.md", links, build.Source(ROOT)
        )
        self.assertEqual(target, f"{BLOB}/docs/ja/missing.md#x")
        self.assertEqual(len(links.problems), 1)
        self.assertIn("broken relative link", links.problems[0])

    def test_link_out_of_the_repository_is_reported_once(self) -> None:
        links = build.Links(lang="ja", own={})
        target = build.rewrite_link_target(
            "../../../outside.md", "docs/ja/page.md", "page.md", links, build.Source(ROOT)
        )
        self.assertEqual(target, "#")
        self.assertEqual(len(links.problems), 1)
        self.assertIn("link escapes repository root", links.problems[0])

    def test_asset_urls_follow_content_in_nested_and_print_pages(self) -> None:
        book = temp_dir(self)
        (book / "benchmarks").mkdir()
        (book / "imgs").mkdir()
        for asset in build.VERSIONED_ASSETS:
            (book / asset).write_text(asset, encoding="utf-8")
        chart = book / "imgs/my chart.png"
        page = book / "benchmarks/report.html"
        printer = book / "print.html"
        urls = []
        for data in (b"first", b"second"):
            chart.write_bytes(data)
            page.write_text(
                '<link href="../custom.css"><script src="../toc.js"></script>'
                '<a href="../imgs/my%20chart.png"><img src="../imgs/my%20chart.png"></a>'
                '<a href="report.html#figure">link</a><link href="../highlight.css">',
                encoding="utf-8",
            )
            printer.write_text('<img src="benchmarks/../imgs/my%20chart.png">', encoding="utf-8")
            build.version_asset_urls(book, {"imgs/my chart.png"})
            rendered = page.read_text(encoding="utf-8")
            self.assertIn('href="../custom.css?v=', rendered)
            self.assertIn('src="../toc.js?v=', rendered)
            self.assertIn('href="report.html#figure"', rendered)
            self.assertIn('href="../highlight.css"', rendered)
            url = printer.read_text(encoding="utf-8").split('"')[1].removeprefix("benchmarks/")
            self.assertIn("chart.png?v=", url)
            self.assertEqual(rendered.count(url), 2)
            urls.append(url)
        self.assertNotEqual(urls[0], urls[1])


class TestVerify(unittest.TestCase):
    """The check of the built site, on pages written by hand."""

    def site(self, pages: dict[str, str]) -> Path:
        site = temp_dir(self)
        for rel, text in pages.items():
            write(site, rel, text)
        return site

    def test_broken_internal_href_and_src_are_errors(self) -> None:
        site = self.site({
            "ja/intro.html": (
                '<a href="b.html">b</a><img src="imgs/x.png"><img src=\'imgs/y.png\'>'
                '<a href="../en/c.html">c</a><a href="../en/gone.html">gone</a>'
            ),
            # mdBook's copy of the front page is not checked a second time.
            "ja/index.html": '<a href="b.html">b</a>',
            "en/c.html": "<p>c</p>",
        })
        errors = build.normalize_and_verify_built_site(site, ["ja", "en"])
        self.assertEqual(errors, [
            "ja/intro.html: broken internal href 'b.html'",
            "ja/intro.html: broken internal src 'imgs/x.png'",
            "ja/intro.html: broken internal src 'imgs/y.png'",
            "ja/intro.html: broken internal href '../en/gone.html'",
        ])

    def test_collapsed_hyphen_fragment_is_rewritten(self) -> None:
        site = self.site({
            "ja/a.html": '<a href="b.html#a--b">x</a><a href="b.html#nope">y</a>',
            "ja/b.html": '<h2 id="a-b">x</h2>',
        })
        errors = build.normalize_and_verify_built_site(site, ["ja"])
        self.assertEqual(len(errors), 1)
        self.assertIn("broken anchor 'b.html#nope'", errors[0])
        self.assertIn('href="b.html#a-b"', (site / "ja/a.html").read_text(encoding="utf-8"))

    def test_markdown_left_in_the_text_and_images_from_github_pages(self) -> None:
        site = self.site({
            "ja/a.html": (
                "<main><p>See ![c](imgs/my chart.png) and [d](x y.md).</p>"
                "<pre><code>[code](is.md) fine</code></pre><p>Inline <code>[x](y)</code> too.</p>"
                f'<img src="{BLOB}/docs/ja/imgs/a.png"></main>'
            ),
        })
        errors = build.normalize_and_verify_built_site(site, ["ja"])
        self.assertEqual(len(errors), 3, errors)
        self.assertIn("image from a GitHub page", errors[0])
        self.assertIn("Markdown left in the page text: '![c](imgs/my chart.png)'", errors[1])
        self.assertIn("Markdown left in the page text: '[d](x y.md)'", errors[2])


class TestOutlines(unittest.TestCase):
    OUTLINE_JA = """# テスト ドキュメント構成

[はじめに](docs/ja/README.md)

## Part 1: 使い方

- [ガイド](docs/ja/guide.md) | 日本語だけのページ
- [CLI](docs/ja/cli.md) | 英語だけのページ
"""
    OUTLINE_EN = """# Test documentation outline

[Introduction](docs/en/README.md)

## Part 1: Usage

- [Guide](docs/en/guide.md) | Japanese only | see: docs/en/README.md
- [CLI](docs/cli.md) | English only
"""

    def test_moved_chapter_cannot_overwrite_another_chapter(self) -> None:
        text = """# Book outline
[Home](docs/en/README.md)
## Part 1: Usage
### First
### Second <!-- page: part1-ch1 -->
"""
        with self.assertRaisesRegex(ValueError, "Duplicate chapter path.*part1-ch1"):
            outline.parse_text(text, "en", lambda path: True)

    def test_entries_listed_in_a_different_order_fail(self) -> None:
        ja = outline.parse_text(self.OUTLINE_JA, "ja", lambda path: True)
        en = outline.parse_text(self.OUTLINE_EN, "en", lambda path: True)
        outline.check_shape(ja, en)
        swapped = self.OUTLINE_EN.replace(
            "- [Guide](docs/en/guide.md) | Japanese only | see: docs/en/README.md\n- [CLI](docs/cli.md) | English only\n",
            "- [CLI](docs/cli.md) | English only\n- [Guide](docs/en/guide.md) | Japanese only\n",
        )
        self.assertNotEqual(swapped, self.OUTLINE_EN)
        with self.assertRaisesRegex(ValueError, r"different book paths:\n  guide.md .* <-> cli.md"):
            outline.check_shape(ja, outline.parse_text(swapped, "en", lambda path: True))

    def test_repository_outlines(self) -> None:
        books = {lang: outline.parse_outline(ROOT, lang) for lang in outline.LANGS}
        outline.check_shape(books["ja"], books["en"])
        outline.check_files(books)
        self.assertEqual(books["ja"].title, "XDPerf ドキュメント")
        self.assertEqual(books["en"].title, "XDPerf documentation")
        pages = {lang: {p.repo_path: p for p in book.pages()} for lang, book in books.items()}
        # The English CLI reference keeps its path in docs/; the Japanese one
        # is in docs/ja/. Both are cli.md in their books.
        for lang, path in (("en", "docs/cli.md"), ("ja", "docs/ja/cli.md")):
            self.assertEqual(pages[lang][path].staged_path, "cli.md")
            self.assertTrue(pages[lang][path].exists)

    def test_language_switch_and_root_page(self) -> None:
        books = {lang: outline.parse_outline(ROOT, lang) for lang in outline.LANGS}
        targets = sitepages.switch_targets(sitepages.page_map(books), "ja")
        for page in books["ja"].pages()[1:]:
            self.assertIn(build.html_path(page.staged_path), targets)
        for chapter in books["ja"].chapters():
            self.assertIn(build.html_path(chapter.staged_path), targets)
        self.assertEqual(targets["print.html"], "print.html")
        root = sitepages.root_page(["en", "ja"])
        self.assertIn('const books = ["en", "ja"];', root)
        self.assertIn('url=en/', root)
        self.assertIn('<html lang="en">', root)

    def test_front_pages_list_the_outline(self) -> None:
        """docs/ja/README.md and docs/en/README.md list every page of their
        outline in order, with its title. The English list links to the
        Japanese page until the English one exists."""
        books = {lang: outline.parse_outline(ROOT, lang) for lang in outline.LANGS}
        headings = {"ja": "## ガイドの一覧", "en": "## Guides"}
        for lang, book in books.items():
            with self.subTest(lang=lang):
                front = ROOT / f"docs/{lang}/README.md"
                section = front.read_text(encoding="utf-8").split(f"\n{headings[lang]}\n", 1)[1]
                items = re.findall(r"^- \[([^\]]+)\]\(([^)]+)\)", section.split("</div>", 1)[0], re.M)
                expected = []
                for page, ja_page in zip(book.pages()[1:], books["ja"].pages()[1:]):
                    expected.append((page.title, page.repo_path if page.exists else ja_page.repo_path))
                listed = [
                    (title, (front.parent / target).resolve().relative_to(ROOT).as_posix())
                    for title, target in items
                ]
                self.assertEqual(listed, expected)


class TestStrictAndStubs(unittest.TestCase):
    """A missing translation is reported, never fatal; broken links fail the
    build unless --warn-only; outline mistakes always fail."""

    def tree(self) -> Path:
        root = temp_dir(self)
        write(root, "docs/OUTLINE.md", TestOutlines.OUTLINE_JA)
        write(root, "docs/OUTLINE.en.md", TestOutlines.OUTLINE_EN)
        write(root, "docs/ja/README.md", "# はじめに\n\n[ガイド](guide.md)\n")
        write(root, "docs/en/README.md", "# Introduction\n\n[Guide](../ja/guide.md)\n")
        write(root, "docs/ja/guide.md", "# ガイド\n\n![図](imgs/chart.png)\n\n[CLI](../cli.md#run)\n")
        write(root, "docs/ja/imgs/chart.png", PNG)
        write(root, "docs/cli.md", "# CLI\n\n## run\n")
        return root

    def build_site(self, root: Path, site_url: str = "/") -> list[str]:
        return quietly(build.build_site, build.Source(root), root / "out/site", root / "out/work", site_url)

    def test_missing_translation_is_only_reported(self) -> None:
        root = self.tree()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            parity.run(root)
        self.assertIn("ja only: docs/ja/guide.md (no en page)", out.getvalue())
        self.assertIn("en only: docs/cli.md (no ja page)", out.getvalue())

    def test_entry_missing_in_both_languages_fails(self) -> None:
        root = self.tree()
        (root / "docs/ja/guide.md").unlink()
        with self.assertRaisesRegex(FileNotFoundError, "docs/ja/guide.md, docs/en/guide.md"):
            quietly(parity.run, root)

    def test_outline_shape_mismatch_fails(self) -> None:
        root = self.tree()
        write(root, "docs/OUTLINE.en.md", TestOutlines.OUTLINE_EN + "- [More](docs/en/more.md) | x\n")
        with self.assertRaisesRegex(ValueError, "differ in shape"):
            quietly(parity.run, root)

    def test_problems_fail_unless_warn_only(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            build.report_problems(["docs/ja/a.md: broken"], strict=False)
            build.report_problems([], strict=True)
        self.assertIn("::warning::docs/ja/a.md: broken", out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            build.report_problems(["docs/ja/a.md: broken"], strict=True)

    @unittest.skipUnless(HAS_MDBOOK, "requires mdBook")
    def test_site_with_stubs_builds_without_problems(self) -> None:
        root = self.tree()
        self.assertEqual(self.build_site(root, "/xdperf/"), [])
        site = root / "out/site"
        en_stub = (site / "en/guide.html").read_text(encoding="utf-8")
        self.assertIn('href="../ja/guide.html"', en_stub)
        # The see: entry of the outline names the page to read until then.
        self.assertIn('Until then, <a href="intro.html">Introduction</a>', en_stub)
        ja_stub = (site / "ja/cli.html").read_text(encoding="utf-8")
        self.assertIn('href="../en/cli.html"', ja_stub)
        guide = (site / "ja/guide.html").read_text(encoding="utf-8")
        self.assertIn('src="imgs/chart.png?v=', guide)
        self.assertIn('href="../en/cli.html#run"', guide)
        self.assertTrue((site / "ja/imgs/chart.png").is_file())
        self.assertTrue((site / "ja/favicon.png").is_file())
        self.assertFalse((site / "ja/favicon.svg").exists())
        self.assertIn('const books = ["en", "ja"];', (site / "index.html").read_text(encoding="utf-8"))
        self.assertIn('url=en/', (site / "index.html").read_text(encoding="utf-8"))
        # GitHub Pages serves the root 404.html at any path: the English one,
        # which sends Japanese paths to the Japanese 404 page.
        root_404 = (site / "404.html").read_text(encoding="utf-8")
        self.assertIn('<base href="/xdperf/en/">', root_404)
        self.assertIn("new URL('../ja/404.html', document.baseURI)", root_404)
        ja_404 = (site / "ja/404.html").read_text(encoding="utf-8")
        self.assertIn("<title>ページが見つかりません - ", ja_404)
        self.assertIn("この URL のページはありません。", ja_404)
        self.assertIn('" の検索結果は "', (site / "ja/searcher.js").read_text(encoding="utf-8"))
        self.assertIn("search results for", (site / "en/searcher.js").read_text(encoding="utf-8"))

    @unittest.skipUnless(HAS_MDBOOK, "requires mdBook")
    def test_site_reports_broken_links_and_anchors(self) -> None:
        root = self.tree()
        write(root, "docs/ja/guide.md", "# ガイド\n\n[gone](gone.md)\n\n[CLI](../cli.md#nope)\n")
        problems = self.build_site(root)
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("broken relative link target 'gone.md'", problems[0])
        self.assertIn("broken anchor '../en/cli.html#nope'", problems[1])

    @unittest.skipUnless(HAS_MDBOOK, "requires mdBook")
    def test_link_to_a_page_that_is_only_a_stub_is_a_problem(self) -> None:
        root = self.tree()
        write(root, "docs/en/README.md", "# Introduction\n\n[Guide](guide.md)\n")
        problems = self.build_site(root)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("docs/en/README.md: broken relative link target 'guide.md'", problems[0])

    @unittest.skipUnless(HAS_MDBOOK, "requires mdBook")
    def test_errors_that_mdbook_only_logs_are_problems(self) -> None:
        root = self.tree()
        write(root, "docs/ja/guide.md", "# ガイド\n\n{{#include nope.md}}\n")
        problems = self.build_site(root)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("ja: mdBook: ", problems[0])


@unittest.skipUnless(HAS_MDBOOK, "requires mdBook")
class TestCommand(unittest.TestCase):
    """Run build.py as CI does, from a copy placed in a fixture tree."""

    def run_build(self, root: Path, *flags: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(root / "docs/website/build.py"), *flags],
            capture_output=True, text=True, check=False,
            env={"PATH": f"{Path(shutil.which('mdbook')).parent}:/usr/bin:/bin", "MDBOOK_SITE_URL": "/xdperf"},
        )

    def test_exit_codes(self) -> None:
        case = TestStrictAndStubs()
        case.addCleanup = self.addCleanup
        root = case.tree()
        shutil.copytree(WEBSITE_DIR, root / "docs/website", ignore=shutil.ignore_patterns("__pycache__"))

        result = self.run_build(root)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("site URL /xdperf/", result.stdout)
        self.assertIn('<base href="/xdperf/en/">', (root / "out/site/404.html").read_text(encoding="utf-8"))

        write(root, "docs/ja/guide.md", "# ガイド\n\n[gone](gone.md)\n")
        self.assertNotEqual(self.run_build(root).returncode, 0)
        result = self.run_build(root, "--warn-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("::warning::docs/ja/guide.md: broken relative link target 'gone.md'", result.stdout)

        write(root, "docs/OUTLINE.en.md", TestOutlines.OUTLINE_EN + "\n## Part 2: More\n\n- [More](docs/en/more.md) | x\n")
        result = self.run_build(root, "--warn-only")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("differ in shape", result.stderr)


if __name__ == "__main__":
    unittest.main()
