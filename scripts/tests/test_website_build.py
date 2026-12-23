#!/usr/bin/env python3
"""Unit tests for the documentation site builder in docs/website/."""
from __future__ import annotations

import contextlib
import io
import shutil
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


def write(root: Path, rel: str, text: str | bytes) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text, encoding="utf-8")


def quietly(func, *args):
    with contextlib.redirect_stdout(io.StringIO()):
        return func(*args)


class TestImages(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.src = build.Source(self.root)
        write(self.root, "docs/ja/imgs/chart.png", PNG)
        write(self.root, "docs/ja/benchmarks/run/plot.svg", "<svg/>")
        write(self.root, "docs/imgs/logo.png", PNG)
        write(self.root, "docs/ja/benchmarks/run/summary.csv", "a,b\n")

    def stage(self, text: str, repo_path: str, staged: str, links=None):
        links = links or build.Links(lang="ja", own={})
        return build.transform_markdown(text, repo_path, staged, links, self.src), links

    def test_lone_image_becomes_a_figure_next_to_the_page(self) -> None:
        for lang, label in (("ja", "拡大"), ("en", "Enlarge")):
            with self.subTest(lang=lang):
                links = build.Links(lang=lang, own={})
                rendered, links = self.stage(
                    "Text\n![A & `B`](../imgs/chart.png)\nMore text\n",
                    "docs/ja/benchmarks/report.md", "benchmarks/report.md", links,
                )
                self.assertEqual(links.images, {"imgs/chart.png": "docs/ja/imgs/chart.png"})
                self.assertIn('<figure class="book-figure">', rendered)
                self.assertIn('href="../imgs/chart.png"', rendered)
                self.assertIn('src="../imgs/chart.png"', rendered)
                self.assertIn('alt="A &amp; `B`"', rendered)
                self.assertIn("A &amp; <code>B</code>", rendered)
                self.assertIn(label, rendered)
                # The figure is a block of its own, so the text after it stays Markdown.
                self.assertIn("</figure>\n\nMore text", rendered)
                self.assertEqual(links.problems, [])

    def test_inline_and_html_images_are_copied_too(self) -> None:
        text = (
            'See ![plot](plot.svg "Plot") inline.\n'
            '<img src="../../../imgs/logo.png" width="240" alt="">\n'
        )
        rendered, links = self.stage(text, "docs/ja/benchmarks/run/README.md", "benchmarks/run/overview.md")
        self.assertIn('![plot](plot.svg "Plot")', rendered)
        self.assertIn('<img src="../../imgs/logo.png" width="240" alt="">', rendered)
        self.assertEqual(links.images, {
            "benchmarks/run/plot.svg": "docs/ja/benchmarks/run/plot.svg",
            "imgs/logo.png": "docs/imgs/logo.png",
        })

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
        self.assertIn(f"({build.REPO_URL}/blob/main/docs/ja/benchmarks/run/summary.csv)", rendered)
        self.assertIn(f"({build.REPO_URL}/blob/main/docs/ja/imgs/chart.png)", rendered)
        self.assertEqual(links.images, {})

    def test_bad_images_are_problems(self) -> None:
        text = (
            "![gone](imgs/gone.png)\n"
            "![data](benchmarks/run/summary.csv)\n"
            "![outside](../../../../etc/x.png)\n"
        )
        _, links = self.stage(text, "docs/ja/page.md", "page.md")
        self.assertEqual(len(links.problems), 3, links.problems)
        self.assertEqual(links.images, {})

    def test_two_images_cannot_share_a_book_path(self) -> None:
        write(self.root, "docs/imgs/chart.png", PNG)
        _, links = self.stage(
            "![a](imgs/chart.png)\n![b](../imgs/chart.png)\n", "docs/ja/page.md", "page.md"
        )
        self.assertEqual(len(links.problems), 1)
        self.assertIn("share the book path imgs/chart.png", links.problems[0])


class TestLinks(unittest.TestCase):
    def test_code_dir_links_go_to_github_and_docs_dirs_to_their_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "plugins/tcpflow.go/README.md", "# tcpflow\n")
            write(root, "docs/ja/benchmarks/run/README.md", "# run\n")
            write(root, "docs/en/benchmarks/run/README.md", "# run\n")
            src = build.Source(root)
            links = build.Links(
                lang="ja",
                own={"docs/ja/benchmarks/run/README.md": "benchmarks/run/overview.md"},
                other_lang="en",
                other={"docs/en/benchmarks/run/README.md": "benchmarks/run/overview.md"},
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
        self.assertEqual(target, f"{build.REPO_URL}/blob/main/docs/ja/missing.md#x")
        self.assertEqual(len(links.problems), 1)
        self.assertIn("broken relative link", links.problems[0])

    def test_asset_urls_follow_content_in_nested_and_print_pages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            book = Path(tmp)
            (book / "benchmarks").mkdir()
            (book / "imgs").mkdir()
            for asset in build.VERSIONED_ASSETS:
                (book / asset).write_text(asset, encoding="utf-8")
            chart = book / "imgs/chart.png"
            page = book / "benchmarks/report.html"
            printer = book / "print.html"
            urls = []
            for data in (b"first", b"second"):
                chart.write_bytes(data)
                page.write_text(
                    '<link href="../custom.css"><script src="../toc.js"></script>'
                    '<a href="../imgs/chart.png"><img src="../imgs/chart.png"></a>'
                    '<a href="report.html#figure">link</a><link href="../highlight.css">',
                    encoding="utf-8",
                )
                printer.write_text('<img src="benchmarks/../imgs/chart.png">', encoding="utf-8")
                build.version_asset_urls(book, {"imgs/chart.png"})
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


class TestOutlines(unittest.TestCase):
    def test_moved_chapter_cannot_overwrite_another_chapter(self) -> None:
        text = """# Book outline
[Home](docs/en/README.md)
## Part 1: Usage
### First
### Second <!-- page: part1-ch1 -->
"""
        with self.assertRaisesRegex(ValueError, "Duplicate chapter path.*part1-ch1"):
            outline.parse_text(text, "en", lambda path: True)

    def test_repository_outlines(self) -> None:
        books = {lang: outline.parse_outline(ROOT, lang) for lang in outline.LANGS}
        outline.check_shape(books["ja"], books["en"])
        outline.check_files(books)
        self.assertEqual(books["ja"].title, "xdperf ドキュメント")
        self.assertEqual(books["en"].title, "xdperf documentation")
        pages = {lang: {p.repo_path: p for p in book.pages()} for lang, book in books.items()}
        # The CLI reference is English only and keeps its path in docs/.
        self.assertEqual(pages["en"]["docs/cli.md"].staged_path, "cli.md")
        self.assertFalse(pages["ja"]["docs/ja/cli.md"].exists)
        self.assertNotIn("docs/ja/performance_optimization_plan.md", pages["ja"])

    def test_root_page_and_language_switch(self) -> None:
        books = {lang: outline.parse_outline(ROOT, lang) for lang in outline.LANGS}
        rows = sitepages.page_map(books)
        targets = sitepages.switch_targets(rows, "ja")
        self.assertEqual(targets["cli.html"], "cli.html")
        self.assertEqual(targets["print.html"], "print.html")
        self.assertEqual(targets["part3-ch1.html"], "part3-ch1.html")
        self.assertIn('location.replace("en/"', sitepages.root_page(["ja", "en"]))


class TestStrictAndStubs(unittest.TestCase):
    """A missing translation is reported, never fatal; broken links are
    warnings unless --strict; outline mistakes always fail."""

    OUTLINE_JA = """# テスト ドキュメント構成

[はじめに](docs/ja/README.md)

## Part 1: 使い方

- [ガイド](docs/ja/guide.md) | 日本語だけのページ
- [CLI](docs/ja/cli.md) | 英語だけのページ
"""
    OUTLINE_EN = """# Test documentation outline

[Introduction](docs/en/README.md)

## Part 1: Usage

- [Guide](docs/en/guide.md) | Japanese only
- [CLI](docs/cli.md) | English only
"""

    def tree(self) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        write(root, "docs/OUTLINE.md", self.OUTLINE_JA)
        write(root, "docs/OUTLINE.en.md", self.OUTLINE_EN)
        write(root, "docs/ja/README.md", "# はじめに\n\n[ガイド](guide.md)\n")
        write(root, "docs/en/README.md", "# Introduction\n\n[Guide](../ja/guide.md)\n")
        write(root, "docs/ja/guide.md", "# ガイド\n\n![図](imgs/chart.png)\n\n[CLI](../cli.md#run)\n")
        write(root, "docs/ja/imgs/chart.png", PNG)
        write(root, "docs/cli.md", "# CLI\n\n## run\n")
        return root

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
        write(root, "docs/OUTLINE.en.md", self.OUTLINE_EN + "- [More](docs/en/more.md) | x\n")
        with self.assertRaisesRegex(ValueError, "differ in shape"):
            quietly(parity.run, root)

    def test_problems_fail_only_with_strict(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            build.report_problems(["docs/ja/a.md: broken"], strict=False)
            build.report_problems([], strict=True)
        self.assertIn("::warning::docs/ja/a.md: broken", out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            build.report_problems(["docs/ja/a.md: broken"], strict=True)

    @unittest.skipUnless(shutil.which("mdbook"), "requires mdBook")
    def test_site_with_stubs_builds_without_problems(self) -> None:
        root = self.tree()
        site = root / "out/site"
        problems = quietly(build.build_site, build.Source(root), site, root / "out/work", "/xdperf/")
        self.assertEqual(problems, [])
        en_stub = (site / "en/guide.html").read_text(encoding="utf-8")
        self.assertIn('href="../ja/guide.html"', en_stub)
        ja_stub = (site / "ja/cli.html").read_text(encoding="utf-8")
        self.assertIn('href="../en/cli.html"', ja_stub)
        guide = (site / "ja/guide.html").read_text(encoding="utf-8")
        self.assertIn('src="imgs/chart.png?v=', guide)
        self.assertIn('href="../en/cli.html#run"', guide)
        self.assertTrue((site / "ja/imgs/chart.png").is_file())
        self.assertTrue((site / "ja/favicon.png").is_file())
        self.assertFalse((site / "ja/favicon.svg").exists())
        self.assertTrue((site / "index.html").is_file())
        self.assertTrue((site / "404.html").is_file())

    @unittest.skipUnless(shutil.which("mdbook"), "requires mdBook")
    def test_site_reports_broken_links_and_anchors(self) -> None:
        root = self.tree()
        write(root, "docs/ja/guide.md", "# ガイド\n\n[gone](gone.md)\n\n[CLI](../cli.md#nope)\n")
        problems = quietly(
            build.build_site, build.Source(root), root / "out/site", root / "out/work", "/"
        )
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("broken relative link target 'gone.md'", problems[0])
        self.assertIn("broken anchor '../en/cli.html#nope'", problems[1])


if __name__ == "__main__":
    unittest.main()
