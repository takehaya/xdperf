# Documentation

- [xdperf ドキュメント（日本語）](ja/README.md)
- [xdperf documentation (English)](en/README.md)
- [Published documentation site](https://profile.takemio.net/xdperf/)

## サイトの構成

サイトの目次は `docs/OUTLINE.md`（日本語）と `docs/OUTLINE.en.md`（英語）です。
2 つの目次では、同じ位置にある項目が互いに対応しています。一方の言語にしかないページについては、対応するページの代わりにもう一方の言語のページへのリンクを置きます。
`make site` を実行すると、`out/site/` にサイトがビルドされます。

## How the site is built

`docs/OUTLINE.md` (Japanese) and `docs/OUTLINE.en.md` (English) are the tables of contents.
Their entries correspond by position; a page that exists in one language only links to the other language.
`make site` builds the site into `out/site/`.
