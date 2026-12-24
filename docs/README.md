# Documentation

- [xdperf ドキュメント（日本語）](ja/README.md)
- [xdperf documentation (English)](en/README.md)
- [Published documentation site](https://profile.takemio.net/xdperf/)

## サイトの構成

サイトの目次は `docs/OUTLINE.md`（日本語）と `docs/OUTLINE.en.md`（英語）です。
2 つの目次では、同じ位置にある項目が互いに対応しています。一方の言語にしかないページについては、対応するページの代わりにもう一方の言語のページへのリンクを置きます。
`make site` を実行すると、`out/site/` にサイトがビルドされます。
リンク切れや表示できない画像があると、ビルドは失敗します。修正前にサイトを確認したい場合は、`make site SITE_BUILD_FLAGS=--warn-only` を実行してください。ビルダーは警告を表示してビルドを続けます。ビルダーの仕組みについては [website/README.md](website/README.md) を参照してください。

## Site structure

`docs/OUTLINE.md` (Japanese) and `docs/OUTLINE.en.md` (English) are the tables of contents.
Their entries correspond by position. When a page exists in only one language, the other book shows a short page that links to it.
`make site` builds the site into `out/site/`.
The build fails on a broken link or an image that cannot be shown. To look at the site before fixing them, run `make site SITE_BUILD_FLAGS=--warn-only`, which prints them as warnings. [website/README.md](website/README.md) describes the builder.
