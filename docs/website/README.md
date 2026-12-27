# Documentation site builder

`build.py` builds the documentation site with mdBook 0.4.43: a Japanese book from
`docs/OUTLINE.md` in `out/site/ja/` and an English book from `docs/OUTLINE.en.md` in
`out/site/en/`. GitHub Pages serves it at <https://profile.takemio.net/xdperf/>
(`.github/workflows/pages.yaml`).

```shell
make site                              # build in Docker (docs/website/Dockerfile)
make site-local                        # build with the mdbook on PATH (must be 0.4.43)
make site SITE_BUILD_FLAGS=--warn-only # print link problems instead of failing
python3 -m unittest scripts.tests.test_website_build
```

Set `MDBOOK_SITE_URL=/xdperf/` to build with the URL path that Pages uses.

## Files

- `build.py`: stages the pages, copies embedded images, runs mdBook, checks the
  built site and writes the root page.
- `outline.py`: reads the outlines and checks that they pair up.
- `parity.py`: prints which pages exist in one language only and how the pages
  of both languages differ in structure. It never fails the build.
- `sitepages.py`: the map of corresponding pages for the language switch, and
  the root page.
- `custom.css`, `home.css`, `sidebar-fold.js`, `figures.js`, `lang-switch.js`:
  the theme. `favicon.png` and `logo.png` are scaled down from `docs/imgs/logo.png`.

mdBook writes its own interface in English. For the Japanese book,
`lang-switch.js` replaces the labels of the menu bar, navigation, search box
and copy buttons, and `build.py` writes a Japanese 404 page and replaces the
English text of the built `404.html` title and `searcher.js` messages
(`built_text` in `STRINGS`). The build reports text it can no longer find, and
labels of `lang-switch.js` that mdBook no longer writes, so an mdBook upgrade
cannot drop them silently. The site root opens the browser's preferred
language, English when none matches; the root `404.html` is the English one
and sends a missing Japanese path to the Japanese 404 page.

## Origin

The builder derives from bpf-ninja's `docs/website/` at commit ea250bc6
(<https://github.com/takehaya/bpf-ninja>). Fixes to link rewriting or to the
checks of the built site may apply to both. The deliberate differences:

- Only the current tree is built: no release tags, commit permalinks or archive.
  `Source.ref` stays so that release books can be added later.
- Link problems are collected and reported together, and `--warn-only` turns
  them into warnings. bpf-ninja stops at the first broken link.
- Every image a page embeds is copied into the book. bpf-ninja copies only the
  SVG figures of `docs/figures/`.
- Images from outside `docs/<lang>/` go below `repo-images/` with their whole
  repository path.
- Paired outline entries must derive the same path inside their books.
- The language switch (`lang-switch.js`) replaces bpf-ninja's version switcher.
- The Kunai, figure numbering across a part, icon and legacy-redirect features
  are gone.
