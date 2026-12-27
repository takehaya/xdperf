// Language switch in the menu bar. build.py prepends `const docsBook`: the
// language of this book, the languages of the site, and the map from the
// pages of this book to the same pages in the other language's book. The
// books are sibling directories named after their language.
(function () {
    'use strict';
    const buttons = document.querySelector('#menu-bar .right-buttons');
    if (!buttons) {
        return;
    }
    const NAMES = { ja: '日本語', en: 'English' };

    // mdBook sets path_to_root on every page ("" on top-level pages, which
    // would resolve to the page itself, hence "."). Resolve it against the
    // base URI: 404.html carries <base href> because it is served at any path.
    const bookRoot = new URL(path_to_root || '.', document.baseURI);
    const siteRoot = new URL('../', bookRoot);
    const pagePath = location.pathname.startsWith(bookRoot.pathname)
        ? location.pathname.slice(bookRoot.pathname.length)
        : '';

    // The current language, then a link to the same page in the other
    // language, or to its front page when the page has no counterpart (for
    // example the 404 page).
    const switcher = document.createElement('span');
    switcher.className = 'lang-switch';
    switcher.setAttribute('role', 'group');
    switcher.setAttribute('aria-label', docsBook.lang === 'ja' ? '表示する言語を選びます' : 'Choose the language');
    for (const lang of ['ja', 'en']) {
        let item;
        if (lang === docsBook.lang) {
            item = document.createElement('span');
            item.className = 'current';
            item.setAttribute('aria-current', 'true');
        } else if (docsBook.languages.includes(lang)) {
            item = document.createElement('a');
            item.href = new URL(lang + '/' + (docsBook.pages[pagePath] || ''), siteRoot).href;
            item.hreflang = lang;
        } else {
            continue;
        }
        item.lang = lang;
        item.textContent = NAMES[lang];
        switcher.append(item);
    }
    buttons.prepend(switcher);

    // mdBook writes the labels of its menu bar, navigation and search box in
    // English. Give the Japanese book Japanese ones.
    if (docsBook.lang !== 'ja') {
        return;
    }
    const JA_LABELS = {
        'Toggle Table of Contents': '目次の表示を切り替える',
        'Table of contents': '目次',
        'Change theme': 'テーマを変える',
        'Themes': 'テーマ',
        'Search. (Shortkey: s)': '検索する（ショートカットキーは s）',
        'Toggle Searchbar': '検索欄の表示を切り替える',
        'Print this book': 'このドキュメントを印刷する',
        'Git repository': 'GitHub のリポジトリ',
        'Page navigation': 'ページの移動',
        'Previous chapter': '前のページ',
        'Next chapter': '次のページ',
        'Copy to clipboard': 'クリップボードにコピーする',
    };
    for (const el of document.querySelectorAll('[title], [aria-label]')) {
        for (const attr of ['title', 'aria-label']) {
            const label = JA_LABELS[el.getAttribute(attr)];
            if (label) {
                el.setAttribute(attr, label);
            }
        }
    }
    const searchbar = document.getElementById('searchbar');
    if (searchbar) {
        searchbar.placeholder = 'このドキュメントを検索';
    }
})();
