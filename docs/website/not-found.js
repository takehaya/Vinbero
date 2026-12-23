// The site's 404.html runs this; GitHub Pages serves that page for every
// path without a file. build.py prepends `const siteData`: the site root,
// the source file of each page of main's books by language, and the release
// tags that are not built as books.
//
// The site keeps books only for main and the newest releases. A commit
// permalink of earlier deployments (commit/<sha>/<lang>/<page>.html) moves
// to the page's source file at that commit on GitHub, or to the repository
// tree at the commit when the page has no source file (a chapter page, the
// print page, a page that is no longer in the books). A release that is not
// built moves to the tree at its tag. Any other path shows the books' 404
// page, in the language the path names.
(function () {
    'use strict';
    const site = new URL(siteData.root, location.href);
    const github = 'https://github.com/takehaya/Vinbero/';
    let route = '';
    if (location.pathname.startsWith(site.pathname)) {
        route = location.pathname.slice(site.pathname.length);
        try {
            route = decodeURIComponent(route);
        } catch {
            // Keep a malformed escape: it names no page, but the path still names a book.
        }
    }

    // Where on GitHub the path is now, or null.
    function moved() {
        const [, hash, rest = ''] = route.match(/^commit\/([0-9a-f]{7,40})(?:\/(.*))?$/i) || [];
        if (hash) {
            const commit = hash.toLowerCase();
            const [, lang, name = ''] = rest.match(/^(ja|en)(?:\/(.*))?$/) || [];
            const pages = siteData.sources[lang] || {};
            // A book root is '', index.html or, as Pages serves files, index.
            let page = ['', 'index.html', 'index'].includes(name) ? 'intro.html' : name;
            if (!Object.hasOwn(pages, page) && Object.hasOwn(pages, page + '.html')) page += '.html';
            if (!Object.hasOwn(pages, page)) return github + 'tree/' + commit;
            return github + 'blob/' + commit + '/' + pages[page] + location.hash;
        }
        const [, tag] = route.match(/^(v\d+\.\d+\.\d+)(?:\/|$)/) || [];
        if (tag && siteData.releases.includes(tag)) return github + 'tree/' + tag;
        return null;
    }

    // The book's own 404 page, shown at this URL as if Pages had served it.
    async function notFound() {
        const lang = /^(?:v\d[^/]*\/)?en(\/|$)/.test(route) ? 'en' : 'ja';
        const response = await fetch(new URL(lang + '/404.html', site));
        if (!response.ok) throw new Error('Missing 404 page');
        const page = await response.text();
        document.open();
        document.write(page);
        document.close();
    }

    const target = moved();
    if (target) {
        location.replace(target);
        return;
    }
    notFound().catch(error => {
        console.error('Cannot show the 404 page', error);
        const box = document.createElement('div');
        box.id = 'fallback';
        const message = document.createElement('p');
        message.textContent = 'このページは見つかりません。 / Page not found.';
        const link = document.createElement('a');
        link.href = site.href;
        link.textContent = 'Vinbero';
        box.append(message, link);
        const show = () => document.body.replaceChildren(box);
        if (document.body) show();
        else document.addEventListener('DOMContentLoaded', show);
    });
})();
