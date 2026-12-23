// Language switch and version selector in the menu bar. build.py prepends
// `const docsBook`: the version and commit of this book, its language, the
// languages of this version, the site root relative to the version root, the
// map from the pages of this book to the same pages in the other language's
// book, and the source file of each page. Each version keeps its books in
// <version root>/<language>/. The site has books for main and the newest
// releases only; any other commit opens the page's source file on GitHub.

// GitHub's id for a heading of a Markdown file: the heading's text
// lowercased, without each character that is not a letter, mark, decimal
// digit, connector punctuation, '-' or ' ', and with each ' ' as '-'. A
// repeated id gets -1, -2, ...; seen holds the ids given so far on the page.
// mdBook derives its ids from the same text but lowercases only A-Z, keeps
// every number (such as ①) and turns any white space into '-', so the two
// differ for a heading with such a character.
function githubSlug(text, seen) {
    const base = text.toLowerCase().replace(/[^\p{L}\p{M}\p{Nd}\p{Pc}\- ]/gu, '').replace(/ /g, '-');
    let slug = base;
    while (seen.has(slug)) {
        seen.set(base, seen.get(base) + 1);
        slug = base + '-' + seen.get(base);
    }
    seen.set(slug, 0);
    return slug;
}

(function () {
    'use strict';
    const buttons = document.querySelector('#menu-bar .right-buttons');
    if (!buttons) {
        return;
    }
    const NAMES = { ja: '日本語', en: 'English' };
    const ja = docsBook.lang === 'ja';
    const TEXT = {
        ja: {
            language: '表示する言語を選びます',
            missing: 'この版には英語のページがありません',
            version: '表示する版を選びます',
            main: 'main（開発版）',
        },
        en: {
            language: 'Choose the language',
            missing: 'This version has no pages in this language',
            version: 'Choose the version',
            main: 'main (development)',
        },
    }[docsBook.lang];

    // mdBook sets path_to_root on every page ("" on top-level pages, which
    // would resolve to the page itself, hence "."). Resolve it against the
    // base URI: 404.html carries <base href> because it is served at any path.
    const bookRoot = new URL(path_to_root || '.', document.baseURI);
    const versionRoot = new URL('../', bookRoot);
    const siteRoot = new URL(docsBook.siteRoot, versionRoot);
    const inBook = location.pathname.startsWith(bookRoot.pathname);
    let pagePath = inBook ? location.pathname.slice(bookRoot.pathname.length) : '';
    try {
        pagePath = decodeURIComponent(pagePath);
    } catch {
        // A malformed escape names no page.
    }
    // Pages serves a file for its name without .html.
    if (['index', '404'].includes(pagePath) || Object.hasOwn(docsBook.sources, pagePath + '.html') ||
        Object.hasOwn(docsBook.pages, pagePath + '.html')) pagePath += '.html';

    const controls = document.createElement('span');
    controls.className = 'docs-switches';
    buttons.prepend(controls);

    // Language switch: the current language, then a link to the same page in
    // the other language, or to its front page when the page has no
    // counterpart (for example the 404 page).
    const switcher = document.createElement('span');
    switcher.className = 'lang-switch';
    switcher.setAttribute('role', 'group');
    switcher.setAttribute('aria-label', TEXT.language);
    for (const lang of ['ja', 'en']) {
        let item;
        if (lang === docsBook.lang) {
            item = document.createElement('span');
            item.className = 'current';
            item.setAttribute('aria-current', 'true');
        } else if (docsBook.languages.includes(lang)) {
            item = document.createElement('a');
            const target = Object.hasOwn(docsBook.pages, pagePath) ? docsBook.pages[pagePath] : '';
            const translated = new URL(lang + '/' + target, versionRoot);
            if (pagePath && !target && pagePath !== 'index.html') translated.searchParams.set('missing', 'page');
            item.href = translated.href;
            item.hreflang = lang;
        } else {
            item = document.createElement('span');
            item.className = 'unavailable';
            item.title = TEXT.missing;
        }
        item.lang = lang;
        item.textContent = NAMES[lang];
        switcher.append(item);
    }
    controls.append(switcher);

    const {commit, version} = docsBook;
    const github = 'https://github.com/takehaya/Vinbero/';
    const current = pagePath === 'index.html' || pagePath === '404.html' ? '' : pagePath;
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'version-select';
    button.setAttribute('aria-haspopup', 'dialog');
    button.setAttribute('aria-label', TEXT.version + ' (' + version + ')');
    button.title = TEXT.version;
    button.textContent = version;
    const hash = document.createElement('a');
    hash.href = github + 'commit/' + commit;
    hash.textContent = commit.slice(0, 8);
    hash.className = 'commit-hash';
    hash.title = (ja ? 'GitHub でコミットを開く ' : 'Open commit on GitHub ') + commit;
    controls.prepend(button, hash);

    const dialog = document.createElement('dialog');
    dialog.className = 'versions-dialog';
    dialog.setAttribute('aria-labelledby', 'versions-title');
    dialog.innerHTML = `
      <div class="versions-heading"><h2 id="versions-title"></h2>
        <button type="button" class="close-versions">×</button></div>
      <div class="current-version"></div>
      <form class="version-lookup">
        <label for="version-ref"></label>
        <div><input id="version-ref" type="text" spellcheck="false" autocomplete="off" autocapitalize="none">
          <button type="submit"></button></div>
        <p class="version-hint"></p>
        <p role="status"></p>
      </form>
      <div class="version-list"></div>`;
    const find = selector => dialog.querySelector(selector);
    find('h2').textContent = ja ? 'バージョンを選ぶ' : 'Choose a version';
    find('.close-versions').ariaLabel = ja ? '閉じる' : 'Close';
    find('.close-versions').onclick = () => dialog.close();
    const status = find('[role=status]');
    const list = find('.version-list');
    const input = find('input');
    find('label').textContent = ja ? 'タグまたはコミットハッシュ' : 'Tag or commit hash';
    find('button[type=submit]').textContent = ja ? '開く' : 'Open';
    find('.version-hint').textContent = ja ? 'この一覧にないコミットやタグは、このページのソースを GitHub で開きます。' :
        'A commit or tag not listed here opens the source of this page on GitHub.';
    const copy = document.createElement('button');
    copy.type = 'button';
    copy.className = 'copy-permalink';
    copy.textContent = ja ? '固定URLをコピー' : 'Copy permalink';
    const pinned = hash.cloneNode(true);
    pinned.textContent = version + ' · ' + commit.slice(0, 8);
    find('.current-version').append(pinned, copy);
    document.body.append(dialog);
    dialog.addEventListener('keydown', event => event.stopPropagation());
    // Each choice of a version counts. One that a newer choice, typing or
    // closing the selector has superseded does not navigate when its data
    // arrives. The 'close' event comes later than close() itself, so a
    // choice made in the selector also needs the selector still open.
    let choice = 0;
    dialog.addEventListener('close', () => choice++);
    dialog.addEventListener('click', event => {
        if (event.target !== dialog) return;
        const box = dialog.getBoundingClientRect();
        if (event.clientX < box.left || event.clientX > box.right ||
            event.clientY < box.top || event.clientY > box.bottom) dialog.close();
    });

    const json = async url => {
        const response = await fetch(url, {cache: 'no-cache'});
        if (!response.ok) throw new Error('Missing version data');
        return response.json();
    };
    const unavailable = ja ? '版の情報を取得できません。再度お試しください。' :
        'Could not load version information. Please try again.';
    // The heading that the URL's fragment names, or the heading above the
    // element it names (such as a figure), as GitHub's id for it.
    function githubAnchor() {
        let id = '';
        try {
            id = decodeURIComponent(location.hash.slice(1));
        } catch {
            return '';
        }
        const main = document.querySelector('main');
        const target = id && document.getElementById(id);
        if (!main || !target || !main.contains(target)) return '';
        const seen = new Map();
        let anchor = '';
        for (const heading of main.querySelectorAll('h1, h2, h3, h4, h5, h6')) {
            if (heading !== target && !(heading.compareDocumentPosition(target) & Node.DOCUMENT_POSITION_FOLLOWING)) break;
            anchor = githubSlug(heading.textContent, seen);
        }
        return anchor;
    }
    // This page's source file at ref (a commit or a tag) on GitHub, at the
    // same heading; the repository tree at ref for a page without a source
    // file, such as a chapter page or the print page.
    function sourceURL(ref) {
        // mdBook writes the intro at the book root too. A 404 page shown at
        // a path outside the book has no source.
        const page = inBook && ['', 'index.html'].includes(pagePath) ? 'intro.html' : pagePath;
        const source = Object.hasOwn(docsBook.sources, page) ? docsBook.sources[page] : '';
        if (!source) return new URL('tree/' + ref, github);
        const url = new URL('blob/' + ref + '/' + source, github);
        url.hash = githubAnchor();
        return url;
    }
    // On main, the page at the deployed commit on GitHub; a release keeps its
    // own book, so its URL is the page on this site.
    copy.onclick = async () => {
        let url = sourceURL(commit);
        if (version !== 'main') {
            url = new URL(docsBook.lang + '/' + current, versionRoot);
            url.hash = location.hash;
        }
        try {
            await navigator.clipboard.writeText(url.href);
            status.textContent = ja ? '固定URLをコピーしました。' : 'Permalink copied.';
        } catch {
            // Clipboard API requires a secure context and browser permission.
            const field = document.createElement('input');
            field.readOnly = true;
            field.value = url.href;
            field.ariaLabel = ja ? '固定URL' : 'Permalink';
            status.replaceChildren(field);
            field.select();
        }
    };

    // v is a row of versions.json.
    async function change(v) {
        const mine = ++choice;
        const fromDialog = dialog.open;
        const live = () => mine === choice && (!fromDialog || dialog.open);
        try {
            const lang = v.languages.includes(docsBook.lang) ? docsBook.lang : v.languages[0];
            const root = new URL(v.path, siteRoot);
            let dest = new URL(lang + '/' + current, root);
            let exists = true;
            if (current) {
                const pages = await json(new URL('pages.json', root));
                exists = pages.pages.some(row => row[lang] === lang + '/' + current);
                if (!live()) return;
            }
            if (exists) dest.hash = location.hash;
            else dest = new URL(lang + '/?missing=page', root);
            if (lang !== docsBook.lang) dest.searchParams.set('missing', 'language');
            dialog.close();
            location.assign(dest.href);
        } catch {
            if (!live()) return;
            status.textContent = unavailable;
            if (!dialog.open) dialog.showModal();
        }
    }
    // The rows of versions.json, fetched once. After a failure they are
    // fetched again when the selector opens or a ref is submitted.
    let versionRows = null;
    const versions = () => versionRows ||= json(new URL('versions.json', siteRoot)).catch(error => {
        versionRows = null;
        throw error;
    });
    versions().catch(() => {});
    const missing = new URL(location.href).searchParams.get('missing');
    if (version !== 'main' || missing) {
        const note = document.createElement('aside');
        note.className = 'version-note';
        if (missing === 'page') {
            note.textContent = ja ? 'この版に同じ記事がないため、トップを表示しています。' :
                'This article is unavailable in this version. Showing its home page.';
        } else if (missing === 'language') {
            note.textContent = ja ? 'この版は日本語でのみ読めます。' : 'Only English is available in this version.';
        } else {
            note.textContent = ja ? version + ' のドキュメントです。' : 'Documentation for ' + version + '.';
        }
        if (version !== 'main') {
            const latest = document.createElement('a');
            latest.href = new URL(docsBook.lang + '/', siteRoot);
            latest.textContent = ja ? '最新版を開く' : 'View latest';
            latest.onclick = event => {
                event.preventDefault();
                change({path: '', languages: ['ja', 'en']});
            };
            note.append(latest);
        }
        document.querySelector('main')?.before(note);
    }

    function show(rows, value) {
        list.replaceChildren();
        for (const row of rows) {
            if (!row.version.toLowerCase().includes(value)) continue;
            const option = document.createElement('button');
            option.type = 'button';
            option.dataset.version = row.version;
            option.textContent = row.version === 'main' ? TEXT.main : row.label;
            if (row.version === version) option.setAttribute('aria-current', 'true');
            if (row === rows[1]) {
                const badge = document.createElement('span');
                badge.textContent = ja ? '最新リリース' : 'Latest release';
                option.append(badge);
            }
            const id = document.createElement('code');
            id.textContent = row.commit?.slice(0, 8);
            option.append(id);
            option.onclick = () => change(row);
            list.append(option);
        }
    }
    button.onclick = async () => {
        input.value = '';
        status.textContent = '';
        dialog.showModal();
        input.focus();
        const rows = await versions().catch(() => []);
        input.placeholder = (rows[1]?.version || 'main') + ' / ' + commit.slice(0, 8);
        show(rows, '');
        list.scrollTop = 0;
        if (!rows.length) status.textContent = unavailable;
    };
    const value = () => input.value.trim().toLowerCase();
    input.oninput = async () => {
        choice++;
        status.textContent = '';
        show(versionRows ? await versionRows.catch(() => []) : [], value());
    };
    // A tag or commit that has a book here opens it; any other commit or
    // release tag opens this page's source file at it on GitHub.
    find('form').onsubmit = async event => {
        event.preventDefault();
        const ref = value();
        const mine = ++choice;
        let rows;
        try {
            rows = await versions();
        } catch {
            // Without the list, a listed version would open on GitHub.
            if (mine === choice && dialog.open) status.textContent = unavailable;
            return;
        }
        if (mine !== choice || !dialog.open) return;
        const exact = rows.find(row => row.version === ref) ||
            (/^[0-9a-f]{7,40}$/.test(ref) && rows.find(row => row.commit?.startsWith(ref)));
        if (exact) return change(exact);
        if (!/^([0-9a-f]{7,40}|v\d+\.\d+\.\d+)$/.test(ref)) {
            status.textContent = ja ? 'タグ名か、7〜40桁のコミットハッシュを入力してください。' :
                'Enter a tag or a 7–40 digit hexadecimal commit hash.';
            return;
        }
        dialog.close();
        location.assign(sourceURL(ref).href);
    };
})();
