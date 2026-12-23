// Language switch and version selector in the menu bar. build.py prepends
// `const docsBook`: the version and language of this book, the languages of
// this version, the site root relative to the version root, and the map from
// the pages of this book to the same pages in the other language's book.
// Each version keeps its books in <version root>/<language>/.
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
    const pagePath = location.pathname.startsWith(bookRoot.pathname)
        ? location.pathname.slice(bookRoot.pathname.length)
        : '';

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
            const target = docsBook.pages[pagePath] || '';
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
    const isCommit = version === commit;
    const slug = isCommit ? commit.slice(0, 8) : version;
    const repo = 'https://github.com/takehaya/Vinbero/commit/';
    const current = pagePath === 'index.html' || pagePath === '404.html' ? '' : pagePath;
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'version-select';
    button.setAttribute('aria-haspopup', 'dialog');
    button.setAttribute('aria-label', TEXT.version + ' (' + slug + ')');
    button.title = TEXT.version;
    button.textContent = slug;
    const hash = document.createElement('a');
    hash.href = repo + commit;
    hash.textContent = commit.slice(0, 8);
    hash.className = 'commit-hash';
    hash.title = (ja ? 'GitHub でコミットを開く ' : 'Open commit on GitHub ') + commit;
    if (!isCommit) controls.prepend(hash);
    controls.prepend(button);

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
    const copy = document.createElement('button');
    copy.type = 'button';
    copy.className = 'copy-permalink';
    copy.textContent = ja ? '固定URLをコピー' : 'Copy permalink';
    const pinned = hash.cloneNode(true);
    pinned.textContent = (isCommit ? '' : version + ' · ') + commit.slice(0, 8);
    find('.current-version').append(pinned, copy);
    document.body.append(dialog);
    dialog.addEventListener('keydown', event => event.stopPropagation());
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
    function commitURL(sha, language, path) {
        return new URL('commit/' + sha + '/' + language + '/' + path, siteRoot);
    }
    copy.onclick = async () => {
        const url = commitURL(commit, docsBook.lang, current);
        url.hash = location.hash;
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

    // v is a row of versions.json, or an archived commit: an archived
    // version names its catalogue, the pages of each language in it.
    async function change(v) {
        try {
            const index = v.archive
                ? await json(new URL('history/catalogue-' + v.catalogue + '.json', siteRoot)) : null;
            const languages = index ? Object.keys(index.books) : v.languages;
            const lang = languages.includes(docsBook.lang) ? docsBook.lang : languages[0];
            const root = new URL(v.path, siteRoot);
            let dest = new URL(lang + '/' + current, root);
            let exists = true;
            if (current && index) {
                exists = Object.hasOwn(index.books[lang], current);
            } else if (current) {
                const pages = await json(new URL('pages.json', root));
                exists = pages.pages.some(row => row[lang] === lang + '/' + current);
            }
            if (exists) dest.hash = location.hash;
            else dest = new URL(lang + '/?missing=page', root);
            if (lang !== docsBook.lang) dest.searchParams.set('missing', 'language');
            dialog.close();
            location.assign(dest.href);
        } catch {
            status.textContent = unavailable;
            if (!dialog.open) dialog.showModal();
        }
    }
    const versions = json(new URL('versions.json', siteRoot)).catch(() => []);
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
            note.textContent = ja ? slug + ' のドキュメントです。' : 'Documentation for ' + slug + '.';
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
        const rows = await versions;
        input.placeholder = (rows[1]?.version || 'main') + ' / ' + commit.slice(0, 8);
        show(rows, '');
        list.scrollTop = 0;
        if (!rows.length) status.textContent = unavailable;
    };
    const value = () => input.value.trim().toLowerCase();
    input.oninput = async () => {
        status.textContent = '';
        show(await versions, value());
    };
    find('form').onsubmit = async event => {
        event.preventDefault();
        const ref = value();
        const exact = (await versions).find(row => row.version === ref);
        if (exact) return change(exact);
        if (!/^[0-9a-f]{7,40}$/.test(ref)) {
            status.textContent = ja ? 'タグ名か、7〜40桁のコミットハッシュを入力してください。' :
                'Enter a tag or a 7–40 digit hexadecimal commit hash.';
            return;
        }
        try {
            const commits = await json(new URL('commits.json', siteRoot));
            const matches = Object.keys(commits).filter(sha => sha.startsWith(ref));
            if (!dialog.open || ref !== value()) return;
            if (matches.length === 0) {
                status.textContent = ja ? 'このコミットに公開済みのドキュメントが見つかりません。' :
                    'No published documentation was found for this commit.';
            } else if (matches.length > 1) {
                status.textContent = ja ? '複数のコミットが一致します。桁数を増やしてください。' :
                    'Several commits match. Enter more digits.';
            } else {
                const sha = matches[0];
                await change({path: 'commit/' + sha + '/', archive: true, catalogue: commits[sha]});
            }
        } catch {
            status.textContent = unavailable;
        }
    };
})();
