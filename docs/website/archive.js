// A static archive entry loads one commit's catalogue and one shared article.
// All inputs are generated locally from the public tree by history.py.
(async function () {
    'use strict';
    const {version, commit, root, page} = document.currentScript.dataset;
    const site = new URL(root, location.href);
    const lang = document.documentElement.lang;
    const ja = lang === 'ja';
    const versionRoot = new URL(version === commit ? 'commit/' + commit + '/' : version + '/', site);
    const bookRoot = new URL(lang + '/', versionRoot);
    const theme = new URL(lang + '/', site);
    const github = 'https://github.com/takehaya/Vinbero/';
    const get = async url => {
        const response = await fetch(url);
        if (!response.ok) throw new Error('Missing archive data: ' + url);
        return response.json();
    };
    const [layout, {books, parts, diagrams, figures, translations}] = await Promise.all([
        get(new URL('history/' + lang + '.json', site)),
        get(new URL('archive.json', versionRoot)),
    ]);
    const pages = books[lang];
    const [title, , digest] = pages[page];
    const target = new Map();
    for (const [language, articles] of Object.entries(books)) {
        for (const [name, [, path]] of Object.entries(articles)) {
            if (path !== 'README.md') target.set(path, new URL(language + '/' + name, versionRoot));
        }
    }
    const styles = layout.styles.map(name => new Promise(resolve => {
        const link = document.createElement('link');
        link.rel = 'stylesheet';
        link.href = new URL(name, theme);
        if (name === 'css/print.css') link.media = 'print';
        link.onload = link.onerror = resolve;
        document.head.append(link);
    }));
    const load = async name => {
        const [, source, id] = pages[name];
        const body = await get(new URL('history/' + id + '.json', site));
        return {name, body, source};
    };
    const printing = page === 'print.html';
    const articles = printing ? Object.keys(pages).filter(name => pages[name][2]) : digest ? [page] : [];
    const contents = await Promise.all(articles.map(load));
    const shell = document.createElement('div');
    shell.id = 'body-container';
    shell.innerHTML = layout.body;
    const main = shell.querySelector('main');
    const menu = shell.querySelector('.sidebar-scrollbox');
    menu.classList.add('archive-toc');
    const list = document.createElement('ol');
    list.className = 'chapter';
    menu.append(list);

    const other = books[ja ? 'en' : 'ja'] || {};
    const matches = translations[lang] || {};
    for (const [name, [label]] of Object.entries(pages)) {
        if (Object.hasOwn(other, name)) matches[name] = name;
        if (name === 'print.html') continue;
        const part = parts?.[lang]?.[name];
        if (part) {
            const heading = document.createElement('li');
            heading.className = 'chapter-item';
            const title = document.createElement('div');
            title.textContent = part;
            heading.append(title);
            list.append(heading);
        }
        const item = document.createElement('li');
        item.className = 'chapter-item affix';
        if (/^part\d+-ch\d+\.html$/.test(name)) item.classList.add('archive-chapter');
        const link = document.createElement('a');
        link.href = new URL(name, bookRoot);
        link.textContent = label;
        if (name === page) link.className = 'active';
        item.append(link);
        list.append(item);
    }
    // Older trees often have no language-specific README.
    if (!contents.length) {
        const heading = document.createElement('h1');
        heading.textContent = title;
        const links = list.cloneNode(true);
        links.firstElementChild.remove();
        links.className = '';
        main.append(heading, links);
    }
    for (const {name, body, source} of contents) {
        // Parse inertly. Only known presentation elements and attributes
        // from the generated fragments enter the live book.
        const template = document.createElement('template');
        template.innerHTML = body;
        const safe = new Set(('p h1 h2 h3 h4 h5 h6 a img source picture div i em span strong small ' +
            'br hr pre code ul ol li dl dt dd blockquote table thead tbody td tr th figure figcaption ' +
            'sup sub del s kbd b details summary').split(' '));
        for (const el of template.content.querySelectorAll('*')) {
            if (!safe.has(el.localName)) {
                el.replaceWith(...el.childNodes);
                continue;
            }
            for (const attr of [...el.attributes]) {
                const {name, value} = attr;
                if (/^(id|class|title|alt|width|height|loading|media|aria-hidden|colspan|rowspan|start)$/.test(name)) continue;
                el.removeAttribute(name);
                if (!['href', 'src', 'srcset'].includes(name)) continue;
                if (name === 'href' && value.startsWith('#')) {
                    el.setAttribute(name, value);
                    continue;
                }
                // An image is found by its file name, without query or fragment.
                const image = url => {
                    const name = url.split(/[?#]/)[0].split('/').pop();
                    try {
                        return diagrams[decodeURIComponent(name)];
                    } catch {
                        return diagrams[name];
                    }
                };
                if (name === 'srcset') {
                    const candidates = value.trim().split(/(?<=\d[wx]),\s*|,\s+/).map(candidate => {
                        const [url, ...rest] = candidate.trim().split(/\s+/);
                        const found = image(url);
                        return found && [new URL('history/' + found, site).href, ...rest].join(' ');
                    });
                    if (candidates.every(Boolean)) el.setAttribute(name, candidates.join(', '));
                    continue;
                }
                const asset = image(value);
                if (asset) {
                    el.setAttribute(name, new URL('history/' + asset, site));
                } else if (name === 'href') {
                    if (/^(https?:\/\/|mailto:)/i.test(value)) {
                        el.href = value;
                        continue;
                    }
                    // mdBook turns .md into .html, but these relative links
                    // still originate at the Markdown file in the Git tree.
                    const url = new URL(value, 'https://repo.invalid/' + source);
                    if (url.origin !== 'https://repo.invalid') continue;
                    const path = decodeURIComponent(url.pathname.slice(1)).replace(/\.html$/, '.md');
                    // As in the books, a directory is code, except under docs/.
                    const local = target.get(path) || (path.startsWith('docs/')
                        ? target.get(path.replace(/\/?$/, '/README.md')) : undefined);
                    const type = /\.\w+$/.test(path) ? 'blob' : 'tree';
                    el.href = (local || github + type + '/' + commit + '/' + path) + url.hash;
                }
            }
        }
        for (const el of template.content.querySelectorAll('.fig-num, a[href^="#fig-"]')) {
            const caption = el.classList.contains('fig-num');
            const key = caption ? el.closest('figure').id.slice(4) : el.getAttribute('href').slice(5);
            const fig = figures[lang]?.[key];
            if (!fig) continue;
            const [name, number] = fig;
            if (caption) el.textContent = (ja ? '図 ' : 'Figure ') + number;
            else {
                if (el.textContent === key) el.textContent = number;
                if (page !== name && !printing) el.href = new URL(name + '#fig-' + key, bookRoot);
            }
        }
        main.append(template.content);
    }

    shell.querySelector('#print-button').parentElement.href = new URL('print.html', bookRoot);
    const search = shell.querySelector('#search-toggle');
    search.title = search.ariaLabel = ja ? 'この版の記事を探す' : 'Find an article in this version';
    const filter = document.createElement('input');
    filter.type = 'search';
    filter.placeholder = filter.ariaLabel = search.title;
    filter.className = 'article-filter';
    menu.prepend(filter);
    filter.addEventListener('input', () => {
        for (const li of list.children) {
            li.hidden = !li.textContent.toLowerCase().includes(filter.value.toLowerCase());
        }
    });
    filter.addEventListener('keydown', event => {
        event.stopPropagation();
        if (event.key === 'Enter') list.querySelector('li:not([hidden]) a')?.click();
    });
    const toggle = shell.querySelector('#sidebar-toggle');
    search.onclick = () => {
        if (toggle.getAttribute('aria-expanded') !== 'true') toggle.click();
        filter.focus();
    };
    let visible = window.innerWidth >= 1080;
    try {
        if (localStorage.getItem('mdbook-sidebar') === 'hidden') visible = false;
    } catch {
        // Use the viewport default if storage is unavailable.
    }
    const html = document.documentElement;
    html.classList.toggle('sidebar-hidden', !visible);
    html.classList.toggle('sidebar-visible', visible);
    shell.querySelector('#sidebar-toggle-anchor').checked = visible;
    shell.querySelector('#sidebar').setAttribute('aria-hidden', String(!visible));
    toggle.setAttribute('aria-expanded', String(visible));
    shell.querySelector('#git-repository-button').parentElement.href = github + 'tree/' + commit;
    window.path_to_root = bookRoot.href;
    window.playground_copyable = true;
    window.archiveBook = {version, commit, lang, languages: Object.keys(books),
        siteRoot: site.href, pages: matches};
    await Promise.all(styles);
    document.body.replaceChildren(shell);
    await Promise.all(layout.scripts.map(name => new Promise((resolve, reject) => {
        const script = document.createElement('script');
        script.src = new URL(name, theme);
        script.async = false;
        script.onload = resolve;
        script.onerror = reject;
        document.body.append(script);
    })));
    if (printing) window.print();
    if (location.hash) document.getElementById(decodeURIComponent(location.hash.slice(1)))?.scrollIntoView();
})().catch(error => console.error('Cannot open the archived article', error));
