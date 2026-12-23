// The archive reader. It runs in the site's 404.html, which GitHub Pages
// serves for every path without a file, so a commit permalink
// (<site>/commit/<sha>/<lang>/<page>) and a release read from the archive
// (<site>/<tag>/<lang>/<page>) have no file of their own. The reader finds
// the revision's catalogue through commits.json or versions.json and loads
// the one article asked for. Any other path gets the book's own 404 page.
// All inputs are generated locally from the public tree by history.py.
(function () {
    'use strict';
    const site = new URL(document.currentScript.dataset.root, location.href);
    const github = 'https://github.com/takehaya/Vinbero/';
    // Where to read the page if the reader cannot show it.
    let original = github;
    let route = '';
    if (location.pathname.startsWith(site.pathname)) {
        route = location.pathname.slice(site.pathname.length);
        try {
            route = decodeURIComponent(route);
        } catch {
            // Keep a malformed escape: it names no page, but the path still names a book.
        }
    }
    const get = async (url, options) => {
        const response = await fetch(url, options);
        if (!response.ok) throw new Error('Missing archive data: ' + url);
        return response.json();
    };
    // Each deployment changes commits.json and versions.json, so ask the
    // server for them; catalogues and articles are named by their content.
    const fresh = {cache: 'no-cache'};

    // The book's own 404 page, in the language the path names, shown at
    // this URL as if Pages had served it.
    async function notFound() {
        const lang = /^(?:commit\/[^/]+\/|v\d[^/]*\/)?en(\/|$)/.test(route) ? 'en' : 'ja';
        const response = await fetch(new URL(lang + '/404.html', site));
        if (!response.ok) throw new Error('Missing 404 page');
        const page = await response.text();
        document.open();
        document.write(page);
        document.close();
    }

    // The version, commit and catalogue that ref names: commit/<hash>, the
    // hash full or a unique prefix, or the tag of a release read from the
    // archive.
    async function revision(ref) {
        if (!ref.startsWith('commit/')) {
            const versions = await get(new URL('versions.json', site), fresh);
            return versions.find(row => row.archive && row.version === ref) || null;
        }
        const prefix = ref.slice('commit/'.length);
        const commits = await get(new URL('commits.json', site), fresh);
        const matches = Object.keys(commits).filter(sha => sha.startsWith(prefix));
        if (matches.length !== 1) return null;
        const [commit] = matches;
        return {version: commit, commit, catalogue: commits[commit]};
    }

    async function open() {
        const [, ref, rest = ''] = route.match(/^(commit\/[0-9a-f]{7,40}|v\d+\.\d+\.\d+)(?:\/(.*))?$/) || [];
        const [, lang, name = ''] = rest.match(/^(ja|en)(?:\/(.*))?$/) || [];
        // The root of a version is '', index.html or, as Pages serves files, index.
        if (!ref || (!lang && !['', 'index.html', 'index'].includes(rest))) return notFound();
        // Fetch the layout of the book while the revision is looked up. It
        // names the scripts of the current books, which change with them.
        const layoutData = lang ? get(new URL('history/' + lang + '.json', site), fresh) : null;
        layoutData?.catch(() => {});
        const found = await revision(ref);
        if (!found) return notFound();
        const {version, commit} = found;
        original = github + 'tree/' + commit;
        if (ref.startsWith('commit/') && ref !== 'commit/' + commit) {
            // A short hash: the same URL under the full hash. The rest of the
            // path stays as it came, still escaped.
            const [, , ...rest] = location.pathname.slice(site.pathname.length).split('/');
            const path = ['commit', commit, ...rest].join('/');
            return location.replace(new URL(path, site).href + location.search + location.hash);
        }
        const versionRoot = new URL(ref + '/', site);
        const {books, parts, diagrams, figures, translations} =
            await get(new URL('history/catalogue-' + found.catalogue + '.json', site));
        if (!lang) {
            // Like the root page of a version: English first.
            const first = Object.hasOwn(books, 'en') ? 'en' : Object.keys(books)[0];
            return location.replace(new URL(first + '/', versionRoot).href + location.search + location.hash);
        }
        const pages = books[lang];
        if (!pages) return notFound();
        let file = name;
        if (file && !file.endsWith('.html') && (file === 'index' || Object.hasOwn(pages, file + '.html'))) {
            // Pages serves a file for its name without .html: show the same URL
            // as the books do, so that the switches find the page.
            file += '.html';
            history.replaceState(null, '', new URL(file, new URL(lang + '/', versionRoot)).href + location.search + location.hash);
        }
        const page = file === '' || file === 'index.html' ? 'intro.html' : file;
        if (!Object.hasOwn(pages, page)) return notFound();
        const [title, source, digest] = pages[page];
        if (digest) original = github + 'blob/' + commit + '/' + source;
        const html = document.documentElement;
        html.lang = lang;
        document.title = title + ' · ' + version.slice(0, 12) + ' · Vinbero';
        const ja = lang === 'ja';
        const bookRoot = new URL(lang + '/', versionRoot);
        const theme = new URL(lang + '/', site);
        const layout = await layoutData;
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
        // mdBook numbers a heading id that repeats anywhere on its print page
        // (overview, overview-1, ...), but each archived article was rendered
        // alone. Number the ids again across the articles in the same way, so
        // that a link into the books' print page finds the same heading.
        const seen = new Map();
        const slug = text => [...text.trim().replace(/^#+/, '').trim()].map(ch =>
            /[\p{Alphabetic}\p{N}_-]/u.test(ch) ? ch.replace(/[A-Z]/, c => c.toLowerCase())
                : /\p{White_Space}/u.test(ch) ? '-' : '').join('');
        const renumber = fragment => {
            const moved = new Map();
            for (const heading of fragment.querySelectorAll('h1, h2, h3, h4, h5, h6')) {
                const anchor = heading.querySelector('a.header');
                const base = anchor ? slug(anchor.textContent) : '';
                // An id that mdBook did not derive from the text keeps its name.
                if (!base || !heading.id.startsWith(base) ||
                    !/^(-\d+)?$/.test(heading.id.slice(base.length))) continue;
                const count = seen.get(base) || 0;
                seen.set(base, count + 1);
                const id = count ? base + '-' + count : base;
                moved.set(heading.id, id);
                heading.id = id;
                anchor.setAttribute('href', '#' + id);
            }
            for (const link of fragment.querySelectorAll('a[href^="#"]:not(.header)')) {
                const id = moved.get(link.getAttribute('href').slice(1));
                if (id !== undefined) link.setAttribute('href', '#' + id);
            }
        };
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
            if (printing) renumber(template.content);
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
    }

    open().catch(error => {
        console.error('Cannot open the archived article', error);
        // Keep a page that is already shown; otherwise point to GitHub.
        if (document.getElementById('body-container')) return;
        const box = document.createElement('div');
        box.id = 'fallback';
        const message = document.createElement('p');
        message.textContent = 'このページを開けませんでした。 / This page could not be opened.';
        const link = document.createElement('a');
        link.href = original;
        link.textContent = 'GitHub';
        box.append(message, link);
        document.body.replaceChildren(box);
    });
})();
