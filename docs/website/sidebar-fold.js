// Parts start open and chapters start closed. Remember a reader's changes,
// but always reveal the current page, including URLs with a fragment.
(function () {
    'use strict';
    function preferences(key) {
        try {
            return new Set(JSON.parse(localStorage.getItem(key) || '[]'));
        } catch (e) {
            return new Set();
        }
    }

    // Make long chapters navigable on small screens as well as on desktop.
    function pageContents() {
        const title = document.querySelector('main > h1');
        const headings = document.querySelectorAll('main > h2[id]');
        if (!title || headings.length < 4 || location.pathname.endsWith('/print.html')) return;

        const contents = document.createElement('details');
        contents.className = 'page-contents';
        const summary = document.createElement('summary');
        summary.textContent = document.documentElement.lang === 'ja' ? 'このページの目次' : 'On this page';
        const list = document.createElement('ul');
        for (const heading of headings) {
            const item = document.createElement('li');
            const link = document.createElement('a');
            link.href = '#' + heading.id;
            link.textContent = heading.textContent;
            item.append(link);
            list.append(item);
        }
        contents.append(summary, list);
        title.after(contents);
    }

    function pageMeta(sidebar, active) {
        const title = document.querySelector('main > h1');
        if (!title || document.querySelector('.docs-home') ||
            location.pathname.endsWith('/print.html') ||
            location.pathname.endsWith('/404.html')) {
            return;
        }

        if (active) {
            const ancestors = [];
            let section = active.closest('ol.section');
            while (section && sidebar.contains(section)) {
                const prev = section.parentElement?.previousElementSibling;
                if (!prev?.classList.contains('chapter-item')) break;
                const link = prev.querySelector('a[href]');
                const label = (link || prev.firstElementChild)?.textContent.trim();
                if (label) {
                    const href = link ? (link.getAttribute('href') || link.href) : null;
                    ancestors.push({ label, href });
                }
                section = prev.closest('ol.section');
            }
            if (ancestors.length) {
                ancestors.reverse();
                const nav = document.createElement('nav');
                nav.className = 'page-breadcrumb';
                nav.setAttribute('aria-label', 'Breadcrumb');
                ancestors.forEach(function (crumb, index) {
                    if (index > 0) {
                        const sep = document.createElement('span');
                        sep.setAttribute('aria-hidden', 'true');
                        sep.textContent = ' / ';
                        nav.append(sep);
                    }
                    const el = document.createElement(crumb.href ? 'a' : 'span');
                    if (crumb.href) el.href = crumb.href;
                    el.textContent = crumb.label;
                    nav.append(el);
                });
                title.before(nav);
            }
        }

        if (typeof docsBook === 'object' && docsBook && docsBook.sources) {
            const bookRoot = new URL((typeof path_to_root === 'string' && path_to_root) || '.', document.baseURI);
            const inBook = location.pathname.startsWith(bookRoot.pathname);
            let pagePath = inBook ? location.pathname.slice(bookRoot.pathname.length) : '';
            try {
                pagePath = decodeURIComponent(pagePath);
            } catch (e) {
                // A malformed escape names no page.
            }
            if (['index', '404'].includes(pagePath) || Object.hasOwn(docsBook.sources, pagePath + '.html')) {
                pagePath += '.html';
            }
            if (inBook && (pagePath === '' || pagePath === 'index.html')) {
                pagePath = 'intro.html';
            }
            if (pagePath !== 'intro.html' && Object.hasOwn(docsBook.sources, pagePath)) {
                const ref = docsBook.version && docsBook.version !== 'main'
                    ? docsBook.version
                    : (docsBook.commit || 'main');
                const source = docsBook.sources[pagePath];
                const footer = document.createElement('footer');
                footer.className = 'page-source-footer';
                const link = document.createElement('a');
                link.href = 'https://github.com/takehaya/Vinbero/blob/' + ref + '/' + source;
                link.textContent = (document.documentElement.lang || docsBook.lang) === 'ja'
                    ? 'GitHub でこのページのソースを見る'
                    : 'View page source on GitHub';
                footer.append(link);
                title.parentElement.append(footer);
            }
        }
    }

    function init() {
        pageContents();
        const sidebar = document.getElementById('sidebar');
        if (!sidebar) return;

        const home = document.createElement('a');
        home.className = 'book-home';
        home.href = path_to_root + 'index.html';
        home.setAttribute('aria-label', document.querySelector('.menu-title').textContent);
        sidebar.prepend(home);

        const closedKey = 'vinbero-docs-collapsed';
        const openKey = 'vinbero-docs-expanded';
        const closed = preferences(closedKey);
        const open = preferences(openKey);
        const active = sidebar.querySelector('a.active') ||
            [...sidebar.querySelectorAll('.chapter a[href]')].find(
                a => a.pathname === location.pathname || a.pathname === location.pathname + '.html'
            );
        if (active) {
            active.classList.add('active');
            active.setAttribute('aria-current', 'page');
        }
        pageMeta(sidebar, active);

        for (const toggle of sidebar.querySelectorAll('li.chapter-item > a.toggle')) {
            const item = toggle.parentElement;
            const label = item.firstElementChild.textContent.trim();
            const part = item.parentElement.classList.contains('chapter');
            const stored = part ? closed : open;
            const defaultExpanded = part;
            // The nested list is in the next sibling, not inside the item.
            const current = item.contains(active) || item.nextElementSibling?.contains(active);
            item.classList.toggle('expanded', current || (part ? !closed.has(label) : open.has(label)));
            toggle.setAttribute('role', 'button');
            toggle.setAttribute('aria-label', label);
            toggle.setAttribute('aria-expanded', item.classList.contains('expanded'));
            toggle.addEventListener('keydown', function (event) {
                if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault();
                    toggle.click();
                }
            });
            toggle.addEventListener('click', function () {
                // mdBook's own handler has already toggled the class.
                const expanded = item.classList.contains('expanded');
                toggle.setAttribute('aria-expanded', expanded);
                if (expanded === defaultExpanded) {
                    stored.delete(label);
                } else {
                    stored.add(label);
                }
                try {
                    localStorage.setItem(part ? closedKey : openKey, JSON.stringify([...stored]));
                } catch (e) {
                    // Without storage the choice lasts for this page only.
                }
            });
        }
        active?.scrollIntoView({ block: 'nearest' });
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
