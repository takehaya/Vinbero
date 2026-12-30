// mdBook 0.4's English tokenizer drops Japanese words. Search the original
// sections already in its document store, retaining the standard result UI.
if (document.documentElement.lang === 'ja' && window.elasticlunr) {
    const index = window.elasticlunr.Index.prototype;
    const search = index.search;
    const norm = s => (s || '').normalize('NFKC').toLowerCase();
    const countHits = (text, word, limit) => {
        let count = 0;
        let pos = 0;
        while (count < limit && (pos = text.indexOf(word, pos)) !== -1) {
            count++;
            pos += word.length;
        }
        return count;
    };
    index.search = function (query, options) {
        if (!/[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}！-～]/u.test(query)) {
            return search.call(this, query, options);
        }
        const normQuery = norm(query).trim();
        const words = normQuery.split(/\s+/).filter(Boolean);
        if (!words.length) return [];
        const results = [];
        for (const [ref, doc] of Object.entries(this.documentStore.docs)) {
            const normTitle = norm(doc.title);
            const normBody = norm(doc.body);
            if (!words.every(word => normTitle.includes(word) || normBody.includes(word))) continue;
            const titleHits = words.filter(word => normTitle.includes(word)).length;
            let bodyScore = 0;
            for (const word of words) {
                bodyScore += countHits(normBody, word, 5);
            }
            const score = titleHits * 10 + (normTitle.startsWith(normQuery) ? 4 : 0) + bodyScore;
            results.push({ref, doc, score});
        }
        return results.sort((a, b) => b.score - a.score);
    };
    document.getElementById('searchbar').placeholder = '見出しと本文を検索';
}

const searchField = document.getElementById('searchbar');
if (searchField) {
    searchField.setAttribute('aria-label', document.documentElement.lang === 'ja' ?
        'ドキュメントを検索' : 'Search documentation');
    document.getElementById('searchresults-header')?.setAttribute('role', 'status');
}

// mdBook picks a sidebar layout at page load. Close it when the viewport
// narrows, then restore the reader's desktop choice when it widens.
(() => {
    const toggle = document.getElementById('sidebar-toggle');
    const open = document.getElementById('sidebar-toggle-anchor');
    const sidebar = document.getElementById('sidebar');
    if (!toggle || !open || !sidebar) return;
    const desktop = matchMedia('(min-width: 1080px)');
    let preferred = desktop.matches ? open.checked : true;
    if (!desktop.matches) {
        try { preferred = localStorage.getItem('mdbook-sidebar') !== 'hidden'; } catch {}
    }
    function sync() {
        sidebar.inert = !open.checked;
        toggle.setAttribute('aria-expanded', open.checked);
        sidebar.setAttribute('aria-hidden', !open.checked);
        if (desktop.matches) preferred = open.checked;
        else {
            // A phone menu toggle should not change the desktop preference.
            try { localStorage.setItem('mdbook-sidebar', preferred ? 'visible' : 'hidden'); } catch {}
        }
    }
    sidebar.inert = !open.checked;
    open.addEventListener('change', sync);
    desktop.addEventListener('change', () => {
        if (open.checked !== (desktop.matches && preferred)) toggle.click();
    });
    toggle.tabIndex = 0;
    toggle.setAttribute('role', 'button');
    toggle.addEventListener('keydown', event => {
        if (event.key === 'Enter' || event.key === ' ') {
            event.preventDefault();
            toggle.click();
        }
    });
})();

// A link from the opening diagram selects one of the five stops. Keep the
// selected stop in the address and in the translated edition's link.
const walk = document.querySelector('.walk');
if (walk) {
    walk.addEventListener('keydown', event => {
        if (event.key === 'ArrowLeft' || event.key === 'ArrowRight') event.stopPropagation();
    });
    const translation = document.querySelector('.lang-switch a[hreflang]');
    function selectHop() {
        const target = document.getElementById(location.hash.slice(1));
        const hop = target?.parentElement === walk && target.querySelector('input[name="hop"]');
        if (hop) hop.checked = true;
        if (translation) translation.hash = hop ? target.id : '';
    }
    selectHop();
    window.addEventListener('hashchange', selectHop);
    walk.addEventListener('change', event => {
        if (event.target.name !== 'hop') return;
        const id = event.target.parentElement.id;
        if (translation) translation.hash = id;
        try { history.replaceState(history.state, '', '#' + id); } catch {}
    });
}

// mdBook removes the theme stored in localStorage. Another tab may have
// changed that value since this tab loaded, leaving two palettes active.
const themes = document.getElementById('theme-list');
themes?.addEventListener('click', event => {
    const chosen = event.target.closest('button.theme');
    if (!chosen) return;
    for (const option of themes.querySelectorAll('button.theme')) {
        if (option !== chosen) document.documentElement.classList.remove(option.id);
    }
});
