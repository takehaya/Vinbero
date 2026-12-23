// Draw the <pre class="mermaid"> blocks that build.py makes from Mermaid
// code blocks. build.py prepends `const mermaidScript`: the vendored Mermaid
// build relative to this script, which the site keeps once at its root.
// Pages without a diagram never load it. A diagram follows the mdBook
// theme, and is drawn again when the reader picks another theme. Printing,
// which print.html and the archive reader start by themselves, waits until
// the diagrams are drawn.
(function () {
    'use strict';
    const script = document.currentScript;
    const blocks = [...document.querySelectorAll('pre.mermaid')];
    if (!blocks.length || !script) return;

    const sources = new Map(blocks.map(block => [block, block.textContent]));
    const DARK = ['coal', 'navy', 'ayu'];
    const dark = () => DARK.some(name => document.documentElement.classList.contains(name));
    let drawnDark = null;
    let drawing = Promise.resolve();

    function draw() {
        const isDark = dark();
        if (isDark === drawnDark) return drawing;
        drawnDark = isDark;
        drawing = drawing.then(async () => {
            window.mermaid.initialize({
                startOnLoad: false,
                securityLevel: 'strict',
                theme: isDark ? 'dark' : 'default',
                fontFamily: getComputedStyle(document.body).fontFamily,
            });
            for (const [block, source] of sources) {
                block.removeAttribute('data-processed');
                block.textContent = source;
            }
            try {
                await window.mermaid.run({nodes: blocks, suppressErrors: true});
            } catch (error) {
                console.error('Cannot draw a Mermaid diagram', error);
            }
        });
        return drawing;
    }

    let loaded;
    const ready = new Promise(resolve => { loaded = resolve; });
    const print = window.print;
    window.print = () => ready.then(() => print.call(window));

    const loader = document.createElement('script');
    loader.src = new URL(mermaidScript, script.src).href;
    loader.onload = () => {
        draw().then(loaded);
        new MutationObserver(draw).observe(document.documentElement, {
            attributes: true,
            attributeFilter: ['class'],
        });
    };
    loader.onerror = () => {
        console.error('Cannot load Mermaid from ' + loader.src);
        loaded();
    };
    document.head.append(loader);
})();
