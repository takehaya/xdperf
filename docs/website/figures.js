// The underlying links open the original image without JavaScript.
(function () {
    'use strict';
    const links = document.querySelectorAll('.book-figure a');
    if (!links.length || !window.HTMLDialogElement) return;

    const ja = document.documentElement.lang === 'ja';
    const dialog = document.createElement('dialog');
    dialog.className = 'figure-viewer';
    dialog.innerHTML = `
        <div class="figure-tools">
            <strong></strong>
            <button type="button" aria-label="${ja ? '縮小' : 'Zoom out'}">−</button>
            <button type="button">${ja ? '幅に合わせる' : 'Fit width'}</button>
            <button type="button" aria-label="${ja ? '拡大' : 'Zoom in'}">+</button>
            <button type="button" aria-label="${ja ? '閉じる' : 'Close'}" autofocus>×</button>
        </div>
        <div class="figure-scroll" tabindex="0"><img alt=""></div>`;
    document.body.append(dialog);
    const [minus, fit, plus, close] = dialog.querySelectorAll('button');
    const frame = dialog.querySelector('.figure-scroll');
    const image = frame.querySelector('img');

    function resize(width) {
        // Keep the same detail under the centre of the viewport.
        const x = (frame.scrollLeft + frame.clientWidth / 2) / (image.width || 1);
        const y = (frame.scrollTop + frame.clientHeight / 2) / (image.width || 1);
        const limit = Math.max(3200, frame.clientWidth * 2);
        image.width = Math.round(Math.min(limit, Math.max(width, frame.clientWidth)));
        minus.disabled = image.width <= frame.clientWidth;
        plus.disabled = image.width >= limit;
        frame.scrollTo(x * image.width - frame.clientWidth / 2,
                       y * image.width - frame.clientHeight / 2);
    }

    minus.onclick = () => resize(image.width / 1.5);
    plus.onclick = () => resize(image.width * 1.5);
    fit.onclick = () => resize(frame.clientWidth);
    close.onclick = () => dialog.close();
    dialog.addEventListener('click', event => {
        if (event.target === dialog) dialog.close();
    });
    // Panning a zoomed diagram should not open mdBook's sidebar.
    dialog.addEventListener('touchstart', event => event.stopPropagation(), { passive: true });
    dialog.addEventListener('touchmove', event => event.stopPropagation(), { passive: true });
    dialog.addEventListener('keydown', event => {
        // In particular, prevent mdBook from switching chapters on arrow keys.
        event.stopPropagation();
        if (event.key === '+') plus.click();
        if (event.key === '-') minus.click();
    });

    for (const link of links) {
        link.setAttribute('aria-haspopup', 'dialog');
        link.title = ja ? '図を拡大' : 'Enlarge figure';
        link.addEventListener('click', event => {
            if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
            event.preventDefault();
            const figure = link.closest('figure');
            const source = figure.querySelector('img');
            const number = figure.querySelector('.fig-num').textContent;
            dialog.querySelector('strong').textContent = number;
            dialog.setAttribute('aria-label', number);
            image.src = source.src;
            image.alt = source.alt;
            dialog.showModal();
            resize(Math.max(960, source.naturalWidth));
            frame.scrollTo(0, 0);
        });
    }
})();
