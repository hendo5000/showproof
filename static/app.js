/* ShowProof interactions: media viewer, flash dismissal, copy buttons. */
(() => {
    "use strict";

    /* ---------- Media viewer ---------- */
    const viewer = document.getElementById("viewer");
    if (viewer && typeof viewer.showModal === "function") {
        const slides = Array.from(viewer.querySelectorAll("[data-slide]"));
        const counter = viewer.querySelector("[data-viewer-count]");
        const prev = viewer.querySelector("[data-viewer-prev]");
        const next = viewer.querySelector("[data-viewer-next]");
        const close = viewer.querySelector("[data-viewer-close]");
        let current = 0;

        const pauseAll = () => {
            slides.forEach((slide) => {
                slide.querySelectorAll("video").forEach((video) => video.pause());
            });
        };

        const show = (index) => {
            if (!slides.length) return;
            current = (index + slides.length) % slides.length;
            slides.forEach((slide, i) => {
                slide.classList.toggle("is-active", i === current);
                slide.setAttribute("aria-hidden", i === current ? "false" : "true");
            });
            if (counter) counter.textContent = `${current + 1} / ${slides.length}`;
            if (prev) prev.disabled = slides.length < 2;
            if (next) next.disabled = slides.length < 2;
        };

        const lockScroll = (locked) => {
            document.documentElement.classList.toggle("viewer-open", locked);
            document.body.classList.toggle("viewer-open", locked);
        };

        const open = (index) => {
            show(index);
            viewer.showModal();
            lockScroll(true);
            if (close) close.focus();
        };

        const dismiss = () => {
            pauseAll();
            viewer.close();
        };

        document.querySelectorAll("[data-media-index]").forEach((tile) => {
            tile.addEventListener("click", () => open(Number(tile.dataset.mediaIndex) || 0));
        });

        if (close) close.addEventListener("click", dismiss);
        if (prev) prev.addEventListener("click", () => { pauseAll(); show(current - 1); });
        if (next) next.addEventListener("click", () => { pauseAll(); show(current + 1); });

        viewer.addEventListener("click", (event) => {
            if (event.target === viewer) dismiss();
        });

        viewer.addEventListener("keydown", (event) => {
            if (event.key === "ArrowLeft") { event.preventDefault(); pauseAll(); show(current - 1); }
            if (event.key === "ArrowRight") { event.preventDefault(); pauseAll(); show(current + 1); }
        });

        viewer.addEventListener("close", () => {
            pauseAll();
            lockScroll(false);
        });

        /* If a video ends, stay on its slide; navigation is explicit. */
        show(0);
    }

    /* ---------- Dismiss flash messages ---------- */
    document.querySelectorAll("[data-dismiss]").forEach((button) => {
        button.addEventListener("click", () => {
            const flash = button.closest(".flash");
            if (flash) flash.remove();
        });
    });

    /* ---------- Copy invite links ---------- */
    document.addEventListener("click", async (event) => {
        const button = event.target.closest("[data-copy]");
        if (!button) return;
        const original = button.textContent;
        try {
            await navigator.clipboard.writeText(button.dataset.copy);
            button.textContent = "Copied";
            setTimeout(() => { button.textContent = original; }, 1800);
        } catch {
            button.textContent = "Select & copy";
        }
    });
})();
