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
        let wheelAmount = 0;
        let wheelCooldown = 0;
        let touchStart = null;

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

        const navigate = (direction) => {
            if (slides.length < 2 || !direction) return;
            pauseAll();
            show(current + direction);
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
        if (prev) prev.addEventListener("click", () => navigate(-1));
        if (next) next.addEventListener("click", () => navigate(1));

        viewer.addEventListener("click", (event) => {
            if (event.target === viewer) dismiss();
        });

        viewer.addEventListener("keydown", (event) => {
            if (event.key === "ArrowLeft") { event.preventDefault(); navigate(-1); }
            if (event.key === "ArrowRight") { event.preventDefault(); navigate(1); }
        });

        /* Mouse wheel and trackpad scrolling move to the next or previous item. */
        viewer.addEventListener("wheel", (event) => {
            if (slides.length < 2) return;
            if (event.ctrlKey || event.metaKey) return;
            event.preventDefault();

            const now = performance.now();
            if (now < wheelCooldown) return;

            const scale = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? viewer.clientHeight : 1;
            const delta = (Math.abs(event.deltaY) >= Math.abs(event.deltaX) ? event.deltaY : event.deltaX) * scale;
            if (!delta) return;

            if ((wheelAmount > 0) !== (delta > 0)) wheelAmount = 0;
            wheelAmount += delta;
            if (Math.abs(wheelAmount) < 48) return;

            wheelCooldown = now + 420;
            wheelAmount = 0;
            navigate(delta > 0 ? 1 : -1);
        }, { passive: false });

        /* One-finger swipes (horizontal or vertical) browse the same way. */
        viewer.addEventListener("touchstart", (event) => {
            touchStart = null;
            if (event.touches.length !== 1 || slides.length < 2) return;
            if (event.target.closest("button, video")) return;
            const touch = event.touches[0];
            touchStart = { x: touch.clientX, y: touch.clientY };
        }, { passive: true });

        viewer.addEventListener("touchmove", (event) => {
            if (!touchStart || event.touches.length !== 1) return;
            const touch = event.touches[0];
            const dx = touch.clientX - touchStart.x;
            const dy = touch.clientY - touchStart.y;
            if (Math.max(Math.abs(dx), Math.abs(dy)) > 8) event.preventDefault();
        }, { passive: false });

        viewer.addEventListener("touchend", (event) => {
            if (!touchStart) return;
            const touch = event.changedTouches[0];
            const dx = touch.clientX - touchStart.x;
            const dy = touch.clientY - touchStart.y;
            touchStart = null;

            const absX = Math.abs(dx);
            const absY = Math.abs(dy);
            if (absX >= absY && absX >= 45) navigate(dx < 0 ? 1 : -1);
            else if (absY > absX && absY >= 55) navigate(dy < 0 ? 1 : -1);
        }, { passive: true });

        viewer.addEventListener("touchcancel", () => { touchStart = null; });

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
