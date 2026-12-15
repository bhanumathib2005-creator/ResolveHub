// ResolveHub - Interactive UI Helpers (Zero fake state, connected to Flask)

document.addEventListener("DOMContentLoaded", () => {
    // 1. Landing page mobile menu toggle
    const landingToggle = document.getElementById("landingMenuBtn");
    const landingLinks = document.getElementById("landingLinks");

    if (landingToggle && landingLinks) {
        landingToggle.addEventListener("click", () => {
            const isOpen = landingLinks.classList.toggle("is-open");
            landingToggle.setAttribute("aria-expanded", String(isOpen));
        });
    }

    // 2. Portal sidebar mobile drawer toggle
    const sidebar = document.getElementById("portalSidebar");
    const sidebarOpenBtn = document.getElementById("sidebarOpenBtn");
    const sidebarCloseBtn = document.getElementById("sidebarCloseBtn");
    const sidebarBackdrop = document.getElementById("sidebarBackdrop");

    function setSidebarOpen(open) {
        if (!sidebar) return;
        sidebar.classList.toggle("is-open", open);
        if (sidebarBackdrop) {
            sidebarBackdrop.classList.toggle("is-visible", open);
        }
        if (sidebarOpenBtn) {
            sidebarOpenBtn.setAttribute("aria-expanded", String(open));
        }
    }

    if (sidebarOpenBtn) {
        sidebarOpenBtn.addEventListener("click", () => setSidebarOpen(true));
    }
    if (sidebarCloseBtn) {
        sidebarCloseBtn.addEventListener("click", () => setSidebarOpen(false));
    }
    if (sidebarBackdrop) {
        sidebarBackdrop.addEventListener("click", () => setSidebarOpen(false));
    }

    document.addEventListener("keydown", (event) => {
        if (event.key === "Escape") {
            setSidebarOpen(false);
        }
    });

    // 3. Dismissible flash alerts
    document.querySelectorAll("[data-dismiss-alert]").forEach((btn) => {
        btn.addEventListener("click", () => {
            const alertBox = btn.closest(".alert");
            if (alertBox) {
                alertBox.remove();
            }
        });
    });

    // 4. Copy tracking code button (Complaint Detail & Track pages)
    document.querySelectorAll("[data-copy-code]").forEach((btn) => {
        btn.addEventListener("click", async () => {
            const code = btn.getAttribute("data-copy-code");
            if (!code) return;

            const label = btn.querySelector("[data-copy-label]");
            try {
                await navigator.clipboard.writeText(code);
                if (label) {
                    const original = label.textContent;
                    label.textContent = "Copied!";
                    setTimeout(() => {
                        label.textContent = original;
                    }, 1800);
                }
            } catch {
                // Fallback if clipboard API is unavailable
                window.prompt("Copy tracking code:", code);
            }
        });
    });

    // 5. Real /api/health check widget in sidebar footer
    const healthBtn = document.getElementById("sidebarHealthBtn");
    const healthText = document.getElementById("sidebarHealthText");
    const healthDot = document.getElementById("sidebarHealthDot");

    if (healthBtn && healthText) {
        healthBtn.addEventListener("click", async () => {
            healthText.textContent = "Checking DB...";
            try {
                const response = await fetch("/api/health");
                const data = await response.json();
                if (!response.ok || data.status !== "ok") {
                    throw new Error("Unavailable");
                }
                if (healthDot) healthDot.classList.remove("is-error");
                healthText.textContent = "SQLite Connected (" + data.stats.total + ")";
            } catch {
                if (healthDot) healthDot.classList.add("is-error");
                healthText.textContent = "Connection Error";
            }
        });
    }
});

// Toggle inline quick-manage rows on the Admin Dashboard
document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll("[data-toggle-manage]").forEach((btn) => {
        btn.addEventListener("click", () => {
            const targetId = btn.getAttribute("data-toggle-manage");
            if (!targetId) return;
            const row = document.getElementById(targetId);
            if (!row) return;

            const willOpen = row.hasAttribute("hidden");
            if (willOpen) {
                row.removeAttribute("hidden");
            } else {
                row.setAttribute("hidden", "");
            }

            document
                .querySelectorAll(`[data-toggle-manage="${targetId}"]`)
                .forEach((toggleBtn) => {
                    if (toggleBtn.hasAttribute("aria-expanded")) {
                        toggleBtn.setAttribute("aria-expanded", String(willOpen));
                    }
                });
        });
    });
});
