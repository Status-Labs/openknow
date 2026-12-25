// Runs in <head> so the saved theme applies before the first paint.
(() => {
  "use strict";
  const root = document.documentElement;
  const saved = () => { try { return localStorage.getItem("theme"); } catch { return null; } };
  const apply = (theme) => {
    const light = theme === "light";
    if (light) root.dataset.theme = "light"; else delete root.dataset.theme;
    document.querySelector('meta[name="theme-color"]').content = getComputedStyle(root).getPropertyValue("--background").trim();
    for (const b of document.querySelectorAll("[data-set-theme]")) {
      b.setAttribute("aria-pressed", String(b.dataset.setTheme === (light ? "light" : "dark")));
    }
  };
  apply(saved());
  addEventListener("storage", (e) => { if (e.key === "theme" || e.key === null) apply(saved()); });
  document.addEventListener("DOMContentLoaded", () => {
    apply(saved());
    document.querySelector(".theme").hidden = false;
  });
  document.addEventListener("click", (e) => {
    const b = e.target.closest("[data-set-theme]");
    if (!b) return;
    try { localStorage.setItem("theme", b.dataset.setTheme); } catch { /* applies to this page only */ }
    apply(b.dataset.setTheme);
  });
})();
