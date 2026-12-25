(() => {
  "use strict";
  const msgs = Array.from(document.querySelectorAll(".msg"));
  const toastEl = document.querySelector(".toast");
  let toastTimer;
  const toast = (text) => {
    toastEl.textContent = text;
    toastEl.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.remove("show"), 1600);
  };
  const copy = async (text, done) => {
    try { await navigator.clipboard.writeText(text); toast(done); }
    catch { toast("Couldn't copy, so copy the address bar instead"); }
  };
  const smooth = matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth";
  const pageURL = () => location.href.split("#")[0];

  // Local times, e.g. "Dec 22, 8:01 PM".
  const fmt = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", year: "numeric", hour: "numeric", minute: "2-digit" });
  for (const el of document.querySelectorAll("time[datetime]:not([data-rel])")) {
    const d = new Date(el.getAttribute("datetime"));
    if (!isNaN(d) && d.getFullYear() > 1970) { el.title = d.toISOString(); el.textContent = fmt.format(d); }
  }

  // Show the title in the bar once the page heading scrolls away.
  const h1 = document.querySelector(".intro h1");
  if (h1 && "IntersectionObserver" in window) {
    new IntersectionObserver(([e]) => document.body.classList.toggle("scrolled", !e.isIntersecting))
      .observe(h1);
  }

  let current = -1;
  const select = (i, scroll = true) => {
    if (i < 0 || i >= msgs.length) return;
    msgs[current]?.classList.remove("current");
    current = i;
    const el = msgs[i];
    el.classList.add("current");
    if (scroll) el.scrollIntoView({ behavior: smooth, block: "start" });
    history.replaceState(null, "", "#" + el.id);
  };
  const fromHash = () => {
    const i = msgs.findIndex((m) => "#" + m.id === location.hash);
    if (i >= 0) select(i, false);
  };
  fromHash();
  addEventListener("hashchange", fromHash);

  const firstVisible = () => {
    const top = 80;
    const i = msgs.findIndex((m) => m.getBoundingClientRect().bottom > top);
    return i < 0 ? msgs.length - 1 : i;
  };

  addEventListener("keydown", (e) => {
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    const tag = (e.target.tagName || "").toLowerCase();
    if (tag === "input" || tag === "textarea" || e.target.isContentEditable) return;
    if (e.key === "j") { e.preventDefault(); select(current < 0 ? firstVisible() : current + 1); }
    else if (e.key === "k") { e.preventDefault(); select(current < 0 ? firstVisible() : current - 1); }
    else if (e.key === "e") {
      const tools = Array.from(document.querySelectorAll("details.tool, details.tool-group"));
      const open = tools.some((d) => !d.open);
      tools.forEach((d) => { d.open = open; });
      toast(open ? "Expanded all tool calls" : "Collapsed all tool calls");
    }
  });

  document.addEventListener("click", (e) => {
    const anchor = e.target.closest("[data-copy-anchor]");
    if (anchor) {
      e.preventDefault();
      const i = msgs.indexOf(anchor.closest(".msg"));
      select(i, false);
      if (location.protocol !== "file:") copy(pageURL() + anchor.getAttribute("href"), "Link to message copied");
      return;
    }
    if (e.target.closest("[data-copy-link]")) { copy(pageURL(), "Link copied"); return; }
    const more = e.target.closest("[data-expand]");
    if (more) {
      const prose = more.previousElementSibling;
      const collapsed = prose.classList.toggle("clamp");
      more.textContent = collapsed ? "Show more" : "Show less";
    }
  });
})();
