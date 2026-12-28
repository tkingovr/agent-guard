// Keeps the open page current: on every event from /events, re-fetch the page
// and swap <main>. The server renders and escapes everything.
(() => {
  const live = document.getElementById("live");
  if (!live) return; // login page

  let last = "", timer = 0, pointerDown = false, stale = false;

  function showPending() {
    const n = Number(document.getElementById("main").dataset.pending);
    document.title = n ? `(${n}) AgentGuard` : "AgentGuard";
    const count = document.getElementById("pending-count");
    if (count) { count.hidden = !n; count.textContent = n; }
  }

  async function refresh() {
    // Swapping the page mid-click would swallow the click.
    if (pointerDown) { stale = true; return; }
    const res = await fetch(location.href, { headers: { Accept: "text/html" } });
    if (res.redirected) { location.reload(); return; } // logged out
    if (!res.ok) return;
    const html = await res.text();
    if (html === last || pointerDown) return;
    last = html;
    const next = new DOMParser().parseFromString(html, "text/html").getElementById("main");
    const focused = document.activeElement?.id;
    const open = document.querySelector("details")?.open;
    document.getElementById("main").replaceWith(next);
    if (focused) document.getElementById(focused)?.focus();
    if (open) next.querySelector("details").open = true;
    showPending();
  }
  function schedule() {
    clearTimeout(timer);
    timer = setTimeout(() => refresh().catch(() => {}), 100);
  }

  addEventListener("pointerdown", () => { pointerDown = true; });
  for (const type of ["pointerup", "pointercancel", "blur"]) {
    addEventListener(type, () => {
      pointerDown = false;
      if (stale) { stale = false; schedule(); }
    });
  }

  // Approve and reject without leaving the page. Without this script the
  // forms still work and land on the approvals page.
  addEventListener("submit", async (e) => {
    if (!e.target.closest(".request")) return;
    e.preventDefault();
    e.submitter.disabled = true;
    await fetch(e.target.action, { method: "POST" }).catch(() => {});
    schedule();
  });

  const events = new EventSource("/events");
  events.onopen = () => { live.textContent = "Live"; live.classList.add("on"); schedule(); };
  events.onmessage = schedule;
  events.onerror = () => { live.textContent = "Disconnected"; live.classList.remove("on"); };

  showPending();
})();
