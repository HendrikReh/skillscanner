const status = document.querySelector(".status");
let timeout;
for (const button of document.querySelectorAll(".copy")) {
  if (!navigator.clipboard?.writeText) break;
  button.hidden = false;
  const code = button.closest(".terminal").querySelector("code");
  button.addEventListener("click", async () => {
    clearTimeout(timeout);
    try {
      await navigator.clipboard.writeText(code.innerText);
      status.textContent = "Copied to clipboard";
    } catch {
      window.getSelection().selectAllChildren(code);
      status.textContent = "Copy the selected text manually";
    }
    timeout = setTimeout(() => { status.textContent = ""; }, 2500);
  });
}

// Keep every example readable when scripting is unavailable.
const views = document.querySelector(".views");
if (views) {
  views.setAttribute("role", "tablist");
  views.setAttribute("aria-label", "Desktop app views");
  const panels = [...document.querySelectorAll(".explore")];
  const tabs = panels.map((panel, index) => {
    const tab = document.createElement("button");
    tab.textContent = panel.dataset.label;
    tab.id = "tab-" + panel.id;
    tab.setAttribute("role", "tab");
    tab.setAttribute("aria-controls", panel.id);
    panel.setAttribute("role", "tabpanel");
    panel.setAttribute("aria-labelledby", tab.id);
    panel.tabIndex = 0;
    tab.addEventListener("click", () => select(index));
    tab.addEventListener("keydown", event => {
      const next = {
        ArrowRight: (index + 1) % panels.length,
        ArrowLeft: (index + panels.length - 1) % panels.length,
        Home: 0,
        End: panels.length - 1,
      }[event.key];
      if (next === undefined) return;
      event.preventDefault();
      select(next);
      tabs[next].focus();
    });
    views.append(tab);
    return tab;
  });

  function select(index) {
    tabs.forEach((tab, i) => {
      tab.setAttribute("aria-selected", String(index === i));
      tab.tabIndex = index === i ? 0 : -1;
      panels[i].hidden = index !== i;
    });
  }

  select(0);
  views.hidden = false;
}

// Track the current chapter in the desktop guide's sticky navigation.
const contents = document.querySelector(".toc");
if (contents) {
  const chapters = contents.querySelector("details");
  if (window.matchMedia("(max-width: 900px)").matches) chapters.open = false;
  const links = [...contents.querySelectorAll("a")];
  const sections = links.map(link => document.querySelector(link.hash));
  let current;
  function updateChapter() {
    if (!chapters.open) return;
    const index = sections.findLastIndex(section => section.getBoundingClientRect().top <= 90);
    const active = links[index];
    if (active === current) return;
    current?.removeAttribute("aria-current");
    current = active;
    if (!active) return;
    active.setAttribute("aria-current", "location");
    const { top, bottom } = active.getBoundingClientRect();
    const bounds = contents.getBoundingClientRect();
    if (top < bounds.top) contents.scrollTop += top - bounds.top;
    if (bottom > bounds.bottom) contents.scrollTop += bottom - bounds.bottom;
  }
  document.addEventListener("scroll", updateChapter, { passive: true });
  chapters.addEventListener("toggle", updateChapter);
  updateChapter();
}
