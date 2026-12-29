(() => {
  const byId = (id) => document.getElementById(id);
  const toggle = byId("menu-btn"),
    nav = byId("menu");
  const close = () => toggle.setAttribute("aria-expanded", "false");
  document.documentElement.classList.add("has-menu");
  toggle.onclick = () =>
    toggle.setAttribute(
      "aria-expanded",
      String(toggle.getAttribute("aria-expanded") !== "true"),
    );
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && toggle.getAttribute("aria-expanded") === "true") {
      close();
      toggle.focus();
    }
  });
  document.addEventListener("focusin", (e) => {
    if (!e.target.closest(".mast")) close();
  });
  document.addEventListener("click", (e) => {
    if (!e.target.closest(".mast") || e.target.closest(".mast a")) close();
  });
  let timer;
  for (const button of document.querySelectorAll("[data-text]")) {
    button.disabled = false;
    button.onclick = async () => {
      const field = byId(button.dataset.text);
      const value = field.textContent.trim();
      if (!value) return;
      const feedback = byId("copy-feedback");
      try {
        await navigator.clipboard.writeText(value);
        feedback.textContent = "Copied to clipboard.";
      } catch {
        const range = document.createRange();
        if (field.id === "file-sha") {
          const raw = byId("file-result").firstChild;
          const at = raw.data.indexOf(value);
          range.setStart(raw, at);
          range.setEnd(raw, at + value.length);
        } else range.selectNodeContents(field);
        const selection = getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        feedback.textContent = "Text selected. Use Copy on your device.";
      }
      clearTimeout(timer);
      timer = setTimeout(() => (feedback.textContent = ""), 3000);
    };
  }
})();
