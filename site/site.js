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
