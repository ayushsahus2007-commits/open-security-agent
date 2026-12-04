const copyButton = document.querySelector("#copy");
const command = document.querySelector("#cmd");
const status = document.querySelector("#copy-status");

copyButton.hidden = false;
copyButton.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(command.textContent);
    status.textContent = "Copied.";
  } catch {
    const selection = window.getSelection();
    if (selection) selection.selectAllChildren(command);
    status.textContent = "Command selected. Copy it with your keyboard.";
  }
});

if ("IntersectionObserver" in window && !matchMedia("(prefers-reduced-motion: reduce)").matches) {
  const observer = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      if (!entry.isIntersecting) continue;
      entry.target.classList.add("revealed");
      observer.unobserve(entry.target);
    }
  }, { threshold: 0.15 });
  for (const element of document.querySelectorAll(".section-heading, .member, .steps, .terminal")) {
    observer.observe(element);
  }
}
