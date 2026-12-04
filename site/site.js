const copyButton = document.querySelector("#copy");
copyButton.addEventListener("click", async () => {
  const command = document.querySelector("#cmd");
  const status = document.querySelector("#copy-status");
  try {
    await navigator.clipboard.writeText(command.textContent);
    status.textContent = "Copiado.";
  } catch {
    const selection = window.getSelection();
    if (selection) selection.selectAllChildren(command);
    status.textContent = "Selecione e copie o comando.";
  }
});
