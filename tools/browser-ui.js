const report = document.getElementById("result");
function show(markup) {
  report.textContent = JSON.stringify(inspectForms(markup), null, 2);
}
document.getElementById("demo").addEventListener("click", () => {
  show('<form method="get"><input name="sample" type="password"></form>');
});
document.getElementById("source").addEventListener("change", async event => {
  const file = event.target.files[0];
  if (!file) return;
  if (file.size > 1024 * 1024) {
    report.textContent = "O limite é 1 MiB.";
    return;
  }
  try { show(await file.text()); }
  catch { report.textContent = "Não foi possível ler o HTML."; }
});
