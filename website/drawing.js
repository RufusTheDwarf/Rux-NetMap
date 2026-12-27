// The drawing answers. Without this script it stays readable, and every device keeps its description.
const drawing = document.querySelector(".drawing");
const reading = drawing.querySelector(".reading");
const [title, level, text, where] = ["h2", ".level", ".why", ".where"].map((s) => reading.querySelector(s));
const start = { title: title.textContent, text: text.textContent };
const items = new Map([...drawing.querySelectorAll("[data-key]")].map((node) => [node.dataset.key, node]));
let held = null;

function show(node) {
  drawing.querySelectorAll(".on").forEach((n) => n.classList.remove("on"));
  drawing.classList.toggle("asking", Boolean(node));
  if (!node) {
    [title.textContent, text.textContent, where.textContent, level.hidden] = [start.title, start.text, "", true];
    return;
  }
  const link = node.classList.contains("link") ? node : items.get(`link:${node.dataset.key}`);
  node.classList.add("on");
  link?.classList.add("on");
  const source = node.dataset;
  title.textContent = source.title;
  text.textContent = source.why;
  where.textContent = source.where ?? "";
  level.hidden = !source.level;
  level.querySelector("span").textContent = source.level ?? "";
  level.querySelector("line").setAttribute("stroke-dasharray", source.dash ?? "none");
}

for (const node of items.values()) {
  node.addEventListener("pointerenter", () => show(node));
  node.addEventListener("focus", () => show(node));
  node.addEventListener("click", () => { held = held === node ? null : node; show(held ?? node); });
}
drawing.querySelector(".canvas").addEventListener("pointerleave", () => show(held));
drawing.addEventListener("focusout", (event) => { if (!drawing.contains(event.relatedTarget)) show(held); });
document.addEventListener("keydown", (event) => { if (event.key === "Escape") { held = null; show(null); } });
