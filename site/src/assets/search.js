// The search page. The index is a file shipped with the site. The words are kept
// after "#" in the address, which a browser never sends, so nothing typed here
// leaves it.
import { search, snippet } from "./search-core.js";

const root = document.getElementById("search");
const base = root.dataset.base;
const input = document.getElementById("query");
const form = root.querySelector("form");
const list = document.getElementById("search-results");
const status = document.getElementById("search-status");

let index = null;
let latest = 0;

async function load() {
  if (!index) {
    const response = await fetch(`${base}assets/search-index.json`);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    index = await response.json();
  }
  return index;
}

const element = (name, text, className) => {
  const node = document.createElement(name);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
};

function show(results, words) {
  list.replaceChildren(
    ...results.map((result) => {
      const item = element("li");
      const link = element("a", result.heading);
      link.href = base + result.url;
      item.append(link);
      if (result.heading !== result.page) item.append(element("span", `in ${result.page}`, "where"));
      const extract = element("p");
      for (const part of snippet(result.text, words)) {
        extract.append(part.mark ? element("mark", part.text) : part.text);
      }
      item.append(extract);
      return item;
    }),
  );
}

async function run() {
  const query = input.value.trim();
  const turn = ++latest;
  history.replaceState(null, "", query ? `${location.pathname}#q=${encodeURIComponent(query)}` : location.pathname);

  if (!query) {
    list.replaceChildren();
    status.textContent = "";
    return;
  }
  try {
    const found = search(await load(), query);
    if (turn !== latest) return;
    show(found, query.split(/\s+/));
    status.textContent = found.length
      ? `${found.length === 40 ? "The 40 best" : found.length} ${found.length === 1 ? "section matches" : "sections match"} “${query}”`
      : `No section contains all of “${query}”. Try fewer words.`;
  } catch (error) {
    status.textContent = `The search list could not be loaded (${error.message}). Browse the manual index instead.`;
  }
}

let wait;
input.addEventListener("input", () => {
  clearTimeout(wait);
  wait = setTimeout(run, 150);
});
form.addEventListener("submit", (event) => {
  event.preventDefault();
  clearTimeout(wait);
  run();
});

const asked = () => new URLSearchParams(location.hash.slice(1)).get("q");
addEventListener("hashchange", () => {
  // "#main" and the like are ordinary anchors, not searches.
  if (asked() === null) return;
  input.value = asked();
  run();
});

input.value = asked() ?? "";
if (input.value) run();
// Moving the cursor there unasked would open the keyboard over a phone screen.
else if (matchMedia("(hover: hover) and (pointer: fine)").matches) input.focus();
