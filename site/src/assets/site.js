// Small conveniences. Every page reads and navigates without this file.

const announcer = document.createElement("p");
announcer.className = "visually-hidden";
announcer.setAttribute("role", "status");
document.body.append(announcer);

async function copyText(text) {
  if (navigator.clipboard) return navigator.clipboard.writeText(text);
  // Plain http, where the clipboard API is unavailable.
  const area = document.createElement("textarea");
  area.value = text;
  document.body.append(area);
  area.select();
  const copied = document.execCommand("copy");
  area.remove();
  if (!copied) throw new Error("copy refused");
}

function select(node) {
  const range = document.createRange();
  range.selectNodeContents(node);
  getSelection().removeAllRanges();
  getSelection().addRange(range);
}

// A copy button on every block of code and diagram source. The home page's
// transcript is something to read, not to paste.
document.querySelectorAll(".code, .diagram details").forEach((block, index) => {
  const pre = block.querySelector("pre");
  if (!pre || block.closest(".transcript")) return;
  let bar = block.querySelector(".code-label");
  if (!bar) {
    bar = document.createElement("div");
    bar.className = "code-label";
    pre.before(bar);
  }
  const word = block.dataset.copy === undefined ? "Copy" : "Copy commands";
  const kind = bar.textContent.trim() || (block.matches("details") ? "diagram source" : "text");
  const button = document.createElement("button");
  button.type = "button";
  button.className = "copy";
  button.dataset.chrome = "";
  const reset = () => {
    button.textContent = word;
    button.removeAttribute("data-state");
    button.setAttribute("aria-label", `${word}: ${kind}, block ${index + 1}`);
  };
  reset();
  let timer;
  button.addEventListener("click", async () => {
    clearTimeout(timer);
    announcer.textContent = "";
    try {
      await copyText(block.dataset.copy ?? pre.textContent.replace(/\n$/, ""));
      button.textContent = "Copied";
      button.dataset.state = "done";
      button.setAttribute("aria-label", "Copied");
      announcer.textContent = "Copied to the clipboard.";
    } catch {
      select(pre);
      button.textContent = "Selected";
      announcer.textContent = "Copying was refused. The text is selected, so you can copy it yourself.";
    }
    timer = setTimeout(reset, 2500);
  });
  bar.append(button);
});

// The manual's search carries the words after "#", the part of an address that a
// browser keeps to itself.
for (const form of document.querySelectorAll("form.search")) {
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const words = form.querySelector("input").value.trim();
    location.assign(words ? `${form.action}#q=${encodeURIComponent(words)}` : form.action);
  });
}

// A diagram wider than its box says so, and can be shrunk to fit.
for (const art of document.querySelectorAll(".diagram-art")) {
  const bar = document.createElement("p");
  bar.className = "diagram-bar";
  bar.dataset.chrome = "";
  bar.hidden = true;
  const hint = document.createElement("span");
  const button = document.createElement("button");
  button.type = "button";
  button.className = "copy";
  bar.append(hint, button);
  art.after(bar);

  const update = () => {
    const fitted = art.classList.contains("fit");
    const wider = art.scrollWidth > art.clientWidth + 2;
    bar.hidden = !fitted && !wider;
    hint.textContent = fitted ? "Shrunk to fit the page." : "Wider than the page: scroll it sideways.";
    button.textContent = fitted ? "Show full size" : "Fit to page";
  };
  button.addEventListener("click", () => {
    art.classList.toggle("fit");
    update();
  });
  new ResizeObserver(update).observe(art);
}

/** Opens a disclosure where there is room beside the page, and folds it where not. */
function openWhenWide(details, query) {
  if (!details) return;
  const wide = matchMedia(query);
  details.open = wide.matches;
  wide.addEventListener("change", (event) => {
    details.open = event.matches;
  });
}

openWhenWide(document.querySelector(".manual-menu"), "(min-width: 900px)");
openWhenWide(document.querySelector(".toc details"), "(min-width: 1180px)");
