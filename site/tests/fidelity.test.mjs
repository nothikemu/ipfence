import { test } from "node:test";
import assert from "node:assert/strict";
import { sourceFacts, pageFacts, compare } from "../src/lib/fidelity.mjs";

const markdown = "# T\n\nSome **bold** text with `code`.\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n```sh\nrun --all\n```\n\n- [ ] task [link](x.md)\n";
const html = `<main><nav>ignored chrome</nav><article id="content"><h1 id="t">T</h1><p>Some <strong>bold</strong> text with <code>code</code>.</p>
<div class="table-scroll"><table><thead><tr><th>a</th><th>b</th></tr></thead><tbody><tr><td>1</td><td>2</td></tr></tbody></table></div>
<div class="code" data-language="sh"><p class="code-label" data-chrome>Shell</p><pre><code><span class="line"><span>run --all</span></span></code></pre></div>
<ul><li><input type="checkbox" disabled> task <a href="x/">link</a></li></ul></article></main>`;

test("a faithful page matches its source", () => {
  assert.deepEqual(compare(sourceFacts(markdown), pageFacts(html)), []);
});

for (const [name, damage] of [
  ["a dropped word", (h) => h.replace("bold", "")],
  ["a changed command", (h) => h.replace("run --all", "run --al")],
  ["a missing table cell", (h) => h.replace("<td>2</td>", "")],
  ["a missing link", (h) => h.replace(/<a href="x\/">link<\/a>/, "link")],
  ["a missing heading", (h) => h.replace('<h1 id="t">T</h1>', "<p>T</p>")],
  ["added words", (h) => h.replace("</article>", "<p>extra claim</p></article>")],
]) {
  test(`the comparison notices ${name}`, () => {
    assert.notDeepEqual(compare(sourceFacts(markdown), pageFacts(damage(html))), []);
  });
}
