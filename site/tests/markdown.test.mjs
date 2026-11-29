import { test } from "node:test";
import assert from "node:assert/strict";
import { createRenderer } from "../src/lib/markdown.mjs";

const renderer = await createRenderer();
const render = (source, options = {}) =>
  renderer.render(source, { resolve: (href) => ({ href: "R:" + href, kind: "page" }), ...options });

test("headings get GitHub-compatible anchors, including repeats and code", () => {
  const { html, headings, title } = render("# Title\n\n## `[hook]`: run it\n\n## Same\n\n## Same\n");
  assert.equal(title, "Title");
  assert.deepEqual(headings.map((h) => h.id), ["title", "hook-run-it", "same", "same-1"]);
  assert.match(html, /<h2 id="hook-run-it"/);
});

test("links go through the resolver", () => {
  assert.match(render("[a](b.md#c)").html, /href="R:b\.md#c"/);
});

test("raw HTML is shown as text, not executed", () => {
  const { html } = render("hello <script>alert(1)</script>");
  assert.doesNotMatch(html, /<script>/);
  assert.match(html, /&lt;script&gt;/);
});

test("bare URLs link, bare file names do not", () => {
  assert.match(render("see https://toml.io now").html, /href="R:https:\/\/toml\.io"/);
  assert.doesNotMatch(render("edit ssh.service and README.md").html, /<a /);
});

test("tables scroll in their own region and keep every cell", () => {
  const { html } = render("| A | B |\n|---|---|\n| 1 | 2 |\n| 3 | 4 |\n");
  assert.match(html, /<div class="table-scroll" role="region" tabindex="0" aria-label="Table 1">/);
  assert.equal((html.match(/<td/g) || []).length, 4);
  assert.equal((html.match(/<th[ >]/g) || []).length, 2);
});

test("table labels name the section they are in", () => {
  const { html } = render("## Exit codes\n\n| A |\n|---|\n| 1 |\n\n| A |\n|---|\n| 2 |\n");
  assert.match(html, /aria-label="Table 1: Exit codes"/);
  assert.match(html, /aria-label="Table 2: Exit codes"/);
});

test("a table whose header row is empty has no empty header cells", () => {
  const { html } = render("| | |\n|---|---|\n| key | value |\n");
  assert.doesNotMatch(html, /<th/);
  assert.match(html, /key/);
});

test("an empty corner cell is an ordinary cell", () => {
  const { html } = render("| | Page |\n|---|---|\n| 1 | x |\n");
  assert.equal((html.match(/<th[ >]/g) || []).length, 1);
  assert.equal((html.match(/<td/g) || []).length, 3);
});

test("task lists become disabled checkboxes with labels", () => {
  const { html } = render("- [ ] **Clear the name.** Check it.\n- [x] done\n");
  assert.equal((html.match(/type="checkbox"/g) || []).length, 2);
  assert.equal((html.match(/disabled/g) || []).length, 2);
  assert.equal((html.match(/ checked/g) || []).length, 1);
  assert.doesNotMatch(html, /\[ \]/);
});

test("code keeps its exact text and is highlighted at build time", () => {
  const source = "```toml\n[allow]\naddresses = [\"203.0.113.5\"]   # <x> & y\n```\n";
  const { html, codeBlocks } = render(source);
  assert.deepEqual(codeBlocks, [{ language: "toml", text: "[allow]\naddresses = [\"203.0.113.5\"]   # <x> & y" }]);
  assert.match(html, /class="code" data-language="toml"/);
  assert.match(html, /<span style="color:/);
  assert.match(html, /tabindex="0"/);
});

test("short inline code is marked to stay on one line, long code may wrap", () => {
  const { html } = render("use `--config PATH` or `sudo ipfence disable --yes && sudo ipfence enable`");
  assert.match(html, /<code translate="no" class="whole">--config PATH<\/code>/);
  assert.match(html, /<code translate="no">sudo ipfence disable/);
});

test("a block with no language is labelled as plain text", () => {
  assert.match(render("```\nsome output\n```\n").html, /<p class="code-label" data-chrome>Plain text<\/p>/);
});

test("a terminal session offers only its commands for copying", () => {
  const { html } = render("```console\n$ sudo ipfence enable\nenforcement is enabled\n$ ipfence help\n```\n");
  assert.match(html, /data-copy="sudo ipfence enable\nipfence help"/);
});

test("mermaid diagrams are drawn and keep their source", () => {
  const source = "## Flow\n\n```mermaid\nflowchart TD\n  A --> B\n```\n";
  const { html, diagrams } = render(source, { diagram: (code) => `<svg data-for="${code.length}"></svg>` });
  assert.equal(diagrams.length, 1);
  assert.equal(diagrams[0].heading, "Flow");
  assert.match(html, /<figure class="diagram">/);
  assert.match(html, /<svg data-for=/);
  assert.match(html, /<details><summary>Diagram source<\/summary>/);
  assert.match(html, /A --&gt; B/);
});

test("a diagram that cannot be drawn stays readable", () => {
  const { html } = render("```mermaid\nflowchart TD\n  A --> B\n```\n", { diagram: () => null });
  assert.match(html, /could not be drawn/);
  assert.match(html, /<details open><summary>Diagram source/);
});

test("sections carry the searchable text under each heading", () => {
  const { sections } = render("# T\n\nintro words\n\n## One\n\nalpha `beta`\n\n```\ngamma\n```\n\n## Two\n\n| d |\n|---|\n| e |\n");
  assert.deepEqual(sections.map((s) => s.heading), ["T", "One", "Two"]);
  assert.match(sections[0].text, /intro words/);
  assert.match(sections[1].text, /alpha beta gamma/);
  assert.match(sections[2].text, /d e/);
  assert.equal(sections[1].id, "one");
});

test("the description is the first paragraph as plain text", () => {
  assert.equal(render("# T\n\nA **bold** [claim](x.md).\n\nMore.\n").description, "A bold claim.");
});
