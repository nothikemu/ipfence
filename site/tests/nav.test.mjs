import { test } from "node:test";
import assert from "node:assert/strict";
import { buildNavigation } from "../src/lib/nav.mjs";

const index = `# Documentation

## Start here

| | Page | You will learn |
|---|---|---|
| 1 | [First](guide/first.md) | x |
| | [Glossary](guide/glossary.md) | y |

## Use it

| Page | For |
|---|---|
| [Troubleshooting](troubleshooting.md) | symptoms |
| [First again](guide/first.md#part) | repeated |

## About the examples

No links here.
`;

const pages = ["README.md", "SECURITY.md", "docs/README.md", "docs/guide/first.md", "docs/guide/glossary.md", "docs/troubleshooting.md", "docs/extra.md"];

test("sections and order follow the documentation index", () => {
  const nav = buildNavigation(index, pages, "docs");
  assert.deepEqual(nav.sections.map((s) => s.title), ["Start here", "Use it", "Not in the index", "Project files"]);
  assert.deepEqual(nav.sections[0].items, [
    { path: "docs/guide/first.md", label: "First" },
    { path: "docs/guide/glossary.md", label: "Glossary" },
  ]);
  assert.deepEqual(nav.sections[1].items, [{ path: "docs/troubleshooting.md", label: "Troubleshooting" }]);
});

test("every page appears exactly once, so none can be dropped", () => {
  const nav = buildNavigation(index, pages, "docs");
  assert.deepEqual([...nav.order].sort(), [...pages].sort());
  assert.equal(new Set(nav.order).size, pages.length);
  assert.equal(nav.order[0], "docs/README.md");
  assert.deepEqual(nav.unlisted, ["docs/extra.md"]);
});

test("neighbours and section are known for each page", () => {
  const nav = buildNavigation(index, pages, "docs");
  assert.equal(nav.previous("docs/guide/first.md"), "docs/README.md");
  assert.equal(nav.next("docs/guide/first.md"), "docs/guide/glossary.md");
  assert.equal(nav.previous("docs/README.md"), null);
  assert.equal(nav.next(nav.order.at(-1)), null);
  assert.equal(nav.sectionOf("docs/troubleshooting.md"), "Use it");
  assert.equal(nav.sectionOf("docs/README.md"), null);
  assert.equal(nav.labelOf("docs/guide/glossary.md"), "Glossary");
});
