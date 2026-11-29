import { test } from "node:test";
import assert from "node:assert/strict";
import { section, codeBlocks, paragraphs, listBlock, tableBlock, fence } from "../src/lib/source.mjs";

const doc = `# T

Intro paragraph
over two lines.

## Build

Needs Go.

\`\`\`sh
build
\`\`\`

\`\`\`
output
## not a heading
\`\`\`

### Detail

- one
  continued
- two

## Next

| a | b |
|---|---|
| 1 | 2 |

After.
`;

test("a section runs to the next heading of the same or higher level", () => {
  const text = section(doc, "Build");
  assert.match(text, /^Needs Go\./);
  assert.match(text, /### Detail/);
  assert.match(text, /## not a heading/);
  assert.doesNotMatch(text, /\| a \| b \|/);
});

test("a missing section is an error, so the home page cannot silently go stale", () => {
  assert.throws(() => section(doc, "Nope"), /Nope/);
});

test("code blocks, paragraphs, lists and tables can be quoted exactly", () => {
  assert.deepEqual(codeBlocks(section(doc, "Build")), [
    { language: "sh", text: "build" },
    { language: "", text: "output\n## not a heading" },
  ]);
  assert.equal(paragraphs(doc)[0], "Intro paragraph\nover two lines.");
  assert.equal(listBlock(section(doc, "Detail")), "- one\n  continued\n- two");
  assert.equal(tableBlock(section(doc, "Next")), "| a | b |\n|---|---|\n| 1 | 2 |");
});

test("a quoted block can be fenced again", () => {
  assert.equal(fence({ language: "sh", text: "build" }), "```sh\nbuild\n```\n");
  assert.equal(fence({ language: "", text: "a\n```\nb" }), "````\na\n```\nb\n````\n");
});
