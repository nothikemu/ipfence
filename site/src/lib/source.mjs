// Quoting the documentation exactly, so the home page cannot drift from it.
// Every function throws when what it was asked for is not there.

const FENCE = /^\s{0,3}(`{3,}|~{3,})\s*([^\s`]*)\s*$/;

/** Lines annotated with whether they are inside a fenced block. */
function scan(markdown) {
  let open = null;
  return markdown.split(/\r?\n/).map((line) => {
    const match = line.match(FENCE);
    if (open) {
      if (match && match[1][0] === open[0] && match[1].length >= open.length && !match[2]) {
        open = null;
        return { line, fence: "close" };
      }
      return { line, fence: "body" };
    }
    if (match) {
      open = match[1];
      return { line, fence: "open", language: match[2] };
    }
    return { line, fence: null };
  });
}

const heading = (entry) => (entry.fence ? null : entry.line.match(/^(#{1,6})\s+(.*?)\s*$/));

/** The Markdown under a heading, up to the next heading at the same level or above. */
export function section(markdown, title) {
  const lines = scan(markdown);
  const start = lines.findIndex((e) => heading(e)?.[2] === title);
  if (start < 0) throw new Error(`no section titled "${title}"`);
  const level = heading(lines[start])[1].length;
  let end = start + 1;
  while (end < lines.length && !(heading(lines[end]) && heading(lines[end])[1].length <= level)) end++;
  return lines.slice(start + 1, end).map((e) => e.line).join("\n").trim();
}

export function codeBlocks(markdown) {
  const blocks = [];
  let current = null;
  for (const entry of scan(markdown)) {
    if (entry.fence === "open") current = { language: entry.language, lines: [] };
    else if (entry.fence === "body") current.lines.push(entry.line);
    else if (entry.fence === "close") blocks.push({ language: current.language, text: current.lines.join("\n") });
  }
  return blocks;
}

/** Groups of consecutive non-blank lines outside fences. */
function groups(markdown) {
  const result = [];
  let current = [];
  for (const entry of scan(markdown)) {
    if (entry.fence || entry.line.trim() === "" || heading(entry)) {
      if (current.length) result.push(current);
      current = [];
    } else current.push(entry.line);
  }
  if (current.length) result.push(current);
  return result;
}

const LIST = /^\s{0,3}([-*+]|\d+[.)])\s/;

export function paragraphs(markdown) {
  return groups(markdown)
    .filter((g) => !LIST.test(g[0]) && !/^\s{0,3}[|>]/.test(g[0]) && !/^\s{2,}/.test(g[0]))
    .map((g) => g.join("\n"));
}

function first(markdown, test, what) {
  const found = groups(markdown).find((g) => g.some((line) => test.test(line)));
  if (!found) throw new Error(`no ${what} found`);
  return found.slice(found.findIndex((line) => test.test(line))).join("\n");
}

export const listBlock = (markdown) => first(markdown, LIST, "list");
export const tableBlock = (markdown) => first(markdown, /^\s{0,3}\|/, "table");

/** The first block quote, with its markers. */
export function quoteBlock(markdown) {
  return first(markdown, /^\s{0,3}>/, "block quote");
}

export function fence({ language, text }) {
  const longest = Math.max(2, ...[...text.matchAll(/`{3,}/g)].map((m) => m[0].length));
  const marks = "`".repeat(longest + 1);
  return `${marks}${language}\n${text}\n${marks}\n`;
}
