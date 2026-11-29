// Checks that a published page says exactly what its Markdown source says.
//
// The source is read with a different Markdown parser (micromark/mdast) from the
// one that builds the site (markdown-it), so a mistake in one is not repeated by
// the check. Elements the site adds are marked data-chrome and ignored.
import { fromMarkdown } from "mdast-util-from-markdown";
import { gfm } from "micromark-extension-gfm";
import { gfmFromMarkdown } from "mdast-util-gfm";
import { parse } from "parse5";

const squash = (text) => text.replace(/\s+/g, " ").trim();

export function sourceFacts(markdown) {
  const tree = fromMarkdown(markdown, { extensions: [gfm()], mdastExtensions: [gfmFromMarkdown()] });
  const facts = { text: [], headings: [], code: [], cells: [], links: [] };

  const textOf = (node) => {
    if (node.type === "text" || node.type === "inlineCode" || node.type === "html") return node.value;
    if (node.type === "break") return " ";
    if (node.type === "image") return node.alt ?? "";
    return (node.children ?? []).map(textOf).join("");
  };

  const walk = (node) => {
    switch (node.type) {
      case "heading":
        facts.headings.push(`h${node.depth} ${squash(textOf(node))}`);
        break;
      case "code":
        facts.code.push(node.value);
        facts.text.push(node.value);
        return;
      case "tableCell": {
        const cell = squash(textOf(node));
        if (cell) facts.cells.push(cell);
        break;
      }
      case "link":
      case "linkReference":
        facts.links.push(squash(textOf(node)));
        break;
    }
    if (["paragraph", "heading", "tableCell"].includes(node.type)) {
      facts.text.push(textOf(node));
      (node.children ?? []).forEach(visitLinks);
      return;
    }
    (node.children ?? []).forEach(walk);
  };
  const visitLinks = (node) => {
    if (node.type === "link" || node.type === "linkReference") facts.links.push(squash(textOf(node)));
    (node.children ?? []).forEach(visitLinks);
  };

  walk(tree);
  facts.text = squash(facts.text.join(" "));
  return facts;
}

const attribute = (node, name) => node.attrs?.find((a) => a.name === name)?.value;

function find(node, test) {
  if (test(node)) return node;
  for (const child of node.childNodes ?? []) {
    const found = find(child, test);
    if (found) return found;
  }
  return null;
}

const BLOCKS = new Set(["p", "li", "ul", "ol", "table", "thead", "tbody", "tr", "td", "th", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "div", "blockquote", "figure", "details", "br", "hr"]);

export function pageFacts(html) {
  const content = find(parse(html), (n) => attribute(n, "id") === "content");
  if (!content) throw new Error('page has no element with id="content"');
  const facts = { text: [], headings: [], code: [], cells: [], links: [] };

  const skipped = (node) => attribute(node, "data-chrome") !== undefined || node.nodeName === "summary";
  const textOf = (node) => {
    if (node.nodeName === "#text") return node.value;
    if (skipped(node)) return "";
    const inner = (node.childNodes ?? []).map(textOf).join("");
    return BLOCKS.has(node.nodeName) ? ` ${inner} ` : inner;
  };

  const walk = (node) => {
    if (skipped(node)) return;
    const name = node.nodeName;
    if (/^h[1-6]$/.test(name)) facts.headings.push(`${name} ${squash(textOf(node))}`);
    if (name === "pre") facts.code.push(textOf(node).slice(1, -1).replace(/\n$/, ""));
    if (name === "td" || name === "th") {
      const cell = squash(textOf(node));
      if (cell) facts.cells.push(cell);
    }
    if (name === "a") facts.links.push(squash(textOf(node)));
    (node.childNodes ?? []).forEach(walk);
  };

  walk(content);
  facts.text = squash(textOf(content));
  return facts;
}

function describe(a, b) {
  let at = 0;
  while (at < a.length && a[at] === b[at]) at++;
  const show = (s) => JSON.stringify(s.slice(Math.max(0, at - 40), at + 40));
  return `source ${show(a)} but page ${show(b)}`;
}

/** Problems, or an empty list when the page is faithful. */
export function compare(source, page) {
  const problems = [];
  if (source.text !== page.text) problems.push(`text differs: ${describe(source.text, page.text)}`);
  for (const key of ["headings", "code", "cells", "links"]) {
    const a = source[key];
    const b = page[key];
    if (a.length !== b.length) {
      problems.push(`${key}: source has ${a.length}, page has ${b.length}`);
      continue;
    }
    const at = a.findIndex((value, i) => value !== b[i]);
    if (at >= 0) problems.push(`${key} #${at + 1} differs: ${describe(a[at], b[at])}`);
  }
  return problems;
}
