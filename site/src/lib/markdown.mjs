// Markdown to HTML, matching GitHub's rendering where it matters: heading
// anchors, tables, task lists and automatic links. Highlighting happens here, at
// build time, so pages need no script to be read.
import MarkdownIt from "markdown-it";
import GithubSlugger from "github-slugger";
import { createHighlighter } from "shiki";
import { escapeHtml } from "./html.mjs";

const THEME = "github-light-high-contrast";
// The theme's comment grey is slightly too faint on the page's code background.
const COLOURS = { "#66707b": "#535c66" };
const LANGUAGES = ["sh", "bash", "console", "toml", "ini", "json", "go"];
const LABELS = {
  sh: "Shell commands",
  bash: "Shell commands",
  console: "Terminal session",
  toml: "Settings file (TOML)",
  ini: "Configuration (INI)",
  json: "JSON",
  go: "Go",
};

const plain = (children) =>
  children
    .map((t) => {
      if (t.type === "text" || t.type === "code_inline") return t.content;
      if (t.type === "softbreak" || t.type === "hardbreak") return " ";
      return "";
    })
    .join("");

export async function createRenderer() {
  const highlighter = await createHighlighter({ themes: [THEME], langs: LANGUAGES });

  const md = new MarkdownIt({ html: false, linkify: true, typographer: false });
  md.linkify.set({ fuzzyLink: false, fuzzyEmail: false, fuzzyIP: false });

  const codeBlock = (text, language) => {
    const body = LANGUAGES.includes(language)
      ? highlighter.codeToHtml(text, { lang: language, theme: THEME, colorReplacements: COLOURS })
      : `<pre tabindex="0"><code>${escapeHtml(text)}</code></pre>`;
    let copy = "";
    if (language === "console") {
      const commands = text.split("\n").filter((l) => l.startsWith("$ ")).map((l) => l.slice(2));
      if (commands.length) copy = ` data-copy="${escapeHtml(commands.join("\n"))}"`;
    }
    const label = LABELS[language] ?? (language || "Plain text");
    return `<div class="code" data-language="${escapeHtml(language)}" translate="no"${copy}><p class="code-label" data-chrome>${escapeHtml(label)}</p>${body}</div>\n`;
  };

  const diagramBlock = (text, heading, draw) => {
    const svg = draw ? draw(text, heading) : null;
    const source = `<pre tabindex="0"><code class="language-mermaid">${escapeHtml(text)}</code></pre>`;
    if (!svg) {
      return `<figure class="diagram"><p class="diagram-missing" data-chrome>This diagram could not be drawn in this build. Its source is below.</p><details open><summary>Diagram source</summary>${source}</details></figure>\n`;
    }
    const label = escapeHtml(heading ? `Diagram: ${heading}` : "Diagram");
    return `<figure class="diagram"><div class="diagram-art" data-chrome role="region" tabindex="0" aria-label="${label}">${svg}</div><details><summary>Diagram source</summary>${source}</details></figure>\n`;
  };

  md.renderer.rules.table_open = (tokens, i) =>
    `<div class="table-scroll" role="region" tabindex="0" aria-label="${escapeHtml(tokens[i].meta.label)}"><table>\n`;
  md.renderer.rules.table_close = () => "</table></div>\n";
  // Commands, paths and names must survive a translating browser.
  // Short ones, such as an option name, must not be broken at a hyphen.
  md.renderer.rules.code_inline = (tokens, i) => {
    const text = tokens[i].content;
    return `<code translate="no"${text.length <= 24 ? ' class="whole"' : ""}>${escapeHtml(text)}</code>`;
  };

  md.renderer.rules.heading_close = (tokens, i, options, env, self) => {
    const open = tokens[i - 2];
    const anchor =
      open.tag === "h2" || open.tag === "h3"
        ? `<a class="anchor" data-chrome href="#${escapeHtml(open.attrGet("id"))}" aria-hidden="true" tabindex="-1">#</a>`
        : "";
    return anchor + self.renderToken(tokens, i, options);
  };

  md.renderer.rules.fence = (tokens, i, options, env) => {
    const token = tokens[i];
    const language = token.info.trim().split(/\s+/)[0] ?? "";
    const text = token.content.replace(/\n$/, "");
    if (language === "mermaid") return diagramBlock(text, token.meta.heading, env.diagram);
    return codeBlock(text, language);
  };
  md.renderer.rules.code_block = (tokens, i) => codeBlock(tokens[i].content.replace(/\n$/, ""), "");

  function render(source, { resolve, diagram } = {}) {
    const env = { diagram };
    const tokens = md.parse(source, env);
    const slugger = new GithubSlugger();
    const result = { title: "", headings: [], codeBlocks: [], diagrams: [], sections: [], description: "" };
    let current = null;
    let tables = 0;
    const add = (text) => {
      if (current && text) current.text = current.text ? `${current.text} ${text}` : text;
    };

    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];

      if (token.type === "heading_open") {
        const text = plain(tokens[i + 1].children);
        const id = slugger.slug(text);
        const level = Number(token.tag.slice(1));
        token.attrSet("id", id);
        result.headings.push({ level, text, id });
        if (level === 1 && !result.title) result.title = text;
        current = { heading: text, id, text: "" };
        result.sections.push(current);
      }

      if (token.type === "inline") {
        const previous = tokens[i - 1]?.type;
        if (previous !== "heading_open") {
          add(plain(token.children));
          if (previous === "paragraph_open" && !result.description && tokens[i - 1].level === 0) {
            result.description = plain(token.children);
          }
        }
        for (const child of token.children) {
          if (child.type !== "link_open" || !resolve) continue;
          const raw = child.attrGet("href");
          const link = resolve(decodeURI(raw));
          child.attrSet("href", link.href);
          if (link.kind !== "page") child.attrSet("rel", "noreferrer");
        }
      }

      if (token.type === "table_open") {
        tables++;
        token.meta = { label: current ? `Table ${tables}: ${current.heading}` : `Table ${tables}` };
        tidyHeader(tokens, i);
      }

      if (token.type === "list_item_open") markTask(tokens, i);

      if (token.type === "fence" || token.type === "code_block") {
        const language = token.type === "fence" ? (token.info.trim().split(/\s+/)[0] ?? "") : "";
        const text = token.content.replace(/\n$/, "");
        add(text.replace(/\s+/g, " "));
        if (language === "mermaid") {
          token.meta = { heading: current?.heading ?? "" };
          result.diagrams.push({ code: text, heading: token.meta.heading });
        } else {
          result.codeBlocks.push({ language, text });
        }
      }
    }

    result.html = md.renderer.render(tokens, md.options, env);
    return result;
  }

  /** Drops a header row with nothing in it, and makes empty header cells ordinary cells. */
  function tidyHeader(tokens, tableAt) {
    const start = tableAt + 1;
    if (tokens[start]?.type !== "thead_open") return;
    const end = tokens.findIndex((t, i) => i > start && t.type === "thead_close");
    const cells = [];
    for (let i = start; i < end; i++) if (tokens[i].type === "th_open") cells.push(i);
    const empty = cells.filter((i) => tokens[i + 1].content.trim() === "");
    if (empty.length === cells.length) {
      tokens.splice(start, end - start + 1);
      return;
    }
    for (const i of cells) {
      if (empty.includes(i)) {
        tokens[i].tag = "td";
        tokens[i + 2].tag = "td";
        tokens[i].type = "td_open";
        tokens[i + 2].type = "td_close";
      } else tokens[i].attrSet("scope", "col");
    }
  }

  function markTask(tokens, itemAt) {
    const inline = tokens[itemAt + 2];
    if (inline?.type !== "inline" || inline.children[0]?.type !== "text") return;
    const match = inline.children[0].content.match(/^\[([ xX])\]\s+/);
    if (!match) return;
    const done = match[1] !== " ";
    inline.children[0].content = inline.children[0].content.slice(match[0].length);
    const box = new inline.children[0].constructor("html_inline", "", 0);
    box.content = `<input type="checkbox" disabled${done ? " checked" : ""} aria-label="${done ? "Done" : "Not yet done"}"> `;
    inline.children.unshift(box);
    tokens[itemAt].attrJoin("class", "task");
  }

  return { render };
}
