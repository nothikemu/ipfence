// Checks the built site without a browser. Run `npm run build` first.
// Exits non-zero if anything is wrong.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, posix, relative } from "node:path";
import { parse } from "parse5";
import config from "../site.config.mjs";
import { compare, pageFacts, sourceFacts } from "../src/lib/fidelity.mjs";
import { codeBlocks } from "../src/lib/source.mjs";
import { search } from "../src/assets/search-core.js";
import { outDir, repoDir, sourcePages } from "./build.mjs";

const problems = [];
const bad = (...parts) => problems.push(parts.join(" "));
const notes = [];
const out = (path) => readFileSync(join(outDir, path), "utf8");
const src = (path) => readFileSync(join(repoDir, path), "utf8").replace(/\r\n/g, "\n");

if (!existsSync(join(outDir, "pages.json"))) {
  console.error("dist/ is missing: run npm run build");
  process.exit(1);
}
const manifest = JSON.parse(out("pages.json"));

const walk = (folder) =>
  readdirSync(folder, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(folder, e.name)) : [join(folder, e.name)]));
const files = walk(outDir).map((f) => relative(outDir, f).replaceAll("\\", "/"));

const attributes = (node) => Object.fromEntries((node.attrs ?? []).map((a) => [a.name, a.value]));
function elements(node, found = []) {
  if (node.tagName) found.push({ tag: node.tagName, ...{ a: attributes(node) }, node });
  for (const child of node.childNodes ?? []) elements(child, found);
  if (node.content) elements(node.content, found);
  return found;
}
const textOf = (node) => (node.nodeName === "#text" ? node.value : (node.childNodes ?? []).map(textOf).join(""));

/* ---------- 1. every source page is published, and says what its source says ---------- */
const sources = sourcePages();
let words = 0;
let diagramCount = 0;
for (const path of sources) {
  const entry = manifest.pages.find((p) => p.source === path);
  if (!entry) {
    bad(path, "has no page");
    continue;
  }
  const markdown = src(path);
  words += markdown.split(/\s+/).filter(Boolean).length;
  const file = entry.route + "index.html";
  if (!files.includes(file)) {
    bad(path, "page file is missing:", file);
    continue;
  }
  const html = out(file);
  for (const problem of compare(sourceFacts(markdown), pageFacts(html))) bad(path, problem);

  const wanted = codeBlocks(markdown).filter((b) => b.language === "mermaid");
  const figures = elements(parse(html)).filter((e) => e.a.class === "diagram");
  diagramCount += wanted.length;
  if (figures.length !== wanted.length) bad(path, `has ${wanted.length} diagrams, page shows ${figures.length}`);
  figures.forEach((figure, i) => {
    const inside = elements(figure.node);
    if (!inside.some((e) => e.tag === "svg")) bad(path, `diagram ${i + 1} was not drawn`);
    const source = inside.find((e) => e.a.class === "language-mermaid");
    if (!source || textOf(source.node) !== wanted[i]?.text) bad(path, `diagram ${i + 1} source is not preserved`);
  });
}
if (manifest.pages.length !== sources.length) bad(`${sources.length} sources but ${manifest.pages.length} pages`);

/* ---------- 2. every link and fragment resolves; nothing is loaded from elsewhere ---------- */
const pages = files.filter((f) => f.endsWith(".html"));
const parsed = new Map(pages.map((f) => [f, elements(parse(out(f)))]));
const ids = new Map([...parsed].map(([f, list]) => [f, list.map((e) => e.a.id).filter(Boolean)]));
for (const [file, list] of ids) {
  const repeated = list.filter((id, i) => list.indexOf(id) !== i);
  if (repeated.length) bad(file, "repeats ids:", [...new Set(repeated)].join(", "));
}

const outside = new Map();
let links = 0;
const repositoryPrefix = config.repositoryUrl + "/";
const LOADS = { script: ["src"], img: ["src", "srcset"], source: ["src", "srcset"], iframe: ["src"], video: ["src", "poster"], audio: ["src"], embed: ["src"], object: ["data"], use: ["href", "xlink:href"], image: ["href", "xlink:href"] };
const remote = (url) => /^(?:[a-z]+:)?\/\//i.test(url);

for (const [file, list] of parsed) {
  const folder = posix.dirname(file) === "." ? "" : posix.dirname(file) + "/";
  for (const { tag, a, node } of list) {
    const loads = [...(LOADS[tag] ?? [])];
    if (tag === "link") loads.push("href");
    for (const name of loads) if (a[name] && remote(a[name])) bad(file, `<${tag}> loads a remote file:`, a[name]);
    if (a.style && /url\(\s*['"]?(?:https?:)?\/\//i.test(a.style)) bad(file, "inline style loads a remote file");
    if (tag === "style" && /@import|url\(\s*['"]?(?:https?:)?\/\//i.test(textOf(node))) bad(file, "style block loads a remote file");
    if (Object.keys(a).some((k) => /^on[a-z]+$/.test(k))) bad(file, `<${tag}> has an inline event handler`);

    const targets = [];
    if (tag === "a" && a.href !== undefined) targets.push(a.href);
    if (tag === "link" && a.href) targets.push(a.href);
    if (tag === "script" && a.src) targets.push(a.src);
    if (tag === "form" && a.action) targets.push(a.action);
    for (const target of targets) {
      links++;
      if (remote(target) || /^[a-z]+:/i.test(target)) {
        if (target.startsWith(repositoryPrefix)) {
          const match = target.slice(repositoryPrefix.length).match(/^(?:blob|tree)\/([^/]+)\/([^#?]+)/);
          if (match && match[1] !== config.branch) bad(file, "links to another branch:", target);
          if (match && !existsSync(join(repoDir, decodeURI(match[2])))) bad(file, "links to a file that is not in the repository:", target);
        }
        outside.set(target, (outside.get(target) ?? 0) + 1);
        continue;
      }
      const [path, fragment] = target.split("#");
      let resolved;
      if (!path) resolved = file;
      else {
        const address = path.split("?")[0];
        resolved = address.startsWith("/")
          ? address.startsWith(config.basePath) ? address.slice(config.basePath.length) : null
          : posix.normalize(folder + address);
        if (resolved === null) {
          bad(file, "absolute link outside the base path:", target);
          continue;
        }
        if (resolved === "." || resolved === "./") resolved = "";
        if (resolved === "" || resolved.endsWith("/")) resolved += "index.html";
        if (/\.md$/i.test(resolved)) bad(file, "still links to a Markdown file:", target);
      }
      if (!files.includes(resolved)) {
        bad(file, "broken link:", target);
        continue;
      }
      if (fragment && resolved.endsWith(".html") && !ids.get(resolved)?.includes(decodeURIComponent(fragment))) {
        bad(file, "missing anchor:", target);
      }
    }
  }
}

for (const file of files.filter((f) => f.endsWith(".css"))) {
  for (const [, url] of out(file).matchAll(/url\(\s*['"]?([^'")]+)/g)) {
    if (remote(url)) bad(file, "loads a remote file:", url);
    else if (!url.startsWith("data:") && !files.includes(posix.normalize(posix.dirname(file) + "/" + url))) bad(file, "missing file:", url);
  }
  if (/@import/.test(out(file))) bad(file, "uses @import");
}
for (const file of files.filter((f) => f.endsWith(".js"))) {
  const code = out(file);
  if (/https?:\/\//.test(code)) bad(file, "contains a web address");
  if (/XMLHttpRequest|sendBeacon|WebSocket|EventSource|importScripts/.test(code)) bad(file, "uses a network interface other than fetch");
  const calls = [...code.matchAll(/fetch\(([^)]*)\)/g)].map((m) => m[1]);
  for (const call of calls) if (call !== "`${base}assets/search-index.json`") bad(file, "unexpected fetch:", call);
}
for (const needed of ["atkinson-hyperlegible-next", "atkinson-hyperlegible-mono", "pixelify-sans"]) {
  if (!files.includes(`assets/fonts/${needed}-LICENSE.txt`)) bad("font licence missing:", needed);
}

/* ---------- 3. search covers every page ---------- */
const index = JSON.parse(out("assets/search-index.json"));
for (const entry of manifest.pages) {
  const sections = index.filter((s) => s.url === entry.route || s.url.startsWith(entry.route + "#"));
  if (!sections.length) bad("search index has nothing from", entry.source);
  if (!search(index, entry.title, 1000).some((r) => r.url.split("#")[0] === entry.route)) bad("searching its title does not find", entry.source);
}
for (const section of index) {
  const [route, fragment] = section.url.split("#");
  const file = route + "index.html";
  if (!files.includes(file) || (fragment && !ids.get(file)?.includes(fragment))) bad("search result goes nowhere:", section.url);
}

/* ---------- 4. publication settings ---------- */
for (const file of pages) {
  const hidden = /<meta name="robots" content="noindex/.test(out(file));
  if (hidden === config.indexable) bad(file, "robots meta does not match the indexable setting");
}
if (/Disallow: \/$/m.test(out("robots.txt")) === config.indexable) bad("robots.txt does not match the indexable setting");
const sitemap = [...out("sitemap.xml").matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
if (sitemap.length !== sources.length + 3) bad(`sitemap lists ${sitemap.length} addresses, expected ${sources.length + 3}`);
for (const address of sitemap) if (!address.startsWith(config.siteUrl)) bad("sitemap address outside the site:", address);
if (!files.includes("assets/social.png") || statSync(join(outDir, "assets/social.png")).size < 5000) bad("the social preview picture is missing");

/* ---------- 5. commands on the home page are the documentation's commands ---------- */
const documented = new Set(sources.flatMap((p) => codeBlocks(src(p)).flatMap((b) => b.text.split("\n"))).flatMap((l) => [l, l.replace(/\s+#.*$/, "")]));
let quoted = 0;
for (const { a, node } of parsed.get("index.html")) {
  if (a.class !== "code") continue;
  const pre = elements(node).find((e) => e.tag === "pre");
  for (const line of textOf(pre.node).split("\n").filter((l) => l.trim())) {
    quoted++;
    if (!documented.has(line)) bad("home page shows a line that is not in the documentation:", line);
  }
}

/* ---------- 6. nothing that looks private ---------- */
const PRIVATE = [
  ["an email address", /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.(?!service\b|socket\b)[A-Za-z]{2,}/],
  ["a Windows user path", /[A-Za-z]:\\+Users\\|\/c\/Users\//],
  ["a private key", /BEGIN [A-Z ]*PRIVATE KEY/],
  ["an access token", /gh[pousr]_[A-Za-z0-9]{20}|github_pat_[A-Za-z0-9_]{20}|sk-[A-Za-z0-9]{20}|AKIA[0-9A-Z]{16}/],
  ["an SSH public key", /ssh-(?:ed25519|rsa) AAAA/],
];
for (const file of files.filter((f) => /\.(html|json|js|css|xml|txt|svg)$/.test(f) && !f.includes("LICENSE"))) {
  out(file).split("\n").forEach((line, i) => {
    // Report where, never what.
    for (const [what, pattern] of PRIVATE) if (pattern.test(line)) bad(`${file}:${i + 1} may contain ${what}`);
  });
}

/* ---------- report ---------- */
try {
  const changed = execFileSync("git", ["-C", repoDir, "status", "--porcelain", "--", config.docsRoot, ":(glob)*.md", "LICENSE"], { encoding: "utf8" }).trim();
  notes.push(changed ? `source documents with uncommitted changes:\n${changed}` : "source documents are unchanged in git");
} catch {
  notes.push("git is not available, so changes to source documents were not checked");
}

const hosts = [...new Set([...outside.keys()].map((u) => u.match(/^[a-z]+:\/\/([^/]+)/i)?.[1] ?? u))];
console.log(`source pages: ${sources.length}  published: ${manifest.pages.length}  words in sources: ${words}`);
console.log(`diagrams: ${diagramCount}  links checked: ${links}  search sections: ${index.length}  home page code lines: ${quoted}`);
console.log(`ordinary links leave the site only for: ${hosts.join(", ")}`);
for (const note of notes) console.log("note:", note);
for (const problem of problems) console.log("PROBLEM:", problem);
console.log(`problems: ${problems.length}`);
process.exit(problems.length ? 1 : 0);
