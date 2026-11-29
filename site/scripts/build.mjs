// Builds the static site into dist/ from the repository's Markdown files.
// Everything in dist/ is generated: edit the sources, not the output.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { cp, mkdir, rm, writeFile, copyFile } from "node:fs/promises";
import { dirname, join, posix, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import config from "../site.config.mjs";
import { createRenderer } from "../src/lib/markdown.mjs";
import { buildNavigation } from "../src/lib/nav.mjs";
import { resolveLink, routeFor } from "../src/lib/links.mjs";
import { codeBlocks } from "../src/lib/source.mjs";
import { breadcrumbs, contents, createSite, FONTS } from "../src/lib/templates.mjs";
import { homePage } from "../src/lib/home.mjs";
import { openStudio } from "../src/lib/studio.mjs";
import { wordmark, COLOURS } from "../src/lib/art.mjs";
import { mascot, tabIcon } from "../src/lib/mascot.mjs";
import { escapeHtml as e } from "../src/lib/html.mjs";

export const siteDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
export const repoDir = resolve(siteDir, config.repositoryRoot);
export const outDir = resolve(siteDir, config.outDir);
const modules = join(siteDir, "node_modules");

const read = (path) => readFileSync(join(repoDir, path), "utf8").replace(/\r\n/g, "\n");

function markdownIn(folder) {
  return readdirSync(join(repoDir, folder), { withFileTypes: true }).flatMap((entry) => {
    const path = folder ? posix.join(folder, entry.name) : entry.name;
    if (entry.isDirectory()) return folder ? markdownIn(path) : [];
    return entry.name.toLowerCase().endsWith(".md") ? [path] : [];
  });
}

/** Every documentation source: the root Markdown files and the whole docs tree. */
export function sourcePages() {
  return [...markdownIn(""), ...markdownIn(config.docsRoot)].sort();
}

/** The commit the documentation was last changed in, for the footer. */
function stamp() {
  const git = (...args) => execFileSync("git", ["-C", repoDir, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  const paths = ["--", config.docsRoot, ":(glob)*.md"];
  try {
    const [hash, date] = git("log", "-1", "--format=%h %cs", ...paths).split(" ");
    if (!hash) return "";
    const changed = git("status", "--porcelain", ...paths) ? ", plus changes not yet committed" : "";
    return `as of commit ${hash} (${date})${changed}`;
  } catch {
    return "";
  }
}

/** The latest commits, shown on the home page as the project's news. */
function recentCommits(limit = 6) {
  try {
    const out = execFileSync("git", ["-C", repoDir, "log", `-n${limit}`, "--no-merges", "--format=%h%x09%cs%x09%s"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
    return out.split("\n").filter(Boolean).map((line) => {
      const [hash, date, subject] = line.split("\t");
      return { hash, date, subject };
    });
  } catch {
    return [];
  }
}

async function write(path, content) {
  const target = join(outDir, path);
  await mkdir(dirname(target), { recursive: true });
  await writeFile(target, content);
}

const context = (pages) => ({
  pages: new Set(pages),
  exists: (path) => existsSync(join(repoDir, path)),
  isDirectory: (path) => statSync(join(repoDir, path)).isDirectory(),
  repositoryUrl: config.repositoryUrl,
  branch: config.branch,
  docsRoot: config.docsRoot,
});

export async function build({ log = console.log } = {}) {
  const pages = sourcePages();
  const ctx = context(pages);
  const nav = buildNavigation(read(`${config.docsRoot}/README.md`), pages, config.docsRoot);
  for (const path of nav.unlisted) log(`warning: ${path} is not linked from the documentation index`);
  const renderer = await createRenderer();
  const site = createSite({ config, nav, stamp: stamp() });

  await rm(outDir, { recursive: true, force: true });

  // Pictures first: every diagram in every page, then the social preview card.
  const diagrams = [...new Set(pages.flatMap((p) => codeBlocks(read(p)).filter((b) => b.language === "mermaid").map((b) => b.text)))];
  let drawn = new Map();
  let card = null;
  const failures = [];
  try {
    const studio = await openStudio(modules);
    try {
      const result = await studio.draw(diagrams);
      drawn = result.drawn;
      failures.push(...result.errors);
      card = await studio.picture(socialCard(), { width: 1200, height: 630 });
    } finally {
      await studio.close();
    }
  } catch (error) {
    failures.push(`the headless browser could not start: ${error.message.split("\n")[0]} (run: npx playwright install chromium)`);
  }
  for (const failure of failures) log(`warning: diagram not drawn: ${failure}`);

  const manifest = { pages: [], diagrams: { found: diagrams.length, drawn: [...drawn.values()].filter(Boolean).length } };
  const searchIndex = [];

  for (const path of nav.order) {
    const route = routeFor(path, config.docsRoot);
    const markdown = read(path);
    const rendered = renderer.render(markdown, {
      resolve: (href) => resolveLink(path, href, ctx),
      diagram: (source, heading) => {
        const svg = drawn.get(source);
        if (!svg) return null;
        const label = e(heading ? `Diagram: ${heading}` : "Diagram");
        return svg.replace(/role="graphics-document document"/, `role="img" aria-label="${label}"`).replace(/ aria-roledescription="[^"]*"/, "");
      },
    });
    const section = nav.sectionOf(path);
    await write(
      route + "index.html",
      site.page({
        route,
        title: rendered.title || nav.labelOf(path),
        description: describe(rendered.description),
        current: sectionKey(path),
        manual: true,
        currentPath: path,
        bodyClass: "doc-page",
        main: (link) => {
          const toPage = site.pageLink(link);
          const trail = [{ label: "Home", href: link("") }];
          if (path === nav.index) trail.push({ label: "Manual", here: true });
          else {
            trail.push({ label: "Manual", href: link("docs/") });
            if (section) trail.push({ label: section });
            trail.push({ label: nav.labelOf(path), here: true });
          }
          const step = (target, word, side) =>
            target ? `<a class="${side}" href="${toPage(target)}">${word} ${e(nav.labelOf(target))}</a>` : "";
          const toc = contents(rendered.headings);
          // The title comes first, then the page contents, then the rest.
          const cut = rendered.html.indexOf("</h1>") + "</h1>".length;
          const [title, body] = cut > "</h1>".length ? [rendered.html.slice(0, cut), rendered.html.slice(cut)] : ["", rendered.html];
          return `${breadcrumbs(trail)}
<div class="doc${toc ? " has-toc" : ""}">
<article id="content">
<div class="prose doc-title">${title}</div>
${toc}
<div class="prose doc-body">${body}</div>
</article>
<div class="doc-end">
<nav class="steps-between" aria-label="Previous and next page">
${step(nav.previous(path), "Previous:", "earlier")}
${step(nav.next(path), "Next:", "later")}
</nav>
<p class="source">This page is <a href="${e(`${config.repositoryUrl}/blob/${config.branch}/${path}`)}" rel="noreferrer">${e(path)}</a> in the repository.</p>
</div>
</div>`;
        },
      }),
    );

    manifest.pages.push({ source: path, route, title: rendered.title });
    for (const [i, part] of rendered.sections.entries()) {
      searchIndex.push({
        page: rendered.title || nav.labelOf(path),
        url: i === 0 ? route : `${route}#${part.id}`,
        heading: part.heading,
        text: part.text,
      });
    }
  }

  const licence = read("LICENSE");
  await write(
    "license/index.html",
    site.page({
      route: "license/",
      title: "Licence",
      description: "ipfence is released under the MIT licence.",
      current: "manual",
      manual: true,
      currentPath: "LICENSE",
      bodyClass: "doc-page",
      main: (link) => `${breadcrumbs([{ label: "Home", href: link("") }, { label: "Licence", here: true }])}
<div class="doc"><article id="content" class="prose"><h1>Licence</h1><pre class="licence">${e(licence)}</pre></article></div>`,
    }),
  );

  await write(
    "index.html",
    site.page({
      route: "",
      title: config.title,
      description: "ipfence watches your Linux server's own logs for attacks and, once you enable it, blocks the source with nftables. Its built-in parts send nothing away.",
      current: "home",
      currentPath: "",
      bodyClass: "home-page",
      ...homePage({ read, renderer, context: ctx, pageLink: site.pageLink, config, commits: recentCommits() }),
    }),
  );

  await write(
    "search/index.html",
    site.page({
      route: "search/",
      title: "Search the manual",
      description: "Search every page of the ipfence manual. The search runs in your browser.",
      current: "manual",
      manual: true,
      currentPath: "search",
      bodyClass: "search-page",
      scripts: ["assets/search.js"],
      main: (link) => `${breadcrumbs([{ label: "Home", href: link("") }, { label: "Search", here: true }])}
<div class="doc"><div class="prose" data-base="${link("")}" id="search">
<div class="search-head"><h1>Search the manual</h1>${mascot("search", 4)}</div>
<form class="search-form" role="search" action="${link("search/")}" method="get">
<label for="query">Words to look for</label>
<div><input id="query" type="search" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" enterkeyhint="search"><button type="submit">Search</button></div>
</form>
<noscript><p class="note">Searching needs JavaScript. Everything else works without it: <a href="${link("docs/")}">browse the manual index</a> or use the menu of manual pages.</p></noscript>
<p id="search-status" role="status" aria-live="polite"></p>
<ol id="search-results" class="results"></ol>
<p>The search runs in your browser over a list that came with this site. What you type is sent nowhere.</p>
</div></div>`,
    }),
  );

  await write(
    "404.html",
    site.page({
      route: "404.html",
      base: config.basePath,
      title: "Page not found",
      description: "There is no page at this address.",
      current: "",
      currentPath: "",
      bodyClass: "missing-page",
      main: (link) => `<div class="lost">${mascot("stop", 7)}<div class="doc"><article id="content" class="prose">
<h1>There is no page at this address</h1>
<p>Nothing was blocked: the address is simply wrong, or the page has moved.</p>
<ul>
<li><a href="${link("")}">Go to the home page</a></li>
<li><a href="${link("docs/")}">Open the manual index</a></li>
<li><a href="${link("search/")}">Search the manual</a></li>
</ul>
</article></div></div>`,
    }),
  );

  await write("assets/search-index.json", JSON.stringify(searchIndex));
  await write("pages.json", JSON.stringify(manifest, null, 1));
  for (const file of ["site.css", "site.js", "search.js", "search-core.js"]) {
    await mkdir(join(outDir, "assets"), { recursive: true });
    await copyFile(join(siteDir, "src", "assets", file), join(outDir, "assets", file));
  }
  await write("assets/art/favicon.svg", tabIcon());
  if (card) await write("assets/social.png", card);

  await mkdir(join(outDir, "assets", "fonts"), { recursive: true });
  const families = new Set();
  for (const [, weight, style, name] of FONTS) {
    families.add(name);
    for (const subset of ["latin", "latin-ext"]) {
      const file = `${name}-${subset}-${weight}-${style}.woff2`;
      await copyFile(join(modules, "@fontsource", name, "files", file), join(outDir, "assets", "fonts", file));
    }
  }
  for (const name of families) {
    await cp(join(modules, "@fontsource", name, "LICENSE"), join(outDir, "assets", "fonts", `${name}-LICENSE.txt`));
  }

  const everyRoute = ["", ...manifest.pages.map((p) => p.route), "license/", "search/"];
  await write(
    "sitemap.xml",
    `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${everyRoute.map((r) => `<url><loc>${e(config.siteUrl + r)}</loc></url>`).join("\n")}\n</urlset>\n`,
  );
  await write(
    "robots.txt",
    config.indexable
      ? `User-agent: *\nAllow: /\nSitemap: ${config.siteUrl}sitemap.xml\n`
      : "# Search engines are asked not to list this site: see site/README.md.\nUser-agent: *\nDisallow: /\n",
  );
  await write(".nojekyll", "");

  log(`built ${manifest.pages.length} documentation pages and ${manifest.diagrams.drawn} of ${manifest.diagrams.found} diagrams into ${config.outDir}/`);
  return manifest;
}

/** Which top bar link a manual page belongs under. */
function sectionKey(path) {
  const inDocs = path.slice(config.docsRoot.length + 1);
  const keys = { "guide/04-getting-started.md": "install", "reference/commands.md": "commands", "troubleshooting.md": "troubleshooting" };
  return keys[inDocs] ?? "manual";
}

function describe(text) {
  if (text.length <= 160) return text || config.tagline;
  return text.slice(0, 157).replace(/\s+\S*$/, "") + "…";
}

function socialCard() {
  const logo = wordmark("ipfence", 11, "#ffffff");
  return `<div style="width:1200px;height:630px;background:${COLOURS.paper};color:${COLOURS.ink};font-family:Atkinson,sans-serif">
<div style="padding:62px 80px 54px;background:${COLOURS.bar};border-bottom:12px solid ${COLOURS.brick};line-height:0">${logo}</div>
<div style="display:flex;align-items:center;gap:48px;padding:48px 80px">
<div style="flex:1">
<p style="font-size:58px;font-weight:700;line-height:1.18;margin:0 0 20px">A doorman for your Linux server</p>
<p style="font-size:29px;line-height:1.5;margin:0;color:${COLOURS.soft}">It reads your server's own logs and, once you switch blocking on, tells the firewall to ignore whoever keeps trying.</p>
</div>
<div style="line-height:0">${mascot("stop", 11)}</div>
</div>
</div>`;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  await build();
}
