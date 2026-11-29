// The page frame: a small header, the manual's menu where there is a manual, and
// a quiet footer.
import { relativeHref, routeFor } from "./links.mjs";
import { escapeHtml as e } from "./html.mjs";
import { COLOURS, wordmark } from "./art.mjs";
import { mascot } from "./mascot.mjs";

export const FONTS = [
  ["Atkinson", 400, "normal", "atkinson-hyperlegible-next"],
  ["Atkinson", 700, "normal", "atkinson-hyperlegible-next"],
  ["Atkinson", 400, "italic", "atkinson-hyperlegible-next"],
  ["Atkinson", 700, "italic", "atkinson-hyperlegible-next"],
  ["Atkinson Mono", 400, "normal", "atkinson-hyperlegible-mono"],
  ["Atkinson Mono", 700, "normal", "atkinson-hyperlegible-mono"],
];

/**
 * Everything a page needs to know about where it is. `link` makes an address
 * for a route or file; the 404 page passes an absolute base instead.
 */
export function createSite({ config, nav, stamp }) {
  const linker = (route, base) => (to) => (base ? base + to : relativeHref(route, to));
  const pageLink = (link) => (source) => link(routeFor(source, config.docsRoot));

  function header(link, current) {
    const home = link("");
    const toPage = pageLink(link);
    const docs = config.docsRoot;
    const items = [
      [home, "Home", "home"],
      [link("docs/"), "Manual", "manual"],
      [toPage(`${docs}/guide/04-getting-started.md`), "Install", "install"],
      [toPage(`${docs}/reference/commands.md`), "Commands", "commands"],
      [toPage(`${docs}/troubleshooting.md`), "Troubleshooting", "troubleshooting"],
      [config.repositoryUrl, "Source", "source"],
    ];
    return `<header class="top">
<p class="brand"><a class="wordmark" translate="no" href="${home}"><span class="visually-hidden">${e(config.title)} home page</span>${mascot("head", 2)}${wordmark("ipfence", 3.5, "#ffffff")}</a>
<span class="tagline">${e(config.tagline)}</span></p>
<nav aria-label="Main"><ul>
${items.map(([href, label, key]) => `<li><a href="${e(href)}"${key === current ? ' aria-current="page"' : ""}${key === "source" ? ' rel="noreferrer"' : ""}>${label}</a></li>`).join("\n")}
</ul></nav>
</header>`;
  }

  /** Every page of the manual, in groups that fold. The current group is open. */
  function manualMenu(link, currentPath) {
    const toPage = pageLink(link);
    const item = (href, label, here) => `<li><a href="${href}"${here ? ' aria-current="page"' : ""}>${e(label)}</a></li>`;
    const groups = nav.sections
      .map((section) => {
        const items = section.items.map((x) => item(toPage(x.path), x.label, x.path === currentPath));
        let open = section.items.some((x) => x.path === currentPath);
        if (section.title === "Project files") {
          items.push(item(link("license/"), "Licence", currentPath === "LICENSE"));
          open ||= currentPath === "LICENSE";
        }
        return `<details class="group"${open ? " open" : ""}><summary>${e(section.title)}</summary><ul>
${items.join("\n")}
</ul></details>`;
      })
      .join("\n");
    const search =
      currentPath === "search"
        ? ""
        : `<form class="search" role="search" action="${link("search/")}" method="get">
<label class="visually-hidden" for="site-search">Search the manual</label>
<input id="site-search" type="search" placeholder="Search…" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" enterkeyhint="search">
<button type="submit">Search</button>
</form>`;
    return `<details class="manual-menu" open><summary>Manual pages</summary>
${search}
<nav aria-label="Manual">
<ul>
${item(toPage(nav.index), nav.labelOf(nav.index), currentPath === nav.index)}
</ul>
${groups}
</nav>
</details>`;
  }

  function footer(link) {
    return `<footer class="foot">
${mascot("peek", 3)}
<p>Copyright © 2026 ipfence contributors. <a href="${link("license/")}">MIT licence</a>.</p>
<p>Built from the Markdown files in <a href="${e(config.repositoryUrl)}" rel="noreferrer">the repository</a>${stamp ? `, ${e(stamp)}` : ""}. No cookies, trackers or remote files.</p>
</footer>`;
  }

  /**
   * A whole page. `main` receives the link maker for this route; `side` fills a
   * right-hand column, and pages that belong to the manual get its menu.
   */
  function page({ route, title, description, current, currentPath, bodyClass, main, side, manual = false, scripts = [], base }) {
    const link = linker(route, base);
    const heading = title === config.title ? `${config.title}: ${config.tagline}` : `${title} | ${config.title}`;
    const layout = manual ? "manual" : side ? "with-side" : "plain";
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>${e(heading)}</title>
<meta name="description" content="${e(description)}">
${config.indexable ? "" : '<meta name="robots" content="noindex, nofollow">\n'}<meta name="theme-color" content="${COLOURS.bar}">
<meta name="referrer" content="no-referrer">
<meta property="og:type" content="website">
<meta property="og:site_name" content="${e(config.title)}">
<meta property="og:title" content="${e(heading)}">
<meta property="og:description" content="${e(description)}">
<meta property="og:url" content="${e(config.siteUrl + route)}">
<meta property="og:image" content="${e(config.siteUrl + "assets/social.png")}">
<meta property="og:image:alt" content="ipfence, a doorman for your Linux server">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="${link("assets/art/favicon.svg")}" type="image/svg+xml">
<link rel="preload" href="${link("assets/fonts/atkinson-hyperlegible-next-latin-400-normal.woff2")}" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="${link("assets/site.css")}">
<script type="module" src="${link("assets/site.js")}"></script>
${scripts.map((s) => `<script type="module" src="${link(s)}"></script>`).join("\n")}
</head>
<body class="${bodyClass}">
<a class="skip" href="#main">Skip to the content</a>
${header(link, current)}
<div class="layout ${layout}">
${manual ? manualMenu(link, currentPath) : ""}
<main id="main" tabindex="-1">
${main(link)}
</main>
${side ? side(link) : ""}
</div>
${footer(link)}
</body>
</html>
`;
  }

  return { page, pageLink };
}

export function breadcrumbs(parts) {
  return `<nav class="breadcrumbs" aria-label="Breadcrumb"><ol>
${parts.map((p) => (p.href ? `<li><a href="${p.href}">${e(p.label)}</a></li>` : `<li${p.here ? ' aria-current="page"' : ""}>${e(p.label)}</li>`)).join("\n")}
</ol></nav>`;
}

export function contents(headings) {
  const wanted = headings.filter((h) => h.level === 2 || h.level === 3);
  if (wanted.length < 2) return "";
  let html = "";
  let nested = false;
  let open = false;
  for (const h of wanted) {
    const link = `<a href="#${e(h.id)}">${e(h.text)}</a>`;
    if (h.level === 3 && open) {
      if (!nested) html += "<ul>";
      nested = true;
      html += `<li>${link}</li>`;
      continue;
    }
    if (nested) html += "</ul>";
    if (open) html += "</li>";
    nested = false;
    open = true;
    html += `<li>${link}`;
  }
  if (nested) html += "</ul>";
  if (open) html += "</li>";
  return `<nav class="toc" data-chrome aria-label="On this page"><details open><summary>On this page</summary><ul>${html}</ul></details></nav>`;
}
