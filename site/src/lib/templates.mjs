// The page frame: masthead, directory, footer.
import { relativeHref, routeFor } from "./links.mjs";
import { escapeHtml as e } from "./html.mjs";
import { wordmark } from "./art.mjs";

export const FONTS = [
  ["Atkinson", 400, "normal", "atkinson-hyperlegible-next"],
  ["Atkinson", 700, "normal", "atkinson-hyperlegible-next"],
  ["Atkinson", 400, "italic", "atkinson-hyperlegible-next"],
  ["Atkinson", 700, "italic", "atkinson-hyperlegible-next"],
  ["Atkinson Mono", 400, "normal", "atkinson-hyperlegible-mono"],
  ["Atkinson Mono", 700, "normal", "atkinson-hyperlegible-mono"],
  ["Pixelify", 600, "normal", "pixelify-sans"],
];

/**
 * Everything a page needs to know about where it is. `link` makes an address
 * for a route or file; the 404 page passes an absolute base instead.
 */
export function createSite({ config, nav, stamp, facts }) {
  const linker = (route, base) => (to) => (base ? base + to : relativeHref(route, to));
  const pageLink = (link) => (source) => link(routeFor(source, config.docsRoot));

  function masthead(link, current, withSearch) {
    const items = [
      ["", "Home", current === "home"],
      ["docs/", "Manual", current === "manual"],
      [routeFor(`${config.docsRoot}/guide/04-getting-started.md`, config.docsRoot), "Get started", current === "start"],
      [routeFor(`${config.docsRoot}/guide/06-everyday-tasks.md`, config.docsRoot), "Everyday tasks", current === "tasks"],
    ];
    return `<header class="masthead">
<div class="brand">
<a class="wordmark" translate="no" href="${link("")}"><span class="visually-hidden">${e(config.title)} home page</span>${wordmark()}</a>
<p class="tagline">${e(config.tagline)}</p>
<dl class="plate">
${facts.map(([name, value]) => `<div><dt>${e(name)}</dt><dd>${e(value)}</dd></div>`).join("\n")}
</dl>
</div>
<div class="course" aria-hidden="true"></div>
<div class="bar">
<nav aria-label="Main">
<ul>
${items.map(([to, label, here]) => `<li><a class="button" href="${link(to)}"${here ? ' aria-current="page"' : ""}>${label}</a></li>`).join("\n")}
<li><a class="button" href="${e(config.repositoryUrl)}" rel="noreferrer">Source code</a></li>
<li class="jump"><a class="button" href="#directory">All pages</a></li>
</ul>
</nav>
${withSearch ? `<form class="search" role="search" action="${link("search/")}" method="get">
<label class="visually-hidden" for="site-search">Search the manual</label>
<input id="site-search" type="search" placeholder="Search the manual…" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" enterkeyhint="search">
<button class="button" type="submit">Search</button>
</form>` : ""}
</div>
</header>`;
  }

  function directory(link, currentPath) {
    const toPage = pageLink(link);
    const item = (path, label) =>
      `<li><a href="${toPage(path)}"${path === currentPath ? ' aria-current="page"' : ""}>${e(label)}</a></li>`;
    const sections = nav.sections
      .map(
        (section, i) => `<p class="group" id="group-${i}">${e(section.title)}</p>
<ul aria-labelledby="group-${i}">
${section.items.map((x) => item(x.path, x.label)).join("\n")}${section.title === "Project files" ? `\n<li><a href="${link("license/")}"${currentPath === "LICENSE" ? ' aria-current="page"' : ""}>Licence</a></li>` : ""}
</ul>`,
      )
      .join("\n");
    return `<nav class="directory" id="directory" aria-label="All pages">
<p class="panel-title">The manual</p>
<ul>
${item(nav.index, nav.labelOf(nav.index))}
<li><a href="${link("search/")}"${currentPath === "search" ? ' aria-current="page"' : ""}>Search</a></li>
</ul>
${sections}
<ul class="badges" aria-label="About this site">
<li><a class="badge badge-tape" href="${link("license/")}"><span>MIT</span> licensed</a></li>
<li><span class="badge badge-ink"><span>no</span> trackers</span></li>
<li><span class="badge badge-brick"><span>reads</span> without JS</span></li>
</ul>
</nav>`;
  }

  function footer(link) {
    const toPage = pageLink(link);
    return `<footer class="footer">
<ul>
<li><a href="${link("license/")}">MIT licence</a></li>
<li><a href="${toPage("CONTRIBUTING.md")}">Contributing</a></li>
<li><a href="${toPage("SECURITY.md")}">Security policy</a></li>
<li><a href="${toPage("CHANGELOG.md")}">Changelog</a></li>
<li><a href="${e(config.repositoryUrl)}" rel="noreferrer">Source on GitHub</a></li>
</ul>
<p>Made from the Markdown files in the repository${stamp ? `, ${e(stamp)}` : ""}. No cookies, trackers or remote files.</p>
</footer>`;
  }

  /** A whole page. `main` receives the link maker for this route. */
  function page({ route, title, description, current, currentPath, bodyClass, main, scripts = [], base }) {
    const link = linker(route, base);
    const heading = title === config.title ? `${config.title}: ${config.tagline}` : `${title} | ${config.title}`;
    const address = config.siteUrl + route;
    const picture = config.siteUrl + "assets/social.png";
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>${e(heading)}</title>
<meta name="description" content="${e(description)}">
${config.indexable ? "" : '<meta name="robots" content="noindex, nofollow">\n'}<meta name="theme-color" media="(min-width: 880px)" content="#1f3547">
<meta name="theme-color" media="(max-width: 879px)" content="#ffffff">
<meta name="referrer" content="no-referrer">
<meta property="og:type" content="website">
<meta property="og:site_name" content="${e(config.title)}">
<meta property="og:title" content="${e(heading)}">
<meta property="og:description" content="${e(description)}">
<meta property="og:url" content="${e(address)}">
<meta property="og:image" content="${e(picture)}">
<meta property="og:image:alt" content="The ipfence name in pixel letters above a brick wall">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="${link("assets/art/favicon.svg")}" type="image/svg+xml">
<link rel="preload" href="${link("assets/fonts/atkinson-hyperlegible-next-latin-400-normal.woff2")}" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="${link("assets/site.css")}">
<script type="module" src="${link("assets/site.js")}"></script>
${scripts.map((s) => `<script type="module" src="${link(s)}"></script>`).join("\n")}
</head>
<body class="${bodyClass}">
<a class="skip" href="#main">Skip to the content</a>
<div class="sheet">
${masthead(link, current, currentPath !== "search")}
<div class="columns">
<main id="main" tabindex="-1">
${main(link)}
</main>
${directory(link, currentPath)}
</div>
${footer(link)}
</div>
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
