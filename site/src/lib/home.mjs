// The home page: a main column and a sidebar, as open-source project sites do it.
// Commands, output and most statements are quoted from the repository; a
// quotation that has disappeared stops the build. The short sentences written
// here are the ones to update if ipfence's behaviour changes.
import { codeBlocks, fence, listBlock, paragraphs, section, tableBlock } from "./source.mjs";
import { resolveLink } from "./links.mjs";
import { escapeHtml as e } from "./html.mjs";
import { mascot } from "./mascot.mjs";

export function homePage({ read, renderer, context, pageLink, config, commits }) {
  const docs = config.docsRoot;
  const files = {
    readme: "README.md",
    changelog: "CHANGELOG.md",
    licence: "LICENSE",
    module: "go.mod",
    what: `${docs}/guide/01-what-it-does.md`,
    start: `${docs}/guide/04-getting-started.md`,
    threat: `${docs}/privacy-and-threat-model.md`,
    testing: `${docs}/internals/09-testing.md`,
  };
  const text = Object.fromEntries(Object.entries(files).map(([key, path]) => [key, read(path)]));

  const need = (value, what) => {
    if (!value) throw new Error(`home page: ${what} is no longer in the repository`);
    return value;
  };
  const claim = (key, words) => need(text[key].replace(/\s+/g, " ").includes(words), `"${words}" in ${files[key]}`);

  const example = codeBlocks(section(text.what, "A thirty-second example"));
  const record = (words, what) => need(example.find((b) => b.text.includes(words)), what);
  const transcript = [
    ["Someone at <code>203.0.113.50</code> is guessing the <code>root</code> password, and the SSH server writes each try down:", record("Failed password", "the example log line")],
    ["After the fifth within ten minutes, ipfence logs its decision:", record("event=ban", "the example decision")],
    ["It puts the address in a firewall table of its own:", record("elements =", "the example firewall entry")],
    ["And the next attempt gets nothing back:", record("Connection timed out", "the example timeout")],
  ];

  const intro = need(paragraphs(section(text.readme, "In plain English"))[0], "the plain-English introduction");
  const observe = need(
    paragraphs(section(text.readme, "What it does, precisely")).find((p) => p.includes("observe mode")),
    "the observe mode sentence",
  );
  const clone = need(codeBlocks(section(text.start, "Step 1: build"))[0], "the clone command").text.split("\n").slice(0, 2).join("\n");
  const build = section(text.readme, "Build and install");
  const needsGo = need(paragraphs(build).find((p) => p.startsWith("Needs Go")), "the Go requirement");
  const install = need(codeBlocks(build)[0], "the install commands");
  const firstRun = section(text.readme, "First run");
  const initNote = need(paragraphs(firstRun).find((p) => p.startsWith("`init`")), "the note about init");
  const firstCommands = need(codeBlocks(firstRun)[0], "the first-run commands").text.split("\n").map((l) => l.replace(/\s+#.*$/, ""));
  const steps = ["ipfence init", "systemctl enable --now ipfence", "ipfence status", "ipfence enable"]
    .map((command) => need(firstCommands.find((l) => l === `sudo ${command}`), `the command "${command}"`))
    .join("\n");
  const privacy = section(text.readme, "Privacy contract");
  const promise = need(paragraphs(privacy)[0], "the privacy statement");
  const hook = need(
    listBlock(privacy).split(/\n(?=- )/).find((item) => item.includes("[hook]")),
    "the note about the hook",
  ).replace(/^- /, "").replace(/\n\s+/g, "\n");
  const limits = listBlock(section(text.readme, "What it does not do"));
  const audit = need(
    paragraphs(section(text.threat, "Not defended against")).find((p) => p.includes("independent security audit")),
    "the audit statement",
  );
  const testedTable = tableBlock(section(text.readme, "Supported systems"));
  const testedOn = need(text.testing.match(/^## Observed results \((.+)\)$/m), "the dated test results")[1];

  // The facts in the sidebar, each checked against a repository file.
  need(/^## 0\.1\.0 \(unreleased\)$/m.test(text.changelog), "the unreleased 0.1.0 entry");
  need(text.licence.startsWith("MIT License"), "the MIT licence");
  need(text.module.startsWith("module ipfence"), "the Go module");
  claim("readme", "Requires Linux with nftables");
  claim("readme", "amd64 and arm64");
  claim("readme", "codename *Ward*");
  claim("readme", "provisional name that has not been cleared");
  claim("readme", "**under emulation only**");
  claim("readme", "have **not** been tested");
  need(section(text.readme, "Daily use").includes("disable --yes"), "the disable command");

  function main(link) {
    const page = (path) => pageLink(link)(path);
    /** Renders Markdown quoted from a repository file, with links rewritten for this page. */
    const quote = (key, markdown) =>
      renderer.render(markdown, { resolve: (href) => resolveLink(files[key], href, context, "") }).html;
    // A transcript needs no label on each line of it.
    const output = (block) =>
      quote("what", fence({ language: "", text: block.text })).replace(/<p class="code-label" data-chrome>Plain text<\/p>/, "");
    const tasks = page(`${docs}/guide/06-everyday-tasks.md`);

    return `<div class="home">
<section class="intro" aria-labelledby="intro-title">
<h1 id="intro-title">A doorman for your Linux server</h1>
<div class="intro-text">
${quote("readme", intro)}
<p>It’s an early, open-source project, and it only watches until you switch blocking on.</p>
</div>
<div class="intro-face">${mascot("stand", 6)}</div>
<p class="more"><a class="next" href="${page(files.what)}">Read what it does, in plain English</a></p>
</section>

<section aria-labelledby="story-title">
<h2 class="tab" id="story-title">Five wrong passwords later</h2>
<div class="transcript">
${transcript.map(([words, block]) => `<div class="step"><p>${words}</p>\n${output(block)}</div>`).join("\n")}
</div>
<p>Another visitor in the same test got through as usual. The ban lifts after 15&nbsp;minutes; repeat offenders get 6&nbsp;hours, then 7&nbsp;days. <a href="${page(`${docs}/guide/03-story-of-an-attack.md`)}">Follow the whole attack</a>.</p>
<p class="small">From a test run in a virtual machine, with blocking switched on. Addresses starting <code translate="no">203.0.113.</code> are reserved for examples.</p>
</section>

<section aria-labelledby="running-title">
<h2 class="tab" id="running-title">Running it</h2>
<div class="entries">
<article class="entry">
<h3>Watch first, then block</h3>
${quote("readme", observe)}
<p>Nginx and Caddy detection stays off until you turn it on and say <a href="${page(`${docs}/web-servers.md`)}">how visitors reach you</a>. Stopping the program leaves the firewall rules in place.</p>
</article>
<article class="entry">
<h3>Build and try it</h3>
<p>Use a machine you can still reach another way, such as your provider’s console.</p>
${quote("readme", needsGo)}
${quote("readme", fence({ language: "sh", text: `${clone}\n${install.text}` }))}
<p>Then, in order: see what it can protect, start it watching, read what it would ban, and only then start blocking.</p>
${quote("readme", fence({ language: "sh", text: steps }))}
${quote("readme", initNote)}
<p><a href="${page(files.start)}">Getting started</a> explains each step. After that: <a href="${tasks}">everyday tasks</a>.</p>
<p>Locked out? <code translate="no">sudo ipfence disable --yes</code> removes every ipfence rule, and there are <a href="${tasks}#i-am-locked-out">other ways back in</a>.</p>
</article>
<article class="entry">
<h3>What stays on your machine</h3>
${quote("readme", promise)}
${quote("readme", hook)}
<p><a href="${page(files.threat)}">Privacy and threat model</a></p>
</article>
<article class="entry">
<h3>What it won’t do</h3>
${quote("readme", limits)}
${quote("threat", audit)}
</article>
</div>
</section>

<section aria-labelledby="tested-title">
<h2 class="tab" id="tested-title">Tested on</h2>
${quote("readme", testedTable).replace('aria-label="Table 1"', 'aria-label="Tested systems"')}
<p>Results from ${e(testedOn)}, in virtual machines, with arm64 under emulation only. It has not been tried on physical hardware or on other distributions. <a href="${page(files.testing)}">How it was tested</a>.</p>
</section>
</div>`;
  }

  function side(link) {
    const page = (path) => pageLink(link)(path);
    const repo = config.repositoryUrl;
    const away = (href) => (/^https:/.test(href) ? ' rel="noreferrer"' : "");
    const list = (title, items) => `<nav class="box" aria-label="${e(title)}"><h2>${e(title)}</h2><ul>
${items.map(([label, href]) => `<li><a href="${e(href)}"${away(href)}>${e(label)}</a></li>`).join("\n")}
</ul></nav>`;
    const doc = (label, path) => [label, page(`${docs}/${path}`)];

    const news = commits.length
      ? `<section class="box" aria-labelledby="commits-title"><h2 id="commits-title">Recent commits <a href="${e(`${repo}/commits/${config.branch}`)}" rel="noreferrer">All commits</a></h2>
<ul class="commits">
${commits.map((c) => `<li><a href="${e(`${repo}/commit/${c.hash}`)}" rel="noreferrer">${e(c.subject)}</a> <time datetime="${e(c.date)}">${e(c.date)}</time></li>`).join("\n")}
</ul></section>`
      : "";

    return `<aside class="side" aria-label="Project">
<div class="search-box">
<form class="search" role="search" action="${link("search/")}" method="get">
<label for="site-search">Search the manual:</label>
<div><input id="site-search" type="search" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" enterkeyhint="search"><button type="submit">Search</button></div>
</form>
</div>
<section class="box" id="about" aria-labelledby="about-title"><h2 id="about-title">Project details</h2>
<table><tbody>
<tr><th scope="row">Version</th><td><a href="${page(files.changelog)}">0.1.0, unreleased</a></td></tr>
<tr><th scope="row">Licence</th><td><a href="${link("license/")}">MIT</a></td></tr>
<tr><th scope="row">Written in</th><td>Go</td></tr>
<tr><th scope="row">Runs on</th><td>Linux with nftables</td></tr>
<tr><th scope="row">Builds for</th><td>amd64, arm64</td></tr>
<tr><th scope="row">Source</th><td><a href="${e(repo)}" rel="noreferrer">GitHub</a></td></tr>
</tbody></table>
<p>No release has been tagged, so you build it yourself. The name is provisional (codename <em>Ward</em>) and hasn’t been checked against package registries or trademarks.</p>
</section>
${news}
${list("Documentation", [
  doc("What ipfence does", "guide/01-what-it-does.md"),
  doc("Concepts", "guide/02-concepts.md"),
  doc("Getting started", "guide/04-getting-started.md"),
  doc("Everyday tasks", "guide/06-everyday-tasks.md"),
  doc("Commands", "reference/commands.md"),
  doc("Settings", "configuration.md"),
  doc("Troubleshooting", "troubleshooting.md"),
  ["All pages", link("docs/")],
])}
${list("Development", [
  ["Source code", repo],
  ["Issues", `${repo}/issues`],
  doc("Code tour", "internals/00-code-tour.md"),
  doc("Design decisions", "internals/10-design-decisions.md"),
  ["Contributing", page("CONTRIBUTING.md")],
  ["Reporting a security problem", page("SECURITY.md")],
])}
</aside>`;
  }

  return { main, side };
}
