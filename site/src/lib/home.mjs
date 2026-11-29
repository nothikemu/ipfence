// The home page. Wherever it states a fact about ipfence it quotes the
// documentation; a quotation that has disappeared stops the build.
import { codeBlocks, fence, listBlock, paragraphs, quoteBlock, section } from "./source.mjs";
import { resolveLink } from "./links.mjs";
import { escapeHtml as e } from "./html.mjs";
import { sprites, tally } from "./art.mjs";

export function homePage({ read, renderer, context, nav, link, pageLink, config }) {
  const docs = config.docsRoot;
  const files = {
    readme: "README.md",
    changelog: "CHANGELOG.md",
    what: `${docs}/guide/01-what-it-does.md`,
    story: `${docs}/guide/03-story-of-an-attack.md`,
    start: `${docs}/guide/04-getting-started.md`,
    threat: `${docs}/privacy-and-threat-model.md`,
    testing: `${docs}/internals/09-testing.md`,
  };
  const text = Object.fromEntries(Object.entries(files).map(([key, path]) => [key, read(path)]));
  const to = (key) => pageLink(link)(files[key]);

  /** Renders Markdown quoted from a source file, with links rewritten for the home page. */
  const quote = (key, markdown, tableNames = []) => {
    const { html } = renderer.render(markdown, {
      resolve: (href) => resolveLink(files[key], href, context, ""),
    });
    let table = 0;
    return html.replace(/aria-label="Table \d+"/g, () => `aria-label="${e(tableNames[table++] ?? "Table")}"`);
  };

  const need = (value, what) => {
    if (!value) throw new Error(`home page: ${what} is no longer in the documentation`);
    return value;
  };
  const lines = (key, heading, ...wanted) => {
    const available = codeBlocks(section(text[key], heading)).flatMap((b) => b.text.split("\n"));
    const chosen = wanted.map((w) =>
      need(available.find((l) => l.replace(/\s+#.*$/, "").endsWith(w)), `the command "${w}"`).replace(/\s+#.*$/, ""),
    );
    return quote(key, fence({ language: "sh", text: chosen.join("\n") }));
  };

  const example = codeBlocks(section(text.what, "A thirty-second example"));
  const logLine = need(example.find((b) => b.text.includes("Failed password")), "the example log line");
  const decision = need(example.find((b) => b.text.includes("event=ban")), "the example decision");
  const element = need(example.find((b) => b.text.includes("elements =")), "the example firewall entry");
  const status = need(
    codeBlocks(section(text.story, "Act 5: the ban")).find((b) => b.text.includes("Active bans (1)")),
    "the recorded status report",
  );
  /** A recorded output block, labelled with what it is. */
  const output = (key, block, caption) =>
    quote(key, fence({ language: "", text: block.text })).replace(">Plain text<", `>${e(caption)}<`);

  const observe = need(paragraphs(section(text.readme, "What it does, precisely")).find((p) => p.includes("observe mode")), "the observe mode sentence");
  const unreleased = need(paragraphs(section(text.changelog, "0.1.0 (unreleased)")).find((p) => p.includes("No release")), "the release note");
  const testedHeading = need(text.testing.match(/^## Observed results \((.+)\)$/m), "the dated test results");
  const testedCaveat = need(
    paragraphs(section(text.testing, testedHeading[0].slice(3))).find((p) => p.includes("Results describe")),
    "the testing caveat",
  );
  const clone = need(codeBlocks(section(text.start, "Step 1: build"))[0], "the clone command").text.split("\n").slice(0, 2).join("\n");
  const firstRun = section(text.readme, "First run");
  const initNote = need(paragraphs(firstRun).find((p) => p.startsWith("`init`")), "the note about init");

  const pageCount = nav.order.length;
  const siteMap = nav.sections
    .map(
      (s) => `<div class="map-section"><h3>${e(s.title)}</h3><ul>
${s.items.map((i) => `<li><a href="${pageLink(link)(i.path)}">${e(i.label)}</a></li>`).join("\n")}
</ul></div>`,
    )
    .join("\n");

  return `<div class="home">
<section class="hero" aria-labelledby="hero-title">
<h1 id="hero-title">A doorman for your Linux server</h1>
<div class="lead">${quote("what", paragraphs(section(text.what, "The one-sentence version"))[0])}</div>
<ul class="actions">
<li><a class="button primary" href="${to("what")}">Read what it does</a></li>
<li><a class="button" href="${to("start")}">Install it carefully</a></li>
</ul>
<div class="note">${quote("readme", quoteBlock(text.readme))}${quote("changelog", unreleased)}</div>
</section>

<section aria-labelledby="gate-title">
<h2 id="gate-title">Who gets through</h2>
<figure class="gate">
<div class="gate-board">
<div class="from from-blocked">${sprites.attacker()}<p><code>203.0.113.50</code><span>guessing the root password</span></p><span class="flow">${sprites.packets("#a4321b")}</span></div>
<div class="to to-blocked"><p><strong>Dropped</strong><span>The connection times out</span></p></div>
<div class="from from-allowed">${sprites.visitor()}<p><code>203.0.113.60</code><span>an ordinary visitor</span></p><span class="flow">${sprites.through()}</span></div>
<div class="to to-allowed">${sprites.server()}<p><strong>Gets through</strong><span>Your server answers</span></p></div>
<div class="wall" aria-hidden="true"><span class="wall-stop">${sprites.stop()}</span><span class="wall-gap"></span></div>
</div>
<figcaption>From a recorded run on a disposable Debian 13 virtual machine, after the fifth wrong password. Both are documentation addresses. <a href="${to("story")}">Follow the whole attack</a>.</figcaption>
</figure>
</section>

<section aria-labelledby="how-title">
<h2 id="how-title">How it works</h2>
<ol class="steps">
<li><h3>The server writes down the failure</h3>
<p>SSH records it in the system journal. Nginx and Caddy record requests in their access logs.</p>
${output("what", logLine, "What sshd wrote")}</li>
<li><h3>ipfence checks who wrote it</h3>
<p>journald records which program and which user sent each message. An SSH failure counts only if sshd, running as root, sent it, so a line someone else writes is ignored.</p></li>
<li><h3>It counts</h3>
<div class="counting">${tally()}<p>5 SSH failures from one address within 10&nbsp;minutes, or 3 exploit probes in a web log. This server, private addresses (by default) and anything you allowlist are never banned automatically.</p></div></li>
<li><h3>It records the ban, then tells the firewall</h3>
${output("what", decision, "What ipfence logged")}
${output("what", element, "What the firewall then held")}</li>
<li><h3>The kernel does the blocking</h3>
<p>It drops that address's packets for 15&nbsp;minutes, for 6&nbsp;hours the next time, and for 7&nbsp;days after that. It carries on even if ipfence is stopped.</p></li>
</ol>
</section>

<section aria-labelledby="modes-title">
<h2 id="modes-title">Watching first, blocking when you say</h2>
<div class="modes">
<div class="mode mode-watch">
<h3>Watching: the default</h3>
${quote("readme", observe)}
${lines("readme", "First run", "systemctl enable --now ipfence", "ipfence status")}
</div>
<div class="mode mode-block">
<h3>Blocking: after you enable it</h3>
${lines("readme", "First run", "sudo ipfence enable")}
<p>Stopping or restarting the daemon does not remove the rules. This does:</p>
${lines("readme", "Daily use", "ipfence disable --yes")}
</div>
</div>
<p>SSH detection turns on by itself once every check passes. Nginx and Caddy stay off until you enable them and say <a href="${pageLink(link)(`${docs}/web-servers.md`)}">how visitors reach you</a>.</p>
</section>

<section aria-labelledby="privacy-title" class="privacy">
<h2 id="privacy-title">What stays on your machine</h2>
<div class="privacy-body">
${quote("readme", section(text.readme, "Privacy contract"))}
</div>
</section>

<section aria-labelledby="limits-title">
<h2 id="limits-title">What it cannot protect you from</h2>
<div class="limits">
<div><h3>What it does not do</h3>
${quote("readme", listBlock(section(text.readme, "What it does not do")))}</div>
<div><h3>What it will not stop</h3>
${quote("threat", section(text.threat, "Not defended against"))}</div>
</div>
</section>

<section aria-labelledby="install-title">
<h2 id="install-title">Build, install, first run</h2>
<p>Try it on a machine you can still reach another way, such as your provider's console. <a href="${to("start")}">Getting started</a> walks through each step and what you should see.</p>
<h3>Get the code</h3>
${quote("start", fence({ language: "sh", text: clone }))}
<h3>Build and install</h3>
${quote("readme", section(text.readme, "Build and install"))}
<h3>First run</h3>
${quote("readme", fence(codeBlocks(firstRun)[0]))}
${quote("readme", initNote)}
</section>

<section aria-labelledby="daily-title">
<h2 id="daily-title">Day to day</h2>
${quote("readme", section(text.readme, "Daily use"))}
<h3>If you are locked out</h3>
${quote("readme", section(text.readme, "If you are locked out"))}
</section>

<section aria-labelledby="status-title">
<h2 id="status-title">What a ban looks like in the status report</h2>
<p>Recorded on a disposable Debian 13 virtual machine, shortened where marked. <a href="${pageLink(link)(`${docs}/guide/05-reading-status.md`)}">Every line is explained</a>.</p>
${output("story", status, "Part of the status report")}
</section>

<section aria-labelledby="tested-title">
<h2 id="tested-title">How far it has been tested</h2>
<p>Results observed on ${e(testedHeading[1])}.</p>
${quote("readme", section(text.readme, "Supported systems"), ["Tested systems", "Other firewall tools"])}
${quote("testing", testedCaveat)}
<p><a href="${to("testing")}">What each test layer proves, and what it cannot</a></p>
</section>

<section aria-labelledby="manual-title" class="sitemap">
<h2 id="manual-title">The whole manual</h2>
<p>All ${pageCount} pages, as they are in the repository. <a href="${link("docs/")}">Start at the manual index</a> or <a href="${link("search/")}">search it</a>.</p>
<div class="map">
${siteMap}
</div>
</section>
</div>`;
}
