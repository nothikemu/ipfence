// Checks the built site in a real browser: every page at desktop and phone
// widths (accessibility rules, layout, network), narrow widths and enlarged
// text, keyboard use, copy buttons, search, and reading without JavaScript.
//
// Run `npm run build` first. Exits non-zero if anything fails.
import { mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { chromium } from "playwright";
import { serve } from "./preview.mjs";
import { siteDir } from "./build.mjs";

const manifest = JSON.parse(readFileSync(join(siteDir, "dist", "pages.json"), "utf8"));
const routes = ["", ...manifest.pages.map((p) => p.route), "license/", "search/", "search/#q=ban"];
const AXE = readFileSync(join(siteDir, "node_modules", "axe-core", "axe.min.js"), "utf8");
const WCAG = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

const failures = [];
const warnings = new Map();
const fail = (where, message) => failures.push(`${where}: ${message}`);
const warn = (message, where) => warnings.set(message, [...(warnings.get(message) ?? []), where]);
let checks = 0;
const expect = (condition, where, message) => {
  checks++;
  if (!condition) fail(where, message);
};

const server = await serve({ port: 0 });
const browser = await chromium.launch();

/** A fresh context whose problems (errors, foreign requests) are all recorded. */
async function open(name, options) {
  const context = await browser.newContext(options);
  const page = await context.newPage();
  page.on("console", (m) => {
    // Failed loads are reported below with their address.
    if (m.type() === "error" && !m.text().startsWith("Failed to load resource")) fail(name, `console error: ${m.text()}`);
  });
  page.on("pageerror", (error) => fail(name, `page error on ${page.url()}: ${error.message}`));
  context.on("request", (request) => {
    const url = request.url();
    if (!url.startsWith(server.origin) && !url.startsWith("data:")) fail(name, `request leaves the site: ${url}`);
  });
  page.on("response", (r) => {
    if (r.status() >= 400 && r.request().resourceType() !== "document") fail(name, `HTTP ${r.status()}: ${r.url()}`);
  });
  const go = async (route) => {
    // Moving only between fragments of one page would not load it again.
    if (route.includes("#")) await page.goto("about:blank");
    const response = await page.goto(server.url + route, { waitUntil: "load" });
    await page.evaluate(() => document.fonts?.ready).catch(() => {});
    return response;
  };
  return { context, page, go };
}

async function layout(page, where) {
  const result = await page.evaluate(() => {
    const root = document.documentElement;
    const escaping = [];
    for (const element of document.querySelectorAll("body *")) {
      const box = element.getBoundingClientRect();
      if (!box.width || box.right <= root.clientWidth + 1) continue;
      if (element.closest("pre, .table-scroll, .diagram-art, .skip, .visually-hidden")) continue;
      escaping.push(`${element.tagName.toLowerCase()}.${element.getAttribute("class") ?? ""} (${Math.round(box.right)}px)`);
    }
    return { sideways: root.scrollWidth - root.clientWidth, escaping: escaping.slice(0, 3) };
  });
  expect(result.sideways <= 1, where, `the page scrolls sideways by ${result.sideways}px`);
  expect(!result.escaping.length, where, `content sticks out: ${result.escaping.join(", ")}`);
}

async function frame(page, where) {
  const basics = await page.evaluate(async () => ({
    title: document.title,
    h1: document.querySelectorAll("h1").length,
    main: Boolean(document.querySelector("main#main")),
    lang: document.documentElement.lang,
    // Asked for by name: a page without code would not fetch the code face itself.
    fonts: (await Promise.all(["17px Atkinson", "17px 'Atkinson Mono'", "600 20px Pixelify"].map((f) => document.fonts.load(f)))).every((faces) => faces.length > 0),
  }));
  expect(basics.title, where, "empty title");
  expect(basics.h1 === 1, where, `${basics.h1} h1 headings`);
  expect(basics.main && basics.lang === "en", where, "missing main or language");
  expect(basics.fonts, where, "the bundled fonts did not load");
}

async function axe(page, where) {
  await page.addScriptTag({ content: AXE });
  const found = await page.evaluate(async () => {
    const report = await globalThis.axe.run(document, { resultTypes: ["violations"] });
    return report.violations.map((v) => ({ id: v.id, tags: v.tags, help: v.help, count: v.nodes.length, nodes: v.nodes.slice(0, 2).map((n) => n.target.join(" ")) }));
  });
  checks++;
  for (const v of found) {
    const detail = `${v.id}: ${v.help} (${v.count}x, e.g. ${v.nodes.join("; ")})`;
    if (v.tags.some((t) => WCAG.includes(t))) fail(where, `accessibility ${detail}`);
    else warn(`best practice ${v.id}: ${v.help}`, `${where} ${v.nodes[0]}`);
  }
}

try {
  /* every page, desktop and phone */
  for (const [name, options] of [
    ["desktop 1440", { viewport: { width: 1440, height: 900 } }],
    ["phone 390", { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true }],
  ]) {
    const { context, page, go } = await open(name, options);
    for (const route of [...routes, "no-such-page/deeper"]) {
      const where = `${name} /${route}`;
      const response = await go(route);
      const wanted = route.startsWith("no-such") ? 404 : 200;
      expect(response.status() === wanted, where, `HTTP ${response.status()}, expected ${wanted}`);
      if (route.includes("q=")) await page.waitForSelector("#search-results li", { timeout: 5000 });
      await frame(page, where);
      await layout(page, where);
      await axe(page, where);
    }
    await context.close();
    console.log(`${name}: ${routes.length + 1} pages`);
  }

  /* other widths, layout only */
  for (const width of [320, 768, 1024, 1180]) {
    const { context, page, go } = await open(`width ${width}`, { viewport: { width, height: 800 } });
    for (const route of routes) {
      await go(route);
      await layout(page, `width ${width} /${route}`);
    }
    await context.close();
    console.log(`width ${width}: ${routes.length} pages`);
  }

  /* text at twice the size */
  {
    const { context, page, go } = await open("large text", { viewport: { width: 1280, height: 800 } });
    for (const route of ["", "docs/", "docs/reference/commands/", "docs/guide/05-reading-status/", "search/#q=ban"]) {
      await go(route);
      await page.addStyleTag({ content: "html{font-size:200%}" });
      await layout(page, `large text /${route}`);
    }
    await context.close();
  }

  /* touch sizes and phone input behaviour */
  {
    const { context, page, go } = await open("touch", { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
    for (const route of ["", "docs/reference/commands/", "docs/architecture/", "search/"]) {
      await go(route);
      const small = await page.evaluate(() =>
        [...document.querySelectorAll(".button, .copy, .directory ul:not(.badges) a, summary, input[type=search]")]
          .map((el) => ({ el, box: el.getBoundingClientRect() }))
          .filter(({ el, box }) => box.height && !el.closest(".skip") && box.height < 39.5)
          .map(({ el, box }) => `${el.tagName.toLowerCase()}.${el.className} ${Math.round(box.height)}px`),
      );
      expect(!small.length, `touch /${route}`, `targets under 40px: ${[...new Set(small)].slice(0, 4).join(", ")}`);
      const zooming = await page.evaluate(() => [...document.querySelectorAll("input")].filter((i) => i.type !== "checkbox" && parseFloat(getComputedStyle(i).fontSize) < 16).length);
      expect(zooming === 0, `touch /${route}`, "an input under 16px would make iOS zoom");
    }
    await go("docs/reference/commands/");
    expect(!(await page.locator(".toc details").getAttribute("open").then((v) => v !== null)), "touch toc", '"On this page" should start closed on a phone');
    await page.locator(".jump a").tap();
    await page.waitForTimeout(100);
    const top = await page.evaluate(() => Math.abs(document.getElementById("directory").getBoundingClientRect().top));
    expect(top < 40, "touch All pages", `the button did not reach the directory (${Math.round(top)}px away)`);
    await context.close();
  }

  /* keyboard, focus, copy buttons, diagrams */
  {
    const { context, page, go } = await open("keyboard", { viewport: { width: 1440, height: 900 }, permissions: ["clipboard-read", "clipboard-write"] });
    for (const route of ["", "docs/guide/03-story-of-an-attack/"]) {
      await go(route);
      await page.keyboard.press("Tab");
      const first = await page.evaluate(() => ({ skip: document.activeElement.classList.contains("skip"), top: document.activeElement.getBoundingClientRect().top }));
      expect(first.skip && first.top >= 0, `keyboard /${route}`, "the first Tab should show the skip link");
      await page.keyboard.press("Enter");
      expect(await page.evaluate(() => document.activeElement.id === "main"), `keyboard /${route}`, "the skip link should move focus to the content");

      const unseen = [];
      for (let i = 0; i < 60; i++) {
        await page.keyboard.press("Tab");
        const state = await page.evaluate(() => {
          const el = document.activeElement;
          const style = getComputedStyle(el);
          const box = el.getBoundingClientRect();
          return { name: `${el.tagName.toLowerCase()}.${el.getAttribute("class") ?? ""}`, ring: style.outlineStyle !== "none" && parseFloat(style.outlineWidth) >= 2, visible: box.width > 0 && box.bottom > 0 && box.top < innerHeight };
        });
        if (!state.ring || !state.visible) unseen.push(`${state.name}${state.ring ? " off screen" : " no focus ring"}`);
      }
      expect(!unseen.length, `keyboard /${route}`, `focus not visible: ${[...new Set(unseen)].slice(0, 4).join(", ")}`);
    }

    await go("docs/guide/04-getting-started/");
    const block = page.locator('.code[data-language="sh"]').first();
    await block.locator(".copy").focus();
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => document.querySelector('.code[data-language="sh"] .copy')?.textContent === "Copied");
    const copied = await page.evaluate(() => navigator.clipboard.readText());
    const shown = await block.locator("pre").textContent();
    expect(copied.replace(/\r/g, "") === shown.replace(/\n$/, ""), "copy", "the clipboard does not match the block");
    expect((await page.locator('body > [role="status"]').textContent()).includes("Copied"), "copy", "copying was not announced");

    await go("docs/guide/06-everyday-tasks/");
    const session = page.locator(".code[data-copy]").first();
    await session.locator(".copy").click();
    const commands = (await page.evaluate(() => navigator.clipboard.readText())).replace(/\r/g, "");
    expect(commands && commands === (await session.getAttribute("data-copy")), "copy commands", "a terminal session should copy only its commands");
    expect(!commands.includes("$ "), "copy commands", "prompts were copied");
    expect(await page.locator(".toc details").evaluate((d) => d.open), "toc", '"On this page" should be open beside the article');

    await go("docs/architecture/");
    const art = page.locator(".diagram-art").first();
    const bar = page.locator(".diagram-bar").first();
    await bar.waitFor({ state: "visible" });
    await bar.locator("button").click();
    expect(await art.evaluate((a) => a.scrollWidth <= a.clientWidth + 2), "diagram", "Fit to page did not fit the diagram");
    expect((await bar.locator("button").textContent()) === "Show full size", "diagram", "the button should offer full size again");
    await bar.locator("button").click();
    expect(await art.evaluate((a) => a.scrollWidth > a.clientWidth), "diagram", "full size was not restored");
    expect(await page.evaluate(() => document.getAnimations().length === 0), "motion", "something is animating");
    await context.close();
  }

  /* search */
  {
    const { context, page, go } = await open("search", { viewport: { width: 1440, height: 900 } });
    // A word in a request's address reaches whoever hosts the site.
    const sent = [];
    context.on("request", (request) => {
      if (/nftables|allowlist|unban/i.test(new URL(request.url()).search)) sent.push(request.url());
    });
    await go("");
    await page.locator("#site-search").fill("nftables");
    await page.locator("#site-search").press("Enter");
    await page.waitForSelector("#search-results li");
    expect(page.url().endsWith("search/#q=nftables"), "search", `the masthead search went to ${page.url()}`);

    const results = async (query) => {
      await page.locator("#query").fill(query);
      await page.waitForFunction((q) => document.getElementById("search-status").textContent.includes(`“${q}”`), query);
      return page.locator("#search-results li a").evaluateAll((links) => links.map((a) => ({ text: a.textContent, href: a.getAttribute("href") })));
    };
    expect((await results("unban"))[0]?.text.toLowerCase().includes("unban"), "search", "unban should lead with the unban section");
    expect((await results("docker published ports")).some((r) => r.href.includes("firewall-and-docker")), "search", "the Docker page was not found");
    expect((await results("zzzxqj")).length === 0, "search", "nonsense should find nothing");
    expect((await page.locator("#search-status").textContent()).startsWith("No section"), "search", "no message for an empty result");
    expect((await results("<img src=x onerror=alert(1)>")).length >= 0 && (await page.locator("#search img").count()) === 0, "search", "typed text became markup");
    await results("allowlist");
    await page.locator("#search-results li a").first().click();
    await page.waitForLoadState("load");
    expect((await page.locator("article#content").count()) === 1, "search", "a result did not open a manual page");
    expect(!sent.length, "search privacy", `the search words were sent to the server: ${sent[0]}`);
    await context.close();
  }

  /* without JavaScript */
  {
    const { context, page, go } = await open("no script", { viewport: { width: 390, height: 844 }, javaScriptEnabled: false });
    await page.goto(server.url, { waitUntil: "load" });
    expect(await page.locator(".gate .to-allowed strong").isVisible(), "no script", "the home page is incomplete");
    expect((await page.locator(".directory a").count()) >= manifest.pages.length, "no script", "the directory is incomplete");
    await page.goto(server.url + "docs/guide/01-what-it-does/", { waitUntil: "load" });
    expect((await page.locator("article#content").innerText()).split(/\s+/).length > 500, "no script", "the article is missing");
    expect(await page.locator(".diagram-art svg").first().isVisible(), "no script", "the diagram is missing");
    await page.locator(".directory a", { hasText: "Concepts" }).click();
    await page.waitForLoadState("load");
    expect((await page.locator("h1").textContent()).includes("Concepts"), "no script", "a directory link did not work");
    await go("docs/");
    await page.locator("#site-search").fill("secretword");
    const asked = [];
    context.on("request", (request) => asked.push(request.url()));
    await page.locator("#site-search").press("Enter");
    await page.waitForURL(/search\//);
    expect(!asked.some((u) => u.includes("secretword")), "no script", "the search words were sent to the server");
    const explanation = page.locator("#search noscript p");
    expect((await explanation.isVisible()) && (await explanation.innerText()).includes("Searching needs JavaScript"), "no script", "search should explain itself");
    await context.close();
  }

  /* screenshots for review */
  {
    const shots = join(siteDir, "screenshots");
    mkdirSync(shots, { recursive: true });
    for (const [width, mobile] of [[1440, false], [390, true]]) {
      const { context, page, go } = await open("screenshots", { viewport: { width, height: mobile ? 844 : 900 }, isMobile: mobile, hasTouch: mobile });
      for (const [route, name] of [["", "home"], ["docs/reference/commands/", "commands"], ["no-such-page", "missing"]]) {
        await go(route);
        await page.screenshot({ path: join(shots, `check-${name}-${width}.png`), fullPage: true });
      }
      await context.close();
    }
  }
} finally {
  await browser.close();
  await server.close();
}

for (const [message, places] of warnings) console.log(`warn ${message} [${places.length} places, e.g. ${places[0]}]`);
for (const message of failures.slice(0, 80)) console.log(`FAIL ${message}`);
console.log(`browser checks: ${checks}  failures: ${failures.length}  warning kinds: ${warnings.size}`);
process.exit(failures.length ? 1 : 0);
