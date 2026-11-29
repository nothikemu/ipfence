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
    fonts: (await Promise.all(["17px Atkinson", "700 17px Atkinson", "17px 'Atkinson Mono'"].map((f) => document.fonts.load(f)))).every((faces) => faces.length > 0),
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
      if (await page.locator(".manual-menu").count()) await page.locator(".manual-menu > summary").tap({ timeout: 3000 }).catch(() => fail("check", "a control to press is missing"));
      const small = await page.evaluate(() =>
        [...document.querySelectorAll("header a, .next, .manual-menu a, .side li a, button, summary, input[type=search]")]
          .map((el) => ({ el, box: el.getBoundingClientRect() }))
          .filter(({ el, box }) => box.height && !el.closest(".skip") && box.height < 39.5)
          .map(({ el, box }) => `${el.tagName.toLowerCase()}.${el.className} ${Math.round(box.height)}px`),
      );
      expect(!small.length, `touch /${route}`, `targets under 40px: ${[...new Set(small)].slice(0, 4).join(", ")}`);
      const zooming = await page.evaluate(() => [...document.querySelectorAll("input")].filter((i) => i.type !== "checkbox" && parseFloat(getComputedStyle(i).fontSize) < 16).length);
      expect(zooming === 0, `touch /${route}`, "an input under 16px would make iOS zoom");
    }
    await go("docs/reference/commands/");
    const broken = await page.evaluate(() => [...document.querySelectorAll("code.whole")].filter((c) => c.getClientRects().length > 1).length);
    expect(broken === 0, "touch commands", `${broken} short names break across lines`);
    await go("");
    const split = await page.evaluate(() => [...document.querySelectorAll('.home .code[data-language="sh"] pre')].some((pre) => getComputedStyle(pre).whiteSpace !== "pre"));
    expect(!split, "touch home", "shell commands wrap on a phone");
    await go("docs/reference/commands/");
    expect(!(await page.locator(".toc details").getAttribute("open").then((v) => v !== null)), "touch toc", '"On this page" should start closed on a phone');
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
        if (await page.evaluate(() => document.activeElement === document.body)) break;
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
    await go("docs/");
    await page.locator("#site-search").fill("nftables");
    await page.locator("#site-search").press("Enter");
    await page.waitForSelector("#search-results li");
    expect(page.url().endsWith("search/#q=nftables"), "search", `the manual search went to ${page.url()}`);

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
    expect((await page.locator(".transcript pre").first().isVisible()) && (await page.locator("#about").isVisible()), "no script", "the home page is incomplete");
    await page.goto(server.url + "docs/guide/01-what-it-does/", { waitUntil: "load" });
    expect((await page.locator("article#content").innerText()).split(/\s+/).length > 500, "no script", "the article is missing");
    expect(await page.locator(".diagram-art svg").first().isVisible(), "no script", "the diagram is missing");
    expect((await page.locator(".manual-menu a").count()) >= manifest.pages.length, "no script", "the manual menu is incomplete");
    await page.locator(".manual-menu a", { hasText: "Concepts" }).click({ timeout: 3000 }).catch(() => fail("check", "a control to press is missing"));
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

  /* an open-source project site: dark bar, dense, the whole width */
  {
    const { context, page, go } = await open("home shape", { viewport: { width: 1440, height: 900 } });
    await go("");
    const links = (await page.locator("header nav a").allTextContents()).join(", ");
    expect(links === "Home, Manual, Install, Commands, Troubleshooting, Source", "home shape", `the top bar links are: ${links}`);
    const bar = await page.evaluate(() => {
      const style = getComputedStyle(document.querySelector("header"));
      const [r, g, b] = style.backgroundColor.match(/\d+/g).map(Number);
      return { light: (r + g + b) / 3, line: parseFloat(style.borderBottomWidth) };
    });
    expect(bar.light < 70 && bar.line >= 3, "home shape", "the top bar should be dark with an accent line under it");
    expect((await page.locator('.side form[role="search"]').count()) === 1, "home shape", "the sidebar has no search box");
    expect((await page.locator(".side .commits li a").count()) >= 3, "home shape", "recent commits are missing");
    expect((await page.locator(".side #about table tr").count()) >= 5, "home shape", "the project details table is missing");
    expect((await page.locator(".manual-menu").count()) === 0, "home shape", "the home page carries the whole documentation tree");
    expect((await page.locator("main a.next").count()) === 1, "home shape", "there should be exactly one main next step");
    const next = await page.locator("main a.next").first().boundingBox().catch(() => null);
    expect(next && next.y + next.height < 900, "home shape", "the next step is not on the first screen");

    for (const route of ["", "docs/guide/01-what-it-does/", "search/", "license/", "no-such-page"]) {
      await go(route);
      const look = await page.evaluate(() => ({
        pixelType: [...document.querySelectorAll("body *")].some((el) => /pixelify/i.test(getComputedStyle(el).fontFamily)),
        tiles: [...document.querySelectorAll("html, body, body *")].filter((el) => /url\(/.test(getComputedStyle(el).backgroundImage)).length,
        shadows: [...document.querySelectorAll("body *")].filter((el) => getComputedStyle(el).boxShadow !== "none").length,
        logo: document.querySelector("header .wordmark svg:not(.mascot)")?.getBoundingClientRect().width,
        canvas: getComputedStyle(document.documentElement).backgroundColor,
        gap: document.querySelector("h1").getBoundingClientRect().top - document.querySelector("header").getBoundingClientRect().bottom,
      }));
      expect(!look.pixelType, `look /${route}`, "pixel lettering is used for text");
      expect(look.tiles === 0, `look /${route}`, `${look.tiles} tiled backgrounds remain`);
      expect(look.shadows === 0, `look /${route}`, `${look.shadows} drop shadows remain`);
      expect(look.logo > 0 && look.logo <= 170, `look /${route}`, `the logo is ${look.logo}px wide`);
      expect(look.canvas === "rgb(245, 247, 249)", `look /${route}`, `the page below short content is ${look.canvas}`);
      expect(look.gap >= 12, `look /${route}`, `the title sits ${Math.round(look.gap)}px under the header`);
    }
    await context.close();
  }

  /* the mascot: on every page, never more than three, never in the way */
  for (const [name, options] of [
    ["mascot desktop", { viewport: { width: 1440, height: 900 } }],
    ["mascot phone", { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true }],
  ]) {
    const { context, page, go } = await open(name, options);
    for (const [route, scene] of [["", "stand"], ["docs/guide/01-what-it-does/", null], ["docs/reference/commands/", null], ["search/", "search"], ["license/", null], ["no-such-page", "stop"]]) {
      await go(route);
      const seen = await page.evaluate(() => {
        const all = [...document.querySelectorAll("svg.mascot")];
        const box = (el) => el?.getBoundingClientRect();
        const peek = box(document.querySelector("footer .mascot-peek"));
        const content = Math.max(...[...document.querySelector(".layout").children].map((el) => el.getBoundingClientRect().bottom));
        return {
          poses: all.map((el) => el.getAttribute("class").split("mascot-")[1]).sort(),
          shown: all.filter((el) => el.getBoundingClientRect().width > 0).length,
          silent: all.every((el) => el.getAttribute("aria-hidden") === "true"),
          head: box(document.querySelector("header .mascot-head"))?.height,
          scene: box(document.querySelector("main .mascot"))?.width,
          peekOverContent: peek ? Math.round(content - peek.top) : null,
          peekBelowLine: peek ? Math.round(peek.bottom - box(document.querySelector("footer")).top) : null,
        };
      });
      const wanted = ["head", "peek", ...(scene ? [scene] : [])].sort();
      expect(seen.poses.join(",") === wanted.join(","), `${name} /${route}`, `shows ${seen.poses.join(",") || "no mascot"}, expected ${wanted.join(",")}`);
      expect(seen.shown === wanted.length && seen.silent, `${name} /${route}`, "a mascot is hidden or announced to screen readers");
      expect(seen.head > 0 && seen.head <= 48, `${name} /${route}`, `the top bar face is ${seen.head}px tall`);
      expect(seen.peekOverContent !== null && seen.peekOverContent <= 0, `${name} /${route}`, `the footer face covers ${seen.peekOverContent}px of the page`);
      expect(seen.peekBelowLine !== null && Math.abs(seen.peekBelowLine) <= 2, `${name} /${route}`, `the footer face is ${seen.peekBelowLine}px off its ledge`);
      if (scene) {
        const limit = name.endsWith("phone") ? 130 : 240;
        expect(seen.scene > 40 && seen.scene <= limit, `${name} /${route}`, `the mascot is ${Math.round(seen.scene ?? 0)}px wide`);
      }
    }
    await context.close();
  }

  for (const width of [1440, 1920, 2560]) {
    const { context, page, go } = await open(`full width ${width}`, { viewport: { width, height: 1000 } });
    for (const route of ["", "docs/guide/04-getting-started/", "docs/reference/commands/", "search/#q=ban", "license/", "no-such-page"]) {
      await go(route);
      const edges = await page.evaluate(() => {
        const parts = [...(document.querySelector(".layout")?.children ?? [])].map((el) => el.getBoundingClientRect()).filter((box) => box.width);
        return {
          bar: document.querySelector("header").getBoundingClientRect().width,
          left: Math.min(...parts.map((b) => b.left)),
          right: Math.max(...parts.map((b) => b.right)),
          view: document.documentElement.clientWidth,
        };
      });
      expect(Math.abs(edges.bar - edges.view) <= 1, `full width ${width} /${route}`, "the top bar does not span the page");
      expect(edges.left <= 48 && edges.right >= edges.view - 48, `full width ${width} /${route}`, `content spans only ${Math.round(edges.left)} to ${Math.round(edges.right)} of ${edges.view}`);
    }
    await go("");
    const unused = await page.evaluate(() => {
      const box = document.querySelector(".entries").getBoundingClientRect();
      return Math.round(box.right - Math.max(...[...document.querySelectorAll(".entries > .entry")].map((el) => el.getBoundingClientRect().right)));
    });
    expect(unused <= 24, `full width ${width}`, `${unused}px of the home sections is left empty on the right`);
    const columns = await page.evaluate(() => new Set([...document.querySelectorAll(".entries > .entry")].map((el) => Math.round(el.getBoundingClientRect().left))).size);
    expect(columns >= (width >= 1900 ? 3 : 2), `full width ${width}`, `the home sections use ${columns} column(s)`);
    const clipped = await page.evaluate(() => [...document.querySelectorAll(".home .table-scroll")].filter((t) => t.scrollWidth > t.clientWidth + 1).length);
    expect(clipped === 0, `full width ${width}`, "a home page table is clipped");
    await go("docs/reference/commands/");
    const article = await page.locator("article#content").evaluate((a) => a.getBoundingClientRect().width);
    expect(article >= width - 700, `full width ${width}`, `the manual page is only ${Math.round(article)}px wide`);
    await context.close();
  }

  /* the manual keeps every page, compactly */
  for (const [name, options] of [
    ["manual desktop", { viewport: { width: 1440, height: 900 } }],
    ["manual phone", { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true }],
  ]) {
    const { context, page, go } = await open(name, options);
    await go("docs/guide/04-getting-started/");
    expect((await page.locator('.manual-menu form[role="search"]').count()) === 1, name, "the manual has no search of its own");
    expect((await page.locator(".manual-menu a").count()) >= manifest.pages.length, name, "pages are missing from the menu");
    expect((await page.locator(".manual-menu details[open]").count()) === 1, name, "only the current group should be open");
    const phone = name.endsWith("phone");
    const menuOpen = await page.locator(".manual-menu").evaluate((d) => d.open).catch(() => null);
    expect(menuOpen === !phone, name, `the menu should start ${phone ? "closed" : "open"}`);
    if (phone) {
      const top = await page.locator("h1").evaluate((h) => h.getBoundingClientRect().top);
      expect(top < 460, name, `the page title starts ${Math.round(top)}px down`);
      await page.locator(".manual-menu > summary").tap({ timeout: 3000 }).catch(() => fail("check", "a control to press is missing"));
    }
    expect(await page.locator('.manual-menu a[aria-current="page"]').isVisible(), name, "the current page is not shown in the menu");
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
