// Saves screenshots for looking at the design.
//   node scripts/shoot.mjs [route ...]      full pages at desktop and phone widths
// Options: --widths=1440,390  --top (first screen only)
import { mkdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { serve } from "./preview.mjs";

const args = process.argv.slice(2);
const widths = (args.find((a) => a.startsWith("--widths="))?.slice(9) ?? "1440,390").split(",").map(Number);
const full = !args.includes("--top");
const routes = args.filter((a) => !a.startsWith("--"));
if (!routes.length) routes.push("");

const folder = fileURLToPath(new URL("../screenshots/", import.meta.url));
await mkdir(folder, { recursive: true });
const server = await serve({ port: 0 });
const browser = await chromium.launch();
try {
  for (const width of widths) {
    const page = await browser.newPage({ viewport: { width, height: width < 700 ? 844 : 900 } });
    for (const route of routes) {
      await page.goto(server.url + route, { waitUntil: "networkidle" });
      await page.evaluate(() => document.fonts.ready);
      const name = `${route.replace(/[#?].*$/, "").replace(/\/$/, "").replace(/[^\w.-]+/g, "_") || "home"}-${width}${full ? "" : "-top"}.png`;
      await page.screenshot({ path: folder + name, fullPage: full });
      console.log("screenshots/" + name);
    }
    await page.close();
  }
} finally {
  await browser.close();
  await server.close();
}
