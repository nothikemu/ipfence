// A headless browser used at build time only: it draws the Mermaid diagrams and
// the social preview picture. Its network is cut off.
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { chromium } from "playwright";
import { COLOURS } from "./art.mjs";

export const FONT_FILES = [
  ["Atkinson", 400, "normal", "atkinson-hyperlegible-next"],
  ["Atkinson", 700, "normal", "atkinson-hyperlegible-next"],
  ["Pixelify", 600, "normal", "pixelify-sans"],
];

async function inlineFonts(modules) {
  const faces = await Promise.all(
    FONT_FILES.map(async ([family, weight, style, name]) => {
      const file = `${modules}/@fontsource/${name}/files/${name}-latin-${weight}-${style}.woff2`;
      const data = (await readFile(file)).toString("base64");
      return `@font-face{font-family:'${family}';font-weight:${weight};font-style:${style};src:url(data:font/woff2;base64,${data}) format('woff2')}`;
    }),
  );
  return faces.join("");
}

/** The smallest scale a diagram is shown at: 15px text stays about 12px. */
const READABLE = 0.8;

const THEME = {
  startOnLoad: false,
  securityLevel: "strict",
  deterministicIds: true,
  deterministicIDSeed: "ipfence",
  htmlLabels: false,
  look: "classic",
  theme: "base",
  fontFamily: "Atkinson, sans-serif",
  themeVariables: {
    fontFamily: "Atkinson, sans-serif",
    fontSize: "15px",
    primaryColor: "#ffffff",
    primaryTextColor: COLOURS.ink,
    primaryBorderColor: COLOURS.ink,
    lineColor: "#3d5160",
    secondaryColor: "#fff3c2",
    tertiaryColor: COLOURS.panel,
    noteBkgColor: "#fff3c2",
    noteBorderColor: COLOURS.ink,
    actorBkg: COLOURS.panel,
    actorBorder: COLOURS.ink,
    signalColor: COLOURS.ink,
    signalTextColor: COLOURS.ink,
    actorLineColor: "#9db2bf",
  },
  // A white edge keeps message text legible where a lifeline passes behind it.
  themeCSS: ".messageText{paint-order:stroke;stroke:#ffffff;stroke-width:6px;stroke-linejoin:round}",
  // Tighter than Mermaid's defaults, so diagrams stay readable in a page column.
  flowchart: { htmlLabels: false, curve: "linear", useMaxWidth: true, nodeSpacing: 26, rankSpacing: 34, padding: 10, wrappingWidth: 220 },
  sequence: { useMaxWidth: true, wrap: true, width: 112, actorMargin: 18, messageMargin: 28, boxMargin: 6, diagramMarginX: 12 },
  state: { nodeSpacing: 30, rankSpacing: 40 },
};

/**
 * Sizes a diagram to its natural width. It may shrink to fit, but never so far
 * that the text stops being readable; beyond that its box scrolls.
 */
function fit(svg) {
  const box = svg.match(/viewBox="[-\d.]+ [-\d.]+ ([\d.]+) ([\d.]+)"/);
  if (!box) return svg;
  const width = Math.ceil(Number(box[1]));
  const smallest = Math.round(width * READABLE);
  return svg.replace(/<svg([^>]*)>/, (_, attributes) => {
    const kept = attributes.replace(/\s(width|height|style)="[^"]*"/g, "");
    return `<svg${kept} width="${width}" style="max-width:100%;min-width:${smallest}px;height:auto">`;
  });
}

export async function openStudio(modules) {
  const browser = await chromium.launch();
  const fonts = await inlineFonts(modules);

  async function newPage(viewport, body = "") {
    const page = await browser.newPage({ viewport });
    await page.route("**/*", (route) => route.abort());
    await page.setContent(`<!doctype html><meta charset="utf-8"><style>${fonts}body{margin:0;font-family:Atkinson,sans-serif}</style><body>${body}</body>`);
    await page.evaluate(() =>
      Promise.all(["15px Atkinson", "bold 15px Atkinson", "600 40px Pixelify"].map((f) => document.fonts.load(f))),
    );
    return page;
  }

  return {
    /** Returns a map from diagram source to SVG, or to null where drawing failed. */
    async draw(sources) {
      const page = await newPage({ width: 1200, height: 900 });
      await page.addScriptTag({ path: `${modules}/mermaid/dist/mermaid.min.js` });
      await page.evaluate((config) => globalThis.mermaid.initialize(config), THEME);
      const drawn = new Map();
      const errors = [];
      for (const source of sources) {
        const id = "diagram-" + createHash("sha256").update(source).digest("hex").slice(0, 10);
        const result = await page.evaluate(
          async ([id, source]) => {
            try {
              return { svg: (await globalThis.mermaid.render(id, source)).svg };
            } catch (error) {
              return { error: String(error) };
            }
          },
          [id, source],
        );
        drawn.set(source, result.svg ? fit(result.svg) : null);
        if (result.error) errors.push(result.error);
      }
      await page.close();
      return { drawn, errors };
    },

    async picture(body, viewport) {
      const page = await newPage(viewport, body);
      const image = await page.screenshot();
      await page.close();
      return image;
    },

    close: () => browser.close(),
  };
}
