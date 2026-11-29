// Every picture on the site is drawn here, pixel by pixel. No image files are
// downloaded or generated elsewhere.

export const COLOURS = {
  wall: "#1f3547",
  mortar: "#2b485c",
  ink: "#14212b",
  brick: "#a4321b",
  brickLight: "#c9573d",
  brickDark: "#6d1f10",
  tape: "#ffd447",
  allow: "#17653f",
  sheet: "#ffffff",
  panel: "#e9eff2",
};

/** SVG path data for the pixels marked `mark` in rows of text. */
export function pixels(rows, mark = "X", offsetX = 0, offsetY = 0) {
  let d = "";
  rows.forEach((row, y) => {
    for (let x = 0; x < row.length; x++) {
      if (row[x] !== mark) continue;
      let run = 1;
      while (row[x + run] === mark) run++;
      d += `M${x + offsetX} ${y + offsetY}h${run}v1h-${run}z`;
      x += run - 1;
    }
  });
  return d;
}

const GLYPHS = {
  i: [".X.", "...", "XX.", ".X.", ".X.", ".X.", "XXX", "...", "..."],
  p: [".....", ".....", "XXXX.", "X...X", "X...X", "X...X", "XXXX.", "X....", "X...."],
  f: ["..XX", ".X..", "XXXX", ".X..", ".X..", ".X..", ".X..", "....", "...."],
  e: [".....", ".....", ".XXX.", "X...X", "XXXXX", "X....", ".XXXX", ".....", "....."],
  n: [".....", ".....", "XXXX.", "X...X", "X...X", "X...X", "X...X", ".....", "....."],
  c: [".....", ".....", ".XXXX", "X....", "X....", "X....", ".XXXX", ".....", "....."],
};

/** The name, drawn in pixels with a brick-red drop shadow. */
export function wordmark(word = "ipfence") {
  let x = 0;
  let d = "";
  for (const letter of word) {
    d += pixels(GLYPHS[letter], "X", x);
    x += GLYPHS[letter][0].length + 1;
  }
  const width = x - 1;
  return `<svg class="wordmark-art" viewBox="0 0 ${width + 0.5} 9.5" width="${(width + 0.5) * 8}" height="76" aria-hidden="true" focusable="false" shape-rendering="crispEdges"><path fill="${COLOURS.brickLight}" d="${d}" transform="translate(.5 .5)"/><path fill="${COLOURS.ink}" d="${d}"/></svg>`;
}

const svg = (name, rows, layers, scale = 4) => {
  const width = rows[0].length;
  const paths = Object.entries(layers)
    .map(([mark, colour]) => `<path fill="${colour}" d="${pixels(rows, mark)}"/>`)
    .join("");
  return `<svg class="sprite sprite-${name}" viewBox="0 0 ${width} ${rows.length}" width="${width * scale}" height="${rows.length * scale}" aria-hidden="true" focusable="false" shape-rendering="crispEdges">${paths}</svg>`;
};

const MONITOR = (screen) => [
  ".XXXXXXXXXXX.",
  "XOOOOOOOOOOOX",
  "XOXXXXXXXXXOX",
  `XOX${screen[0]}XOX`,
  `XOX${screen[1]}XOX`,
  `XOX${screen[2]}XOX`,
  "XOXXXXXXXXXOX",
  "XOOOOOOOOOOOX",
  ".XXXXXXXXXXX.",
  ".....XOX.....",
  "...XXXXXXX...",
];

export const sprites = {
  // A screen full of password stars, and an ordinary page.
  attacker: () =>
    svg("attacker", MONITOR(["sssssss", "sTsTsTs", "sssssss"]), { X: COLOURS.ink, O: "#c4d3dc", s: COLOURS.ink, T: COLOURS.tape }),
  visitor: () =>
    svg("visitor", MONITOR(["wwwwwww", "wLLLLww", "wwwwwww"]), { X: COLOURS.ink, O: "#c4d3dc", w: "#ffffff", L: COLOURS.allow }),
  server: () =>
    svg(
      "server",
      [
        "XXXXXXXXXXXXX",
        "XOOOOOOOOOOOX",
        "XOXXXXXXXOGOX",
        "XOOOOOOOOOOOX",
        "XXXXXXXXXXXXX",
        "XOOOOOOOOOOOX",
        "XOXXXXXXXOGOX",
        "XOOOOOOOOOOOX",
        "XXXXXXXXXXXXX",
        "XOOOOOOOOOOOX",
        "XOXXXXXXXOTOX",
        "XOOOOOOOOOOOX",
        "XXXXXXXXXXXXX",
        ".XX.......XX.",
      ],
      { X: COLOURS.ink, O: "#c4d3dc", G: COLOURS.allow, T: COLOURS.tape },
    ),
  stop: () =>
    svg("stop", ["XX...XX", "XXX.XXX", ".XXXXX.", "..XXX..", ".XXXXX.", "XXX.XXX", "XX...XX"], { X: COLOURS.brick }, 4),
  packets: (colour) =>
    svg("packets", ["XX..XX..XX....X.", "XX..XX..XX....XX", "XX..XX..XX....X."], { X: colour }, 4),
  through: () =>
    svg("packets", ["XX..XX..XX....X.", "XX..XX..XX....XX", "XX..XX..XX....X."], { X: COLOURS.allow }, 4),
};

/** Tally marks: four strokes and the fifth across them. */
export function tally() {
  const strokes = [4, 14, 24, 34].map((x) => `<rect x="${x}" y="3" width="4" height="26" fill="${COLOURS.ink}"/>`).join("");
  return `<svg class="tally" viewBox="0 0 44 32" width="55" height="40" aria-hidden="true" focusable="false" shape-rendering="crispEdges">${strokes}<path fill="${COLOURS.brick}" d="M0 22h4v-3h6v-3h6v-3h6v-3h6V7h6V4h6V1h4v5h-4v3h-6v3h-6v3h-6v3h-6v3h-6v3H8v3H0z"/></svg>`;
}

const tile = (width, height, body) =>
  `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" shape-rendering="crispEdges">${body}</svg>\n`;

const rect = (x, y, w, h, fill) => `<rect x="${x}" y="${y}" width="${w}" height="${h}" fill="${fill}"/>`;

/** A running-bond brick: two courses, the lower one offset by half a brick. */
function bond(width, height, brick) {
  const half = height / 2;
  const w = width / 2;
  return [
    brick(0, 0, w, half),
    brick(w, 0, w, half),
    brick(-w / 2, half, w, half),
    brick(w / 2, half, w, half),
    brick(w * 1.5, half, w, half),
  ].join("");
}

export const tiles = {
  // The wall behind the page.
  "wall.svg": () =>
    tile(64, 32, rect(0, 0, 64, 32, COLOURS.mortar) + bond(64, 32, (x, y, w, h) => rect(x + 1, y + 1, w - 2, h - 2, COLOURS.wall))),
  // The red course under the masthead and the wall in the diagram.
  "brick.svg": () =>
    tile(
      32,
      16,
      rect(0, 0, 32, 16, COLOURS.brickDark) +
        bond(32, 16, (x, y, w, h) => rect(x + 1, y + 1, w - 2, h - 2, COLOURS.brick) + rect(x + 1, y + 1, w - 2, 1, COLOURS.brickLight)),
    ),
  "paper.svg": () => tile(20, 20, rect(0, 0, 20, 20, "#ffffff") + rect(19, 0, 1, 20, "#e1ebf1") + rect(0, 19, 20, 1, "#e1ebf1")),
  "bullet.svg": () =>
    tile(14, 14, rect(0, 0, 14, 14, COLOURS.brickDark) + rect(1, 1, 12, 5, COLOURS.brick) + rect(1, 8, 5, 5, COLOURS.brick) + rect(8, 8, 5, 5, COLOURS.brick)),
  // Packets passing through the gap in the wall.
  "dash.svg": () => tile(16, 8, rect(0, 0, 8, 8, COLOURS.allow)),
  "favicon.svg": () =>
    tile(
      32,
      32,
      rect(0, 0, 32, 32, COLOURS.ink) +
        [2, 12, 22].map((y, row) =>
          (row % 2 ? [[2, 6], [10, 12], [24, 6]] : [[2, 13], [17, 13]])
            .map(([x, w]) => rect(x, y, w, 8, row === 1 && x === 10 ? COLOURS.tape : COLOURS.brick))
            .join(""),
        ).join(""),
    ),
};
