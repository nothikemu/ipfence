// The mascot: a brick who works the door. Peaked cap, shades, white gloves.
// Drawn by hand, one character per pixel; "." is see-through.
import { pixels } from "./art.mjs";

export const PALETTE = {
  O: "#15181b", // outline
  B: "#bb482b", // brick
  H: "#e27a56", // brick, lit edge
  D: "#85301b", // brick, shadow
  M: "#f2d2c2", // mortar
  C: "#2f538a", // cap
  c: "#6a93cf", // cap, lit
  Y: "#ffd447", // badge and brass
  K: "#0c0e10", // shades and visor
  W: "#ffffff", // gloves and glints
  G: "#c3ccd4", // glove shadow
  S: "#3a4046", // shoes
  L: "#c4e6f8", // glass
};

// 24 wide. Columns 0-2 and 21-23 are for the arms; the brick is 3-20.
const STAND = [
  "........OOOOOOOO........",
  "......OOCcccCCCCOO......",
  ".....OCccCCCCCCCCCO.....",
  ".....OCCCCCYYCCCCCO.....",
  "....OCCCCCYYYYCCCCCO....",
  "...OOOOOOOOOOOOOOOOOO...",
  "..OKKKWWWKKKKKKKKKKKKO..",
  "...OOOOOOOOOOOOOOOOOO...",
  "...OHHHHHHHHHHHHHHHHO...",
  "...OKKKKKKKKKKKKKKKKO...",
  "...OBKWKKKKBBKWKKKKBO...",
  "...OBKKWKKKBBKKWKKKBO...",
  "...OBBKKKKBBBBKKKKBBO...",
  "...OMMMMMMMMMMMMMMMMO...",
  ".ODOBBBBBMBBBBBBOBBBODO.",
  "ODOOBBBBBMBOOOOOBBBBOODO",
  "OWWOMMMMMMMMMMMMMMMMOWWO",
  "OWGOBBBBBBBBBBMBBBBBOGWO",
  ".OOODDDDDDDDDDMDDDDDOOO.",
  "...OOOOOOOOOOOOOOOOOO...",
  "......OSSO....OSSO......",
  ".....OSSSO....OSSSO.....",
  "...OOSWSSO....OSSWSOO...",
  "...OOOOOOO....OOOOOOO...",
];

/** Keeps the left `keep` columns of each row and draws `right` beside them. */
const beside = (rows, keep, right) => {
  const width = Math.max(...Object.values(right).map((r) => r.length));
  return rows.map((row, i) => row.slice(0, keep) + (right[i] ?? "").padEnd(width, "."));
};

// One hand up: no further.
const STOP = beside(STAND, 21, {
  0: "....OO.OO.",
  1: "...OWWOWWO",
  2: ".OOOWWOWWO",
  3: "OWWOWWOWWO",
  4: "OWWOWWWWWO",
  5: ".OWWWWWWWO",
  6: "OOWWWWWWWO",
  7: "..OWWWWWGO",
  8: "...OGGGGO.",
  9: "....ODDO..",
  10: "...ODDO...",
  11: "..ODDO....",
  12: ".ODDO.....",
  13: "ODDO......",
  14: "DDO.......",
  15: "OO........",
});

// Holding a magnifying glass.
const SEARCH = beside(STAND, 21, {
  6: "O.......",
  7: "..OOOO..",
  8: ".OYYYYO.",
  9: "OYLWLLYO",
  10: "OYWLLLYO",
  11: "OYLLLLYO",
  12: "OYLLLLYO",
  13: ".OYYYYO.",
  14: ".OYOOO..",
  15: "OYO.....",
  16: "WWO.....",
  17: "GWO.....",
  18: "OO......",
});

// Just the face, for small places.
const HEAD = [...STAND.slice(0, 13).map((row) => row.slice(2, 22)), ".OOOOOOOOOOOOOOOOOO."];

// Looking over a ledge, holding on.
const PEEK = [
  ...STAND.slice(0, 11),
  ".OO" + STAND[11].slice(3, 21) + "OO.",
  "OWWO" + STAND[12].slice(4, 20) + "OWWO",
  "OWGWOOOOOOOOOOOOOOOOWGWO",
];

export const POSES = { stand: STAND, stop: STOP, search: SEARCH, head: HEAD, peek: PEEK };

export function mascotRows(pose) {
  const rows = POSES[pose];
  if (!rows) throw new Error(`there is no mascot pose called "${pose}"`);
  return rows;
}

/** The drawing as an SVG, `scale` screen pixels to each drawn one. */
export function mascot(pose, scale = 4) {
  const rows = mascotRows(pose);
  const width = rows[0].length;
  const paths = Object.entries(PALETTE)
    .map(([mark, colour]) => {
      const d = pixels(rows, mark);
      return d ? `<path fill="${colour}" d="${d}"/>` : "";
    })
    .join("");
  return `<svg class="mascot mascot-${pose}" viewBox="0 0 ${width} ${rows.length}" width="${width * scale}" height="${rows.length * scale}" aria-hidden="true" focusable="false" shape-rendering="crispEdges">${paths}</svg>`;
}

/** The face on a square, as a file of its own for the browser tab. */
export function tabIcon() {
  const rows = mascotRows("head");
  const side = rows[0].length;
  const top = (side - rows.length) / 2;
  const inner = mascot("head", 1).replace(/^<svg[^>]*>|<\/svg>$/g, "");
  return `<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 ${-top} ${side} ${side}" shape-rendering="crispEdges">${inner}</svg>\n`;
}
