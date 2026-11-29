// Colours and the pixel name. The mascot is in mascot.mjs.
// No image files are downloaded or generated elsewhere.

export const COLOURS = {
  paper: "#f5f7f9",
  tint: "#ecf0f3",
  line: "#c9d2da",
  bar: "#2f3033",
  ink: "#1f2328",
  soft: "#545d66",
  code: "#f0f2f4",
  brick: "#a5391f",
  brickLight: "#d0634a",
  mark: "#fbe7a1",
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

/** The name, drawn in pixels with a brick-red shadow. */
export function wordmark(word = "ipfence", scale = 3.5, letters = COLOURS.ink) {
  let x = 0;
  let d = "";
  for (const letter of word) {
    d += pixels(GLYPHS[letter], "X", x);
    x += GLYPHS[letter][0].length + 1;
  }
  const width = x - 1 + 0.5;
  const height = 9.5;
  return `<svg viewBox="0 0 ${width} ${height}" width="${width * scale}" height="${height * scale}" aria-hidden="true" focusable="false" shape-rendering="crispEdges"><path fill="${COLOURS.brickLight}" d="${d}" transform="translate(.5 .5)"/><path fill="${letters}" d="${d}"/></svg>`;
}
