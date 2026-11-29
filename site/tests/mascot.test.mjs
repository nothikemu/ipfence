import { test } from "node:test";
import assert from "node:assert/strict";
import { PALETTE, POSES, mascot, mascotRows, tabIcon } from "../src/lib/mascot.mjs";

test("every pose is a clean grid drawn with known colours", () => {
  assert.deepEqual(Object.keys(POSES).sort(), ["head", "peek", "search", "stand", "stop"]);
  for (const name of Object.keys(POSES)) {
    const rows = mascotRows(name);
    assert.ok(rows.length > 8, name);
    assert.deepEqual([...new Set(rows.map((r) => r.length))], [rows[0].length], `${name} rows differ in width`);
    const unknown = [...new Set(rows.join(""))].filter((c) => c !== "." && !(c in PALETTE));
    assert.deepEqual(unknown, [], `${name} uses unknown colours`);
  }
});

test("the drawing is decorative, crisp and sized by whole pixels", () => {
  const rows = mascotRows("stand");
  const svg = mascot("stand", 4);
  assert.match(svg, /^<svg class="mascot mascot-stand"/);
  assert.match(svg, /aria-hidden="true"/);
  assert.match(svg, /shape-rendering="crispEdges"/);
  assert.match(svg, new RegExp(`width="${rows[0].length * 4}" height="${rows.length * 4}"`));
});

test("each colour present is painted once", () => {
  const svg = mascot("stand", 2);
  const used = [...new Set(mascotRows("stand").join(""))].filter((c) => c !== ".");
  assert.equal((svg.match(/<path /g) || []).length, used.length);
});

test("the poses are different drawings", () => {
  const drawings = Object.keys(POSES).map((name) => mascotRows(name).join("\n"));
  assert.equal(new Set(drawings).size, drawings.length);
});

test("an unknown pose is an error", () => {
  assert.throws(() => mascot("dance"), /dance/);
});

test("the tab icon is a square picture file of the face", () => {
  const icon = tabIcon();
  assert.match(icon, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" width="64" height="64" viewBox="0 -3 20 20"/);
  assert.equal((icon.match(/<svg/g) || []).length, 1);
  assert.match(icon, /<path fill="/);
});
