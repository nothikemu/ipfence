import { test } from "node:test";
import assert from "node:assert/strict";
import { search, snippet } from "../src/assets/search-core.js";

const index = [
  { page: "Commands", url: "docs/reference/commands/#ban", heading: "ban", text: "Block an address now. Use --for or --permanent." },
  { page: "Commands", url: "docs/reference/commands/#unban", heading: "unban", text: "Remove a ban for exactly that address." },
  { page: "Firewall", url: "docs/firewall/#docker", heading: "Container mode", text: "Docker published ports need forward mode. A ban applies there too." },
  { page: "Settings", url: "docs/configuration/#hook", heading: "[hook]", text: "Run your program. docker.mode is separate." },
];

test("every word must match", () => {
  assert.deepEqual(search(index, "docker ports").map((r) => r.url), ["docs/firewall/#docker"]);
  assert.equal(search(index, "docker unicorn").length, 0);
});

test("headings outrank body text", () => {
  assert.equal(search(index, "unban")[0].url, "docs/reference/commands/#unban");
  assert.equal(search(index, "ban")[0].heading, "ban");
});

test("matching ignores case and finds symbols and dotted names", () => {
  assert.equal(search(index, "DOCKER.MODE")[0].url, "docs/configuration/#hook");
  assert.equal(search(index, "--permanent")[0].url, "docs/reference/commands/#ban");
  assert.equal(search(index, "[hook]")[0].url, "docs/configuration/#hook");
});

test("an empty query finds nothing", () => {
  assert.deepEqual(search(index, "   "), []);
});

test("a snippet shows the match and marks it, as text parts", () => {
  const parts = snippet("alpha ".repeat(40) + "needle in the haystack", ["needle"], 60);
  assert.ok(parts.map((p) => p.text).join("").length <= 70);
  assert.deepEqual(parts.filter((p) => p.mark).map((p) => p.text), ["needle"]);
});
