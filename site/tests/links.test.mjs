import { test } from "node:test";
import assert from "node:assert/strict";
import { routeFor, relativeHref, resolveLink } from "../src/lib/links.mjs";

const context = {
  pages: new Set([
    "README.md",
    "SECURITY.md",
    "docs/README.md",
    "docs/configuration.md",
    "docs/guide/01-what-it-does.md",
    "docs/reference/commands.md",
  ]),
  exists: (path) => ["LICENSE", "systemd/ipfence.service", "internal"].includes(path),
  isDirectory: (path) => path === "internal",
  repositoryUrl: "https://github.com/nothikemu/ipfence",
  branch: "main",
  docsRoot: "docs",
};

test("documentation pages keep their hierarchy", () => {
  assert.equal(routeFor("docs/README.md", "docs"), "docs/");
  assert.equal(routeFor("docs/configuration.md", "docs"), "docs/configuration/");
  assert.equal(routeFor("docs/guide/01-what-it-does.md", "docs"), "docs/guide/01-what-it-does/");
});

test("root files live under project/", () => {
  assert.equal(routeFor("README.md", "docs"), "project/readme/");
  assert.equal(routeFor("SECURITY.md", "docs"), "project/security/");
  assert.equal(routeFor("LICENSE", "docs"), "license/");
});

test("relative links work from any depth", () => {
  assert.equal(relativeHref("", "docs/"), "docs/");
  assert.equal(relativeHref("docs/", ""), "../");
  assert.equal(relativeHref("", ""), "./");
  assert.equal(relativeHref("docs/guide/01-what-it-does/", "docs/reference/commands/"), "../../reference/commands/");
  assert.equal(relativeHref("docs/configuration/", "docs/configuration/"), "./");
});

test("a markdown link becomes a site route and keeps its fragment", () => {
  const link = resolveLink("docs/guide/01-what-it-does.md", "../reference/commands.md#exit-codes", context);
  assert.deepEqual(link, {
    href: "../../reference/commands/#exit-codes",
    kind: "page",
    target: "docs/reference/commands.md",
    fragment: "exit-codes",
  });
});

test("the same link resolves from a page at another route, as on the home page", () => {
  const link = resolveLink("README.md", "docs/configuration.md", context, "");
  assert.equal(link.href, "docs/configuration/");
});

test("external links and same-page fragments are untouched", () => {
  assert.equal(resolveLink("docs/configuration.md", "https://toml.io", context).href, "https://toml.io");
  assert.equal(resolveLink("docs/configuration.md", "https://toml.io", context).kind, "external");
  const same = resolveLink("docs/configuration.md", "#hook", context);
  assert.equal(same.href, "#hook");
  assert.equal(same.target, "docs/configuration.md");
});

test("a same-page fragment quoted elsewhere points back at its own page", () => {
  assert.equal(resolveLink("docs/configuration.md", "#hook", context, "").href, "docs/configuration/#hook");
});

test("the licence has its own page", () => {
  assert.equal(resolveLink("README.md", "LICENSE", context).href, "../../license/");
});

test("other repository files link to GitHub on the real branch", () => {
  assert.equal(
    resolveLink("docs/configuration.md", "../systemd/ipfence.service", context).href,
    "https://github.com/nothikemu/ipfence/blob/main/systemd/ipfence.service",
  );
  assert.equal(
    resolveLink("README.md", "internal", context).href,
    "https://github.com/nothikemu/ipfence/tree/main/internal",
  );
});

test("a link to something that does not exist is an error", () => {
  assert.throws(() => resolveLink("docs/configuration.md", "missing.md", context), /docs\/configuration\.md.*missing\.md/);
});
