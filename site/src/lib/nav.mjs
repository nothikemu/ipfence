// The directory, built from the documentation index so the site follows the same
// order. A page the index forgets still gets a place, so nothing can be dropped.
import path from "node:path/posix";
import MarkdownIt from "markdown-it";

const PROJECT_ORDER = ["README.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md"];
const PROJECT_LABELS = {
  "README.md": "Readme",
  "CONTRIBUTING.md": "Contributing",
  "SECURITY.md": "Security policy",
  "CHANGELOG.md": "Changelog",
};
export const INDEX_LABEL = "Manual index";

const plain = (tokens) =>
  tokens
    .filter((t) => t.type === "text" || t.type === "code_inline")
    .map((t) => t.content)
    .join("");

export function buildNavigation(indexMarkdown, pages, docsRoot) {
  const indexPath = `${docsRoot}/README.md`;
  const known = new Set(pages);
  const listed = new Set([indexPath]);
  const sections = [];
  let current = null;

  const tokens = new MarkdownIt({ html: false }).parse(indexMarkdown, {});
  tokens.forEach((token, i) => {
    if (token.type === "heading_open" && token.tag === "h2") {
      current = { title: plain(tokens[i + 1].children), items: [] };
      sections.push(current);
      return;
    }
    if (token.type !== "inline" || !current) return;
    token.children.forEach((child, j) => {
      if (child.type !== "link_open") return;
      const href = child.attrGet("href").split("#")[0];
      const target = path.normalize(path.join(docsRoot, href));
      if (!known.has(target) || listed.has(target)) return;
      const end = token.children.findIndex((t, k) => k > j && t.type === "link_close");
      listed.add(target);
      current.items.push({ path: target, label: plain(token.children.slice(j + 1, end)) });
    });
  });

  const inDocs = (p) => p.startsWith(docsRoot + "/");
  const unlisted = pages.filter((p) => inDocs(p) && !listed.has(p)).sort();
  if (unlisted.length) {
    sections.push({
      title: "Not in the index",
      items: unlisted.map((p) => ({ path: p, label: path.basename(p, ".md") })),
    });
  }
  const rank = (p) => (PROJECT_ORDER.includes(p) ? PROJECT_ORDER.indexOf(p) : PROJECT_ORDER.length);
  const project = pages.filter((p) => !inDocs(p)).sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
  if (project.length) {
    sections.push({
      title: "Project files",
      items: project.map((p) => ({ path: p, label: PROJECT_LABELS[p] ?? path.basename(p, ".md") })),
    });
  }

  const used = sections.filter((s) => s.items.length);
  const order = [indexPath, ...used.flatMap((s) => s.items.map((i) => i.path))];
  const labels = new Map([[indexPath, INDEX_LABEL], ...used.flatMap((s) => s.items.map((i) => [i.path, i.label]))]);

  return {
    index: indexPath,
    sections: used,
    order,
    unlisted,
    previous: (p) => order[order.indexOf(p) - 1] ?? null,
    next: (p) => order[order.indexOf(p) + 1] ?? null,
    sectionOf: (p) => used.find((s) => s.items.some((i) => i.path === p))?.title ?? null,
    labelOf: (p) => labels.get(p),
  };
}
