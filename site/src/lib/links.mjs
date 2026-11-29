// Where each source file lives on the site, and how links between them are rewritten.
import path from "node:path/posix";

/** The directory route ("docs/guide/x/") a source file is published at. */
export function routeFor(source, docsRoot) {
  if (source === "LICENSE") return "license/";
  if (source.startsWith(docsRoot + "/")) {
    const inner = source.slice(docsRoot.length + 1).replace(/\.md$/i, "");
    if (inner === "README") return "docs/";
    if (inner.endsWith("/README")) return "docs/" + inner.slice(0, -"README".length);
    return `docs/${inner}/`;
  }
  return `project/${path.basename(source).replace(/\.md$/i, "").toLowerCase()}/`;
}

/** A relative URL from one directory route to a route or file. */
export function relativeHref(from, to) {
  const relative = path.relative("/" + from, "/" + to);
  if (relative === "") return "./";
  return to === "" || to.endsWith("/") ? relative + "/" : relative;
}

/**
 * Rewrites a link found in `source` for a page published at `fromRoute`
 * (by default the source file's own route).
 */
export function resolveLink(source, href, context, fromRoute) {
  if (/^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith("//")) {
    return { href, kind: "external" };
  }
  const own = routeFor(source, context.docsRoot);
  const from = fromRoute ?? own;
  const [pathPart, ...rest] = href.split("#");
  const fragment = rest.join("#");
  const hash = fragment ? "#" + fragment : "";

  if (!pathPart) {
    const to = from === own ? hash : relativeHref(from, own) + hash;
    return { href: to, kind: "page", target: source, fragment };
  }

  const target = path.normalize(path.join(path.dirname(source), pathPart)).replace(/\/$/, "");
  if (context.pages.has(target) || target === "LICENSE") {
    const to = relativeHref(from, routeFor(target, context.docsRoot)) + hash;
    return { href: to, kind: "page", target, fragment };
  }
  if (!target.startsWith("..") && context.exists(target)) {
    const kind = context.isDirectory(target) ? "tree" : "blob";
    return {
      href: `${context.repositoryUrl}/${kind}/${context.branch}/${target}${hash}`,
      kind: "repository",
      target,
      fragment,
    };
  }
  throw new Error(`${source}: link "${href}" points to nothing in the repository`);
}
