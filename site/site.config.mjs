// The one place to change names, addresses and paths.
export default {
  title: "ipfence",
  tagline: "local-first intrusion prevention for Linux",

  // Verified against `git remote -v` and the repository's default branch.
  repositoryUrl: "https://github.com/nothikemu/ipfence",
  branch: "main",

  // Where the repository root and the documentation are, relative to this folder.
  repositoryRoot: "..",
  docsRoot: "docs",

  // GitHub Pages serves a project site under /<repository>/. Pages use relative
  // links, so only the 404 page, the sitemap and social metadata need this.
  basePath: "/ipfence/",
  siteUrl: "https://nothikemu.github.io/ipfence/",

  // While false, every page asks search engines not to list the site.
  // Set to true, and publish again, to allow it.
  indexable: false,

  outDir: "dist",
};
