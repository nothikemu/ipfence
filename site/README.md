# The ipfence website

A static site built from this repository's Markdown files, published at
<https://nothikemu.github.io/ipfence/>.

## Build and look at it

Needs Node.js 22.12 or newer; built and tested with Node.js 26.

```sh
cd site
npm ci                               # exact versions from package-lock.json
npx playwright install chromium      # once: draws the diagrams, runs the checks
npm run build                        # writes dist/
npm run preview                      # http://127.0.0.1:4173/ipfence/
```

The preview serves the site under the same `/ipfence/` path GitHub Pages will use,
and listens on your own computer only. Set `PORT` to change the port.

## Check it

| Command | Checks |
|---|---|
| `npm test` | the content pipeline's unit tests |
| `npm run check` | every source page is published and says what its source says; headings, code, table cells, links and diagrams; no broken link or fragment; nothing loaded from elsewhere; search covers every page; home page commands exist in the documentation; nothing that looks like a private key, token or email address |
| `npm run check:browser` | every page at desktop and phone widths with the axe accessibility rules; content spanning wide screens; no sideways scrolling from phone to desktop or with doubled text; keyboard use; copy buttons; search; reading without JavaScript; no request leaves the site |
| `npm run verify` | all of the above, with a fresh build |

The browser checks use Chromium. `node scripts/shoot.mjs <route>` saves
screenshots to `screenshots/`.

## How the content gets in

The Markdown files are the only copy of the text. Nothing in `dist/` is edited by
hand, and `dist/` is not committed.

| Step | Where |
|---|---|
| Every `*.md` in the repository root and under `docs/` becomes a page | `scripts/build.mjs` |
| The manual menu follows the order of `docs/README.md`; a page it forgets appears under "Not in the index", with a build warning | `src/lib/nav.mjs` |
| Links between Markdown files become site links; links to other repository files go to GitHub; a link to nothing stops the build | `src/lib/links.mjs` |
| Heading anchors, tables, checklists and highlighting | `src/lib/markdown.mjs` |
| Mermaid diagrams are drawn at build time, with their source kept beside them | `src/lib/studio.mjs` |
| The home page quotes the documentation; if a quoted heading or block disappears, the build stops and says which | `src/lib/home.mjs` |
| Search runs in the browser over `assets/search-index.json` | `src/assets/search*.js` |

To add a page, write the Markdown file and link it from `docs/README.md`.

The home page has sentences of its own (the headline, the narration around the
transcript, the notes in each box and the "Project details" table). **If ipfence's
behaviour changes, read `src/lib/home.mjs` and update them**: the checks verify
quoted text and commands, not those sentences.

"Recent commits" on the home page comes from the Git history at build time, so it
changes when the site is rebuilt and published.

## Settings

`site.config.mjs` holds the title, repository address and branch, documentation
folder, base path, public address and whether search engines may index the site.

The look is described in [DESIGN.md](DESIGN.md). Fonts (Atkinson Hyperlegible Next
and Mono) are bundled under the SIL Open Font License, and their licences are
copied into the build. The pixel name is drawn by `src/lib/art.mjs` and the
mascot, including the tab icon, by `src/lib/mascot.mjs`.

## What the site does not do

No analytics, cookies, remote fonts, content delivery networks or external images.
Search words are kept after `#` in the address, which browsers do not send to the
web server. Reading and navigating work without JavaScript; search, copy buttons
and the diagram "Fit to page" button need it. A host such as GitHub Pages still
keeps its own access logs.

## Publishing

[`.github/workflows/pages.yml`](../.github/workflows/pages.yml) builds the site,
runs `npm run verify`, and publishes it to GitHub Pages. **If any check fails,
nothing is published.**

It runs only when someone starts it, so pushing a change does not update the
website. To publish what is on `main`:

```sh
gh workflow run pages.yml
gh run watch
```

or press **Run workflow** under **Actions > Publish website** on GitHub.

| To... | Do this, then publish again |
|---|---|
| let search engines list the site | set `indexable: true` in `site.config.mjs` |
| use another address | change `siteUrl` and `basePath` in `site.config.mjs` |

Crawlers read `robots.txt` only at the root of a domain, so on a project address
like this one it is the `noindex` tag on every page that asks them to stay away.

To take the site down: **Settings > Pages > Unpublish site** on GitHub.

`docs/release.md` still lists the name "ipfence" as unchecked against other
projects and trademarks.
