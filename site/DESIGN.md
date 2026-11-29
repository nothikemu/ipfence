# Design system: the ipfence site

An open-source project site in the tradition of distribution and tool homepages
such as Arch Linux's: dense, plain, useful, and as wide as the window. ipfence
keeps its own name, colour and drawings. This file is the source of truth for the
look; `src/assets/site.css` implements it.

## Principles

- **A dark top bar with an accent line**, the pixel name on the left and direct
  links on the right.
- **Use the whole width.** No centered column. On wide screens the home page's
  sections sit side by side; manual pages stretch between menu and contents.
- **Boxes with title strips** hold related things. Bordered, square, flat.
- **Show the project.** Real terminal output, real commit history, a table of
  facts, and what it was tested on.
- **Links look like links** in running text. Lists of links in side boxes are
  underlined on hover.
- **Handmade pixel art in two places only**: the name with its brick-red shadow,
  and the mascot. No pixel type for text and no brick decoration.
- **A mascot, sparingly**: a brick who works the door, in a peaked cap, shades and
  white gloves (`src/lib/mascot.mjs`, drawn one pixel at a time). At most three on
  a page: the face in the top bar, one peeking over the footer, and one where it
  fits the moment (waiting on the home page, hand up on the missing page, with a
  magnifying glass on search). Also the tab icon and the link preview picture. It
  never covers text, never moves, and screen readers skip it.

## Colour

| Token | Value | Used for |
|---|---|---|
| `--paper` | `#f5f7f9` | page background, alternate table rows |
| `--box` | `#ffffff` | content boxes |
| `--tint` | `#ecf0f3` | title strips, table headers, introduction |
| `--line` | `#c9d2da` | borders |
| `--ink` | `#1f2328` | text |
| `--soft` | `#545d66` | secondary text |
| `--code` | `#f0f2f4` | code blocks, with a dashed border |
| `--inline` | `#faf3d2` | inline code |
| `--link` | `#0a579e` | links |
| `--visited` | `#5c2b83` | visited links in text |
| `--bar` | `#2f3033` | top bar |
| `--bar-text` | `#c6cacf` | top bar links |
| `--brick` | `#a5391f` | the accent: line under the bar, labels, search box |
| `--focus-on-dark` | `#ffd447` | focus ring on dark and accent backgrounds |

Colour never carries meaning alone.

## Type

| Role | Face | Notes |
|---|---|---|
| Text and headings | Atkinson Hyperlegible Next 400, 700, italic | 15px, line height 1.6 |
| Code | Atkinson Hyperlegible Mono | 13px |
| Wordmark | drawn in code as pixels | `src/lib/art.mjs` |

Fonts are bundled from npm packages under the SIL Open Font License; their
licences are copied into the build. Sentence case everywhere.

## Shape

Square corners (2px on form controls), 1px borders. No shadows, gradients or
tiled backgrounds.

## Layout

| Width | Home page | Manual pages |
|---|---|---|
| very wide | transcript and sections in four columns, sidebar | menu, page, contents |
| 1000px and up | one to three columns as room allows, sidebar | menu, page, contents (from 1180px) |
| 900px to 999px | main column, side boxes below it | menu, page (contents above it) |
| under 900px | one column | menu folded above the page |

## Motion

None.

## Writing

Plain, short, second person, in the documentation's own words where it can be.
Nothing about the maintainer, users or plans that the repository does not say.
