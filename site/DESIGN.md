# Design system: the ipfence site

A well-kept personal project page from the early web, for a firewall tool. This
file is the source of truth for the look; `src/assets/site.css` implements it.

## Idea

The subject is a doorman and a wall. The page is a white sheet pinned to a brick
wall. The memorable things are the pixel wordmark and the "who gets through"
diagram on the home page. Everything else stays quiet so the manual is easy to
read.

## Colour

| Token | Value | Used for |
|---|---|---|
| `--wall` | `#1f3547` | page background |
| `--mortar` | `#2b485c` | brick lines in the background |
| `--sheet` | `#ffffff` | reading surface |
| `--panel` | `#e9eff2` | directory rail, table headers |
| `--rule` | `#8aa1af` | table and panel dividers |
| `--ink` | `#14212b` | text and frames |
| `--ink-soft` | `#3d5160` | secondary text |
| `--brick` | `#a4321b` | wall motif, blocked traffic, masthead course |
| `--brick-light` | `#c9573d` | brick faces |
| `--tape` | `#ffd447` | current page, highlights, watch-only |
| `--tape-soft` | `#fff3c2` | notes |
| `--allow` | `#17653f` | allowed traffic |
| `--link` | `#0a48a8` | links |
| `--visited` | `#5a2a82` | visited links |
| `--code-bg` | `#0a0c10` | code panels |

Colour never carries meaning alone: blocked and allowed are also written out.

## Type

| Role | Face | Notes |
|---|---|---|
| Reading | Atkinson Hyperlegible Next 400, 700, italic | 17px, line height 1.65, at most 72 characters |
| Code | Atkinson Hyperlegible Mono 400, 700 | 15px |
| Display | Pixelify Sans 600 | page titles and panel titles only, never body text |
| Wordmark | drawn in code as pixels | `src/lib/art.mjs` |

All fonts are bundled from npm packages under the SIL Open Font License; their
licences are copied into the build.

Sentence case everywhere. No all-caps labels.

## Space and shape

- 4px grid: 4, 8, 12, 16, 24, 32, 48.
- Square corners. Frames are 2px `--ink`.
- Hard offset shadows only, on the sheet, panels that matter and buttons. No
  blur, no gradients except the repeating brick patterns.
- Buttons sit raised by 3px and press down when active.

## Layout

| Width | Documentation pages | Home page |
|---|---|---|
| 1180px and up | directory, article, "On this page" | directory, story |
| 880px to 1179px | directory, article ("On this page" above it) | directory, story |
| under 880px | article, then directory, reached from the masthead | story, then directory |

Text is left aligned. Wide tables, code and diagrams scroll inside their own box;
the page never scrolls sideways.

## Motion

None. State changes (copy confirmation, pressed button) are immediate.

## Do not

Gradient washes, glass, blobs, card grids, rounded pills, stock or generated
imagery, fake counters or badges, remote fonts or scripts.
