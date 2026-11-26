# Maypen Cybersecurity — Brand Kit

**Source of truth:** `maypen-cover.png`. Everything Maypen ships (apps, web pages, PDFs, social graphics, release posts) uses these assets and values. Use the files in this kit rather than redrawing or approximating anything.

## Logo

| File | Use |
|---|---|
| `maypen-mark.svg` | App icon / favicon / avatar. The pen nib in a rounded dark tile. Always use the full tile, never the nib on its own. |
| `maypen-mark-{512,180,64,32}.png` | Raster mark (social avatar, apple-touch-icon, favicon) |
| `maypen-wordmark.png` | "**may**" in ink, "**pen**" in lime, with `C Y B E R S E C U R I T Y` beneath. Transparent, for dark backgrounds. |
| `maypen-wordmark-light.png` | Same wordmark recoloured for white or light backgrounds (print, light PDFs) |
| `maypen-lockup.png` | Mark plus wordmark side by side, spaced as on the cover |

**Rules**
- Never retype "maypen" in a font. Always use the wordmark image, because the heavy custom lettering can't be reproduced reliably.
- "may" is always ink `#E6EDF3` and "pen" is always lime `#B6FF3B`. Never make the whole word one colour.
- The mark always sits on its own tile (`#0B1219` with a `#1E2A36` outline) with the steel cap bar above the nib.
- Keep clear space of at least half the mark's height on every side.

## Colours

| Token | Hex | Role |
|---|---|---|
| `--mp-bg` | `#070B10` | Page background. Near-black, **not** navy. |
| `--mp-surface` | `#0B1219` | Logo tile, cards, panels |
| `--mp-border` | `#1E2A36` | Tile outline, card borders, dividers |
| `--mp-steel` | `#33424F` | Pen-cap bar, subtle fills |
| `--mp-ink` | `#E6EDF3` | "may", headings, body text |
| `--mp-muted` | `#7D8B99` | "CYBERSECURITY", secondary text |
| `--mp-lime` | `#B6FF3B` | "pen", the nib, primary buttons and highlights |
| `--mp-cyan` | `#2DE2E6` | `$` prompt lines, terminal accents |
| status | `#3BD17A` / `#FFB224` / `#FF5A5A` | pass / warn / fail only |

**Backdrop:** `#070B10` with a faint 54 px grid, a soft lime glow at the top-right and a teal glow at the bottom-left (see the `.mp-backdrop` class).

## Type

- **Space Grotesk** (400 / 500 / 700): headings (700) and body text, as used on maypencs.net
- **JetBrains Mono** (400 / 500 / 700): buttons, nav links, `// SECTION` kickers, `$` prompt lines, code, and letter-spaced `C Y B E R S E C U R I T Y`-style labels
- **Tagline:** `$ think like an attacker. build the defense.` in JetBrains Mono, cyan, lowercase, with the `$` included

Both fonts are under the SIL Open Font License; the license files are in `fonts/`.

**Live reference:** maypencs.net and its `/style.css` use these exact tokens. Any new web page on maypencs.net should link `/style.css` and reuse its header, `.kicker`, `.btn`, `.card` and `.foot` markup.

## Handles

@MaypenCS · maypencs.net · admin@maypencs.net · github.com/MaypenCS
