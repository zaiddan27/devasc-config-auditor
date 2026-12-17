# Pitch deck design system

The rules behind `index.html`, the 18-slide video pitch. Read this before changing a slide, so every edit stays in the same system.

## The idea

The deck is a technical pitch built on one thread: **problem → solution → proof**.

- Slide 2 names three problems: **P1** drift goes unnoticed, **P2** L1 can't act, **P3** automation adds risk.
- Slide 3 answers each one: **S1** audit the live config, **S2** tell L1 the fix, **S3** safe by design.
- Every technical slide shows what it solves in the top bar (`Solves P1`), and the live slides show what they prove (`Proves S1 · S2`, `Proves S3`).
- Slide 17 closes the loop with a P → S → Proven table.

A new slide should say which problem it solves or which solution it proves. If it does neither, it probably doesn't belong.

## Look

Flat light-grey paper, near-black type in one light grotesk, white cards with hairline borders, and orange used as a signal: numbers, one solid block per slide, the photo duotone and the closing wash. It follows the orange-on-grey reference the team picked (100PitchDecks, "TalentIQ"). No glass, no glows, no pastel card tints, no pill chrome.

### Colour

| Token | Value | Use |
|---|---|---|
| `--paper` | `#f3f2ef` | slide ground |
| `--navy` | `#15171c` | headings, body emphasis, code cards (near-black ink) |
| `--slate` | `#4a4d55` | body text |
| `--mute` | `#686b74` | captions, footer, top bar |
| `--orange` | `#ee6a2b` | duotone, washes, dots (decoration only) |
| `--orange-t` | `#c9500f` | **orange text** (stats, one emphasis phrase), solid `.hot` blocks and the end steps of a chain |
| `--ink` | `#a8420b` | small orange text (labels) |
| `--red` / `--green` | `#c13b27` / `#28734a` | problem and proof dots, the red `None` |

Never put body-size text in `--orange`. Headlines are one colour: no orange half.

### Type

- **DM Sans** only, self-hosted in `fonts/`. Headlines weight 400, tracking `-0.03em` (h1 104–156px, h2 64px). Card titles 600. Stats weight 400 in `--orange-t`.
- **Roboto Mono**: code, file names and commands only. Not decoration.
- Don't go below 19px for anything a viewer must read; the video is compressed.

### Components

- **Top bar:** plain type. Left: speaker initials + name + part. Right: the `Solves/Proves` label, `[ Section ]` and the page number. On photo slides and the closing slide the right side gets a paper chip so it stays readable.
- **Card** (`.card`): white, 1px `#e2dfd9` border, 12px radius, no shadow. `.pink/.peach/.mint` are kept as class names but render white; the problem/solution/proof meaning lives in the coloured dot of the label. `.hot` is the one solid orange block on a slide.
- **Label** (`.pill`): text with a 9px dot (red = problem, orange = solution, green = proven). Inside a `.chain` it becomes a small bordered step; the first and last steps are solid orange.
- **Note** (`.note`): heading + one line of text, no icon. Icons appear only as nodes of the slide 3 diagram: plain line icons, one ink colour (white on the orange block), never in a tile; inline SVG from one sprite, never emoji.
- **Team** (slide 4): one portrait per card, square-cropped head and shoulders with one shared grade (`img/team-*.jpg`); the same photos are the speaker avatars in the top bar.
- **Code card** (`.code`): near-black, header linked to the exact lines at `v1.0.0`, highlighted lines in an orange tint. Long lines wrap with a hanging indent; the code itself is never reflowed.
- **Screenshots:** the captures are only 1568 px wide, so every framed screenshot ships pre-scaled to the exact size it is shown at (Lanczos + light unsharp mask, `img/sharp/<name>-<width>.jpg`); the browser never stretches it. If a frame changes size, regenerate that file rather than letting CSS stretch it.
- **Window frame** (`.win`): grey title bar with neutral dots, title and `open` link; soft offset shadow. The "Full image" lightbox buttons are hidden for recording.
- **Photos:** orange-to-steel duotone (`mix-blend-mode: color`), faded into the paper on the left. Credit on the slide.
- **Motion:** one 0.25 s cross-fade between slides. The red dot on the two live slides is static; the label says "Live". No per-card entrances, so a slide is readable the moment it appears.

## Rules

1. **Real evidence only.** Screenshots come from the real repo, Jenkins and Webex, cropped from the full-resolution captures so text reads on video. Captions say the date and baseline when a number came from an earlier run (for example "15 Dec run, golden baseline").
2. **Link to the source.** Code captions, PR numbers, the board, contributors, release and RFCs are links. Code links pin to `v1.0.0` so line numbers never drift.
3. **No secrets, no personal emails.** Use the redacted screenshots wherever a Webex profile menu is open.
4. **One hero per slide.** The code, the screenshot or the stat leads; supporting notes stay smaller.
5. **Keep the 18 slide numbers.** The spoken script cues each slide by number.
6. **Credit every photo** on the slide where it appears (see `README.md`).

## Navigation

The stage is a fixed 1920×1080 canvas scaled to the window. `→` / Space / click = next, `←` / Shift+click = back, `F` = full screen, `#n` in the URL opens slide n. Clicking a link opens it in a new tab without moving the slide.

**Presenter remote:** PageDown / PageUp step through slides (what most clickers send). `B` or `.` blacks out the screen; any key or click brings it back without moving. `F5` goes full screen instead of reloading the page.

**On-screen clicker:** back, page number, next and Full screen at the bottom centre, outside the 1920×1080 stage. It and the mouse pointer fade out 2 s after the mouse stops, so neither appears in the recording; move the mouse to bring them back.

**Cold open (slide 0):** `video/cold-open.mp4` sits over the stage before slide 1. The deck opens on its first frame when the URL has no slide number (or `#0`); Next plays it, and it fades into slide 1 by itself when it ends. Next during playback skips it; Back from slide 1 returns to it. `#1`–`#18` open a slide directly and skip the intro. The clip's own badge is covered by an HTML badge with the accurate wording, "Real alert and values · 15 Dec 2026" (the phone and terminal are animated; the values are real).
