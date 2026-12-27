<h1 align="center">Visual Identity // Icons, Header and Social Preview</h1>

Everything here comes from the map of the program: a technical drawing in petrol and mint, with the typeface B612. One
line holds it together. The bar of a segment underlines the name in the header, feeds the devices, and stops at its
resistor in the footer.

<h2 align="center">Icon // Six Proposals and the Present One</h2>

<p align="center"><img src="icons/comparison.png" width="100%" alt="The six proposals and the present icon from 256 to 16 pixels on dark and light backgrounds, in one colour, in two simulated taskbars, in browser tabs and in installer windows." /></p>

The present icon stays in the program until its owner chooses. It has two defects at 256 pixels: a gap of two pixels
inside the letter, and edges that are not smoothed.

| Proposal | Idea | Strengths | Weaknesses |
|---|---|---|---|
| <img src="icons/nodes/nodes.svg" width="64" alt="" /><br />**Nodes** | A segment, drawn by the rules of the map: a bar, wires beside the devices, a router above and two devices below | Shows what the program does. Its contrast, 12.8 to 1, does not depend on the background. The bar leaves the plate, so the outline is not a plain square | Boxes on a line are common in network tools. At 16 pixels the wires are one pixel wide |
| <img src="icons/graph/graph.svg" width="64" alt="" /><br />**Graph** | The seven bridges of Königsberg. With this problem Euler, born in Basel, founded graph theory in 1736 | A figure with a story. Its two pairs of parallel lines mean something in a network: redundant links | Curves and slopes cannot follow the pixels, so it is the softest below 32 pixels. Some will see a sharing symbol |
| <img src="icons/connections/connections.svg" width="64" alt="" /><br />**Connections** | A network port with its link light on, and its eight contacts from 24 pixels | Recognised at once by anybody who has connected a cable | A familiar object. It speaks of cables, not of inventory, topology or audit |
| <img src="icons/geometry/geometry.svg" width="64" alt="" /><br />**Geometry** | The sixteen addresses of a /28 on a Hilbert curve, the line used to draw maps of the IPv4 space. The mint part is a /30: a block of addresses always stays in one piece | The most unusual of the six. One line, sharp at every size, strong in one colour | Needs an explanation. Some will see a maze. Contrast of 3.9 to 1 on a dark taskbar |
| <img src="icons/map/map.svg" width="64" alt="" /><br />**Map** | A drawing sheet with its centring marks. A line leads from a device to the title block that names it | Says technical drawing. Very visible on a dark taskbar | Pale on a light taskbar. Can be taken for a document |
| <img src="icons/monogram/monogram.svg" width="64" alt="" /><br />**Monogram** | R and N, where the leg of the first letter is the diagonal of the second | Clear and light, without a box around it | Says nothing about the program. RN is also the usual abbreviation of React Native. The guidelines of Windows advise against letters |

<h2 align="center">Recommendation // Nodes, Then Geometry</h2>

**Nodes** is the best choice. It is the drawing that the user sees in the program and in the header, so the three speak
one language. It is understood without explanation, and it keeps its contrast on both taskbars.

**Geometry** is the choice for a more abstract mark. It is easier to remember than to understand: expect a question from
time to time.

<h2 align="center">Installation // One File to Replace</h2>

```bash
cp assets/icons/nodes/nodes.ico src/ruxnetmap/data/rux.ico
```

Use the name of another proposal to install another one. The window, the taskbar and the About dialog read this file.
`build/RUX.spec` puts it in the Windows programs, and `scripts/package.py` takes the images of the Linux menus from it.
The same file can be the `favicon.ico` of a web site.

| File of a proposal | Content |
|---|---|
| `nodes.svg` | The drawing on a grid of 64 units, for 64, 128 and 256 pixels |
| `nodes-16.svg`, `nodes-24.svg` | Simplified drawings for the small sizes. The grid of 24 also gives 48. A size without its own drawing uses the first one, and some proposals also have one for 32 |
| `nodes-mono.svg` | One colour, for a stamp or a symbolic icon. It takes the colour of the text around it |
| `nodes.ico`, `nodes-16.png` to `nodes-256.png` | Written by the script, never edited by hand |

<h2 align="center">Header // One Drawing, Two Themes</h2>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="header/header-light.svg" />
    <img src="header/header.svg" width="100%" alt="The name Rux-NetMap above the bar of a segment, with five devices of the laboratory" />
  </picture>
</p>

In the README of the project:

```html
<picture>
  <source media="(prefers-color-scheme: light)" srcset="assets/header/header-light.svg" />
  <img src="assets/header/header.svg" width="100%" alt="Rux-NetMap, Network Engineering Workstation" />
</picture>
```

- `footer.svg` and `footer-light.svg` are used in the same way.
- Every 14 seconds a packet crosses the bar and the devices light up when it reaches them. The unidentified device does
  not. Nothing moves when the system asks for reduced motion, and the drawing is complete without the animation.
- Below 640 pixels of width the small texts disappear and the lines become thicker, so the header stays readable on a
  phone.
- `social-preview.png` is sent by hand on GitHub, in the settings of the repository, under Social preview.

<h2 align="center">Build // After Any Change</h2>

```bash
python scripts/build_icons.py
```

The script writes the images again from the drawings and from `src/ruxnetmap/brand.py`, so new colours or symbols reach
the header too. It needs the `gui` extra and no screen. Two runs with the same version of Qt give the same files.

<h2 align="center">Limits // What Was Not Checked</h2>

- The taskbar, the tabs and the installer of the comparison sheet are simulated. No icon was seen on a real Windows
  computer.
- The header was tested with Chromium only, not with Firefox or Safari.
- No search for similar trademarks was made. It is necessary before a commercial use.
