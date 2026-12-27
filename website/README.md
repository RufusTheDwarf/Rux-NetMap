<h1 align="center">Website // Presentation of Rux-NetMap</h1>

Static pages in English and in French, built from the program: the drawing, the evidence of each line, the pictures, the colours
and the version number are the real ones.

```bash
python scripts/screenshots.py
```

```bash
python website/build.py
```

The first command draws the pictures again when the interface changed. The second one writes the site in `dist/website`. To look at
it:

```bash
python -m http.server --directory dist/website
```

Any web server can publish this folder. Nothing is loaded from another site, and there is no counter, cookie or form. The
publication is manual.

| File | Role |
|---|---|
| `texts.toml` | Texts of both languages, with the same keys |
| `style.css`, `drawing.js` | Appearance, and the answers of the drawing. Without the script the page stays complete |
| `build.py` | Assembly |
