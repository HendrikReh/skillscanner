"""Builds the logo, banner, social preview, icons and site drawings.

Run from the repository root (needs resvg, ImageMagick and, for .icns, macOS):
    uv run --with fonttools --with brotli python branding/build.py
"""
import pathlib, re, shutil, subprocess, tempfile
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT, SITE = ROOT / "branding", ROOT / "site/assets"
ICON = (OUT / "skillscanner-app-icon.svg").read_text()
INK, PAPER, SKY, STEEL, GLASS, HOOK = "#0b2233", "#f3f9fd", "#8bd3ff", "#4aa8e0", "#15405f", "#ffb454"
PIECE = re.search(r'id="piece" d="([^"]+)"', ICON)[1]
FONTS = {n: TTFont(SITE / f"fonts/IBMPlex{n}-Latin1.woff2") for n in ("Mono-Medium", "Serif-Bold", "Sans-Regular")}


def text(string, x, y, size, font, fill, track=0.0):
    """Draws text as outlines, so the files need no installed font."""
    face = FONTS[font]
    glyphs, cmap, scale = face.getGlyphSet(), face.getBestCmap(), size / face["head"].unitsPerEm
    pen = SVGPathPen(glyphs, ntos=lambda v: f"{v:.1f}".rstrip("0").rstrip("."))
    for char in string:
        glyph = glyphs[cmap[ord(char)]]
        glyph.draw(TransformPen(pen, (scale, 0, 0, -scale, x, y)))
        x += glyph.width * scale + track * size
    return f'<path fill="{fill}" d="{pen.getCommands()}"/>', x


def svg(w, h, body, label=""):
    a11y = f' role="img" aria-label="{label}"' if label else ""
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}"{a11y}>{body}</svg>\n'


def icon(x, y, size):
    inner = re.search(r"<svg[^>]*>(.*)</svg>", ICON, re.S)[1]
    return f'<g transform="translate({x} {y}) scale({size / 120})">{inner}</g>'


def png(source, target, width):
    subprocess.run(["resvg", "-w", str(width), str(source), str(target)], check=True)


def logo(name, color):
    word, end = text("Skillscanner", 57, 30.5, 26, "Mono-Medium", color, -0.02)
    (OUT / name).write_text(svg(round(end) + 2, 44, icon(0, 0, 44) + word, "Skillscanner"))


def banner(name, background, color, soft):
    word, _ = text("Skillscanner", 372, 176, 98, "Mono-Medium", color, -0.03)
    line, _ = text("Know what a skill can do before it runs", 376, 230, 32, "Sans-Regular", soft)
    body = f'<rect width="1280" height="320" rx="24" fill="{background}"/>' + icon(130, 60, 200) + word + line
    (OUT / name).write_text(svg(1280, 320, body, "Skillscanner"))


# --- Drawings ---------------------------------------------------------------
STROKE = f'stroke="{INK}" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"'


def solid(x, y, scale, turn=0):
    return (f'<g transform="translate({x} {y}) rotate({turn}) scale({scale}) translate(-52 -61)">'
            f'<path d="{PIECE}" fill="{SKY}" {STROKE}/><path d="M33 52h9M33 86h22" fill="none" stroke="{PAPER}" stroke-width="4" stroke-linecap="round"/></g>')


def xray(x, y, scale, line=STEEL, contents="hook", turn=0):
    inside = {
        "hook": f'<g fill="none" stroke="{HOOK}" stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="62" cy="50" r="4"/><path d="M62 54.500V77a8.750 8.750 0 0 1-17.500 0V69l6.500 6.500"/></g>',
        "text": f'<path d="M42 54h28M42 66h20M42 78h26" fill="none" stroke="{SKY}" stroke-width="4.500" stroke-linecap="round"/>',
    }[contents]
    return (f'<g transform="translate({x} {y}) rotate({turn}) scale({scale}) translate(-52 -61)">'
            f'<path d="{PIECE}" fill="{GLASS}" stroke="{line}" stroke-width="4.500" stroke-linejoin="round"/>{inside}</g>')


def scanner():
    rollers = "".join(f'<circle cx="{x}" cy="446" r="13" fill="{PAPER}" {STROKE}/><circle cx="{x}" cy="446" r="3" fill="{INK}"/>' for x in range(66, 700, 61))
    strips = "".join(f'<path d="M{x} 262v{h}" stroke="#2c5f80" stroke-width="13" stroke-linecap="round"/>' for x, h in ((334, 98), (356, 122), (378, 128), (400, 128), (422, 122), (444, 98)))
    brackets = f'<g fill="none" stroke="{HOOK}" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"><path d="M349 74v-13h13M429 61h13v13M442 146v13h-13M362 159h-13v-13"/></g>'
    return svg(760, 560, f'''
<g fill="none" stroke="#1670ae" stroke-width="4" stroke-linecap="round"><path d="M250 66 236 48M236 92l-22-6M540 66l14-18M554 92l22-6"/></g>
<ellipse cx="380" cy="528" rx="300" ry="14" fill="#cfe4f1"/>
<path d="M130 462v58M630 462v58" fill="none" {STROKE} style="stroke-width:12"/>
<rect x="34" y="416" width="692" height="60" rx="30" fill="#d6e8f3" {STROKE}/>{rollers}
{solid(120, 356, 1.45, -4)}
<path d="M20 330h28M12 352h30M22 374h22" fill="none" {STROKE}/>
<rect x="252" y="210" width="286" height="208" rx="26" fill="#1670ae" {STROKE}/>
<rect x="252" y="210" width="286" height="34" rx="17" fill="#3d95d0" {STROKE}/>
<path d="M310 418V290a32 32 0 0 1 32-32h94a32 32 0 0 1 32 32v128Z" fill="{INK}" {STROKE}/>{strips}
<circle cx="500" cy="282" r="10" fill="{HOOK}" {STROKE}/><circle cx="500" cy="314" r="10" fill="{PAPER}" {STROKE}/>
<path d="M374 186h42v26h-42z" fill="#3d95d0" {STROKE}/>
<rect x="276" y="26" width="238" height="164" rx="18" fill="{PAPER}" {STROKE}/>
<rect x="292" y="42" width="206" height="132" rx="8" fill="{INK}"/>
{xray(392, 110, 1.0)}{brackets}
<path d="M310 60v96" stroke="{SKY}" stroke-width="4" stroke-linecap="round" opacity=".55"/>
{xray(630, 356, 1.45, STEEL, "text", 4)}
<g transform="translate(668 270) rotate(9)"><path d="M0 0h62l16 20-16 20H0Z" fill="{PAPER}" {STROKE}/><circle cx="62" cy="20" r="4" fill="{INK}"/><path d="m14 21 8 8 15-17" fill="none" stroke="#18794e" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/></g>
''', "An airport-style scanner X-rays plugins on a conveyor belt. Its screen shows a hook hidden inside one of them.")


def step_find():
    return svg(100, 84, f'''<path d="M10 22a6 6 0 0 1 6-6h18l8 9h34a6 6 0 0 1 6 6v36a6 6 0 0 1-6 6H16a6 6 0 0 1-6-6Z" fill="{SKY}" {STROKE}/>
<path d="M10 36h72" {STROKE}/><circle cx="66" cy="52" r="15" fill="{PAPER}" {STROKE}/><path d="m77 63 12 13" fill="none" {STROKE} style="stroke-width:7"/><path d="M60 52h12M60 46h7" fill="none" stroke="#1670ae" stroke-width="3.500" stroke-linecap="round"/>''')


def step_xray():
    return svg(100, 84, f'''<rect x="8" y="8" width="84" height="58" rx="8" fill="{INK}" {STROKE}/><path d="M36 78h28M50 66v12" fill="none" {STROKE}/>
<g transform="translate(23 8) scale(.52)"><path d="{PIECE}" fill="{GLASS}" stroke="{STEEL}" stroke-width="6" stroke-linejoin="round"/><g fill="none" stroke="{HOOK}" stroke-width="8" stroke-linecap="round" stroke-linejoin="round"><path d="M64 48v29a9 9 0 0 1-18 0v-8"/></g></g>''')


def step_decide():
    return svg(100, 84, f'''<rect x="30" y="8" width="54" height="44" rx="6" fill="{HOOK}" {STROKE} transform="rotate(8 57 30)"/><rect x="14" y="24" width="60" height="50" rx="6" fill="{PAPER}" {STROKE}/>
<path d="m25 41 5 5 9-11M25 59l9 9m0-9-9 9" fill="none" stroke="#1670ae" stroke-width="4.500" stroke-linecap="round" stroke-linejoin="round"/><path d="M48 41h16M48 63h12" fill="none" {STROKE}/>''')


logo("skillscanner-logo.svg", INK)
logo("skillscanner-logo-dark.svg", PAPER)
banner("skillscanner-banner.svg", PAPER, INK, "#3c5468")
banner("skillscanner-banner-dark.svg", INK, PAPER, "#b5d3e6")

headline, _ = text("Know what a skill", 90, 300, 70, "Serif-Bold", INK, -0.03)
headline2, _ = text("can do before it runs", 90, 382, 70, "Serif-Bold", INK, -0.03)
word, _ = text("Skillscanner", 176, 146, 46, "Mono-Medium", INK, -0.02)
sub, _ = text("Skills, plugins, hooks and MCP servers for AI agents", 92, 450, 27, "Sans-Regular", "#3c5468")
drawing = re.search(r"<svg[^>]*>(.*)</svg>", scanner(), re.S)[1]
(OUT / "social-preview.svg").write_text(svg(1280, 640, f'<rect width="1280" height="640" fill="{PAPER}"/>'
    + icon(90, 94, 68) + word + headline + headline2 + sub
    + f'<g transform="translate(800 180) scale(.6)">{drawing}</g>', "Skillscanner"))

(SITE / "scanner.svg").write_text(scanner())
(SITE / "step-find.svg").write_text(step_find())
(SITE / "step-xray.svg").write_text(step_xray())
(SITE / "step-decide.svg").write_text(step_decide())
for name in ("skillscanner-logo.svg", "skillscanner-banner-dark.svg"): shutil.copy(OUT / name, SITE / name)
shutil.copy(OUT / "skillscanner-app-icon.svg", SITE / "favicon.svg")
png(OUT / "social-preview.svg", OUT / "social-preview.png", 1280)
shutil.copy(OUT / "social-preview.png", SITE / "social-preview.png")

with tempfile.TemporaryDirectory() as folder:
    work = pathlib.Path(folder)
    square = work / "square.svg"  # iOS rounds the corners itself
    square.write_text(ICON.replace('rx="26"', 'rx="0"'))
    png(square, SITE / "apple-touch-icon-180.png", 180)
    # macOS icons sit on an 824-point tile inside a 1024-point canvas.
    tile = work / "tile.svg"
    tile.write_text(svg(1024, 1024, icon(100, 100, 824)))
    png(tile, OUT / "skillscanner-app-icon-1024.png", 1024)
    iconset = work / "Skillscanner.iconset"
    iconset.mkdir()
    for size in (16, 32, 128, 256, 512):
        png(tile, iconset / f"icon_{size}x{size}.png", size)
        png(tile, iconset / f"icon_{size}x{size}@2x.png", size * 2)
    if shutil.which("iconutil"):
        subprocess.run(["iconutil", "-c", "icns", str(iconset), "-o", str(OUT / "Skillscanner.icns")], check=True)
print("done")
