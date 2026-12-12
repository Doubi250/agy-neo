#!/usr/bin/env python3
"""Draw the README illustration. Run python3 assets/make_hero.py to regenerate it.

The terminal uses the patch's spinner frames, running light and status colors.
The enlarged star and its trails illustrate the motion on the right.
"""

from __future__ import annotations

import random
import re
import sys
from pathlib import Path
from xml.sax.saxutils import escape

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
import patch_agy as P  # noqa: E402

FONT = "ui-monospace, 'SF Mono', SFMono-Regular, Menlo, Consolas, 'DejaVu Sans Mono', monospace"
BLUE = f"#{P.GEMINI_BLUE:06x}"
VERB = P.PENDING_VERBS[0] + "…"
TICK = 0.1
INK, STROKE = "#11111b", 1.4


def icon(name: str, cx: float, cy: float, bg: str) -> str:
    """A status line mark, about 11 px, in the ink, centred on (cx, cy); `bg` cuts details out of solids."""
    line = f'fill="none" stroke="{INK}" stroke-width="{STROKE}" stroke-linecap="round" stroke-linejoin="round"'
    if name == "play":
        return f'<path d="M{cx - 3},{cy - 5}v10l8,-5Z" fill="{INK}"/>'
    if name == "branch":    # nf-pl-branch: a line, and a branch curving off it
        return (f'<path d="M{cx - 2.5:.1f},{cy - 5:.1f} V{cy + 5:.1f} M{cx + 2.5:.1f},{cy - 2.5:.1f} '
                f'C{cx + 2.5:.1f},{cy + 1:.1f} {cx - 2.5:.1f},{cy + 0.5:.1f} {cx - 2.5:.1f},{cy + 3:.1f}" {line}/>'
                f'<circle cx="{cx + 2.5:.1f}" cy="{cy - 3.4:.1f}" r="1.6" fill="{INK}"/>')
    if name == "bolt":      # nf-fa-bolt
        return (f'<path d="M{cx + 1.2:.1f},{cy - 6:.1f} L{cx - 3.6:.1f},{cy + 1:.1f} H{cx - 0.2:.1f} '
                f'L{cx - 1.2:.1f},{cy + 6:.1f} L{cx + 3.6:.1f},{cy - 1:.1f} H{cx + 0.2:.1f}Z" fill="{INK}"/>')
    if name == "chip":      # nf-fa-microchip: a die with three pins a side
        pins = "".join(f"M{cx + d:.1f},{cy - 5.6:.1f} v1.6 M{cx + d:.1f},{cy + 4:.1f} v1.6 "
                       f"M{cx - 5.6:.1f},{cy + d:.1f} h1.6 M{cx + 4:.1f},{cy + d:.1f} h1.6 " for d in (-2.2, 0, 2.2))
        return (f'<rect x="{cx - 4:.1f}" y="{cy - 4:.1f}" width="8" height="8" rx="1" fill="{INK}"/>'
                f'<rect x="{cx - 1.6:.1f}" y="{cy - 1.6:.1f}" width="3.2" height="3.2" fill="{bg}"/>'
                f'<path d="{pins}" fill="none" stroke="{INK}" stroke-width="1.1"/>')
    if name == "database":  # nf-fa-database: a cylinder in three bands
        body = (f'M{cx - 4.6:.1f},{cy - 3.6:.1f} v7.2 a4.6,1.9 0 0 0 9.2,0 v-7.2 a4.6,1.9 0 0 0 -9.2,0Z')
        bands = "".join(f'<path d="M{cx - 4.6:.1f},{cy + dy:.1f} a4.6,1.9 0 0 0 9.2,0" fill="none" stroke="{bg}" '
                        f'stroke-width="0.9"/>' for dy in (-3.6, -0.6, 2.4))
        return f'<path d="{body}" fill="{INK}"/>' + bands
    if name == "clock":     # nf-fa-clock_o
        return (f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="5" {line}/>'
                f'<path d="M{cx:.1f},{cy - 3:.1f} V{cy:.1f} L{cx + 2.2:.1f},{cy + 1.4:.1f}" {line}/>')
    if name == "refresh":   # the keepalive mark, `↻`
        return (f'<path d="M{cx + 3.6:.1f},{cy + 1:.1f} A3.8,3.8 0 1 1 {cx + 1.4:.1f},{cy - 3.5:.1f}" {line}/>'
                f'<path d="M{cx - 0.4:.1f},{cy - 5.6:.1f} L{cx + 2.4:.1f},{cy - 3.6:.1f} L{cx - 0.2:.1f},{cy - 1.4:.1f}" {line}/>')
    raise ValueError(name)


def ribbon() -> str:
    """Trace the dark-mode status line with vector icons so it works without a Nerd Font."""
    source = (REPO / "statusline.sh").read_text()
    palette = {k: "#%02x%02x%02x" % tuple(map(int, rgb.split(";")))
               for k, rgb in re.findall(r'P_([A-Z]+)="([0-9]+;[0-9]+;[0-9]+)"', source)}
    segments = [
        ("TEAL", "play", ""), ("LAVENDER", "", "Ne-high"), ("SKY", "branch", "main"),
        ("TEAL", "bolt", "32.6/s"), ("YELLOW", "chip", "27%"), ("PEACH", "database", "83%"),
        ("MINT", "clock", "4.8m"),
    ]
    parts = ['<g class="ribbon" font-size="13" font-weight="600" transform="translate(35 305) scale(1.23)">']
    x = 0
    for i, (key, mark, label) in enumerate(segments):
        color = palette[key]
        last = i == len(segments) - 1
        width = 18 + (15 if mark else 0) + 8 * len(label) + (16 if last else 0)
        notch = "l8 -10Z" if i else "Z"
        parts.append(f'<path d="M{x} -10h{width}l8 10 -8 10h-{width}{notch}" fill="{color}"/>')
        left = x + (13 if i else 9)
        if mark:
            parts.append(icon(mark, left + 5, 0, color))
            left += 16
        if label:
            parts.append(f'<text x="{left}" y="4.6" fill="{INK}">{label}</text>')
        if last:
            parts.append(icon("refresh", x + width - 7, 0, color))
        x += width
    return "\n".join(parts) + "</g>"


def keyframes(name: str, values: list[str]) -> str:
    """Keep just the keyframes that change a value. The timing function holds each frame."""
    steps = [f"{100 * i / len(values):.3f}%{{{v}}}" for i, v in enumerate(values)
             if not i or v != values[i - 1]]
    return f'@keyframes {name}{{{"".join(steps)}}}'


def motion() -> str:
    frames = []
    # Start the animation with the star fully open.
    peak = next(i for i, (_, light, _) in enumerate(P.SPINNER_BREATH) if light == 1)
    for glyph, light, hue in P.SPINNER_BREATH[peak:] + P.SPINNER_BREATH[:peak]:
        rgb = P._breath_frame(glyph, light, hue).split(b"38;2;")[1].split(b"m")[0]
        color = "#%02x%02x%02x" % tuple(map(int, rgb.split(b";")))
        scale = {"∙": .30, "⋅": .42, "✦": 1}[glyph]
        frames.append(f"fill:{color};transform:scale({scale})")

    period = 2 * (len(VERB) + 10)
    rules = [keyframes("breath", frames),
             f".spinner{{animation:breath {len(frames) * TICK:g}s steps(1,end) infinite}}"]
    for i in range(len(VERB)):
        colors = []
        for t in range(period):
            position = min(t, period - t)
            j = i - (position - 8)
            colors.append("fill:" + (P.GEMINI_BAND_DARK[j] if 0 <= j < 5 else BLUE))
        rules += [keyframes(f"sweep{i}", colors),
                  f".c{i}{{animation:sweep{i} {period * TICK:g}s steps(1,end) -1.1s infinite}}"]
    return "\n".join(rules)


DEFS = """<defs>
  <clipPath id="frame"><rect width="900" height="350" rx="16"/></clipPath>
  <linearGradient id="night" x2="1" y2=".26">
    <stop stop-color="#0d101a"/><stop offset=".54" stop-color="#101524"/><stop offset="1" stop-color="#171a35"/>
  </linearGradient>
  <linearGradient id="prompt">
    <stop stop-color="#30384b"/><stop offset=".68" stop-color="#2a3146"/><stop offset="1" stop-color="#1b2032" stop-opacity="0"/>
  </linearGradient>
  <radialGradient id="blue">
    <stop stop-color="#689ffa" stop-opacity=".74"/><stop offset=".38" stop-color="#435cbe" stop-opacity=".5"/>
    <stop offset="1" stop-color="#283e91" stop-opacity="0"/>
  </radialGradient>
  <radialGradient id="violet">
    <stop stop-color="#b089ff" stop-opacity=".55"/><stop offset="1" stop-color="#6740b1" stop-opacity="0"/>
  </radialGradient>
  <linearGradient id="tail" x1="0" y1=".75" x2="1" y2=".24">
    <stop stop-color="#598bff" stop-opacity="0"/><stop offset=".35" stop-color="#68b4ff"/>
    <stop offset=".68" stop-color="#d3e2ff"/><stop offset="1" stop-color="#c59fff"/>
  </linearGradient>
  <linearGradient id="prism" x1="0" y1=".8" x2="1" y2=".2">
    <stop stop-color="#69bdff"/><stop offset=".52" stop-color="#f5f7ff"/><stop offset="1" stop-color="#b79dff"/>
  </linearGradient>
  <linearGradient id="ice" x1="0" y1="1" x2="1" y2="0">
    <stop stop-color="#5389ff"/><stop offset=".47" stop-color="#b6f6ff"/><stop offset="1" stop-color="#82b8ff"/>
  </linearGradient>
  <linearGradient id="iris" x1="1" y1="1" x2="0" y2="0">
    <stop stop-color="#839bff"/><stop offset=".46" stop-color="#c8bdff"/><stop offset="1" stop-color="#9676ff"/>
  </linearGradient>
  <linearGradient id="rose" x1=".15" y1=".23" x2=".86" y2=".93">
    <stop stop-color="#e9d7ff"/><stop offset=".5" stop-color="#a59aff"/><stop offset="1" stop-color="#628fff"/>
  </linearGradient>
  <radialGradient id="nucleus">
    <stop stop-color="#fff"/><stop offset=".27" stop-color="#f8fbff" stop-opacity=".94"/>
    <stop offset="1" stop-color="#9ee2ff" stop-opacity="0"/>
  </radialGradient>
  <path id="spark" d="M0-1C.085-.26 .26-.085 1 0 .26.085 .085.26 0 1-.085.26-.26.085-1 0-.26-.085-.085-.26 0-1Z"/>
  <path id="ray" d="M0-1C.012-.06 .06-.012 1 0 .06.012 .012.06 0 1-.012.06-.06.012-1 0-.06-.012-.012-.06 0-1Z"/>
</defs>"""


def sky() -> str:
    """A fan of curved light trails meets the four-point star at (735, 130)."""
    pieces = [
        '<ellipse cx="730" cy="132" rx="285" ry="206" fill="url(#blue)" opacity=".67"/>',
        '<ellipse cx="830" cy="76" rx="195" ry="164" fill="url(#violet)" opacity=".74"/>',
    ]
    rng = random.Random(30)
    for _ in range(173):
        x, y = rng.uniform(470, 906), rng.uniform(-2, 348)
        if x < 600 and y > 215 or x < 530 and 27 < y < 202:
            continue
        radius = rng.choice((.45, .55, .65, .85, 1, 1.15))
        opacity = rng.uniform(.22, .86) * min(1, (x - 470) / 176)
        pieces.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{radius}" fill="#deeaff" opacity="{opacity:.2f}"/>')
    # Vary the curvature, width and spacing so that the light gathers at the star.
    for i in range(-9, 14):
        w = i * abs(i) ** .6
        path = (f"M{405 + i * 8} {269 + w:.1f} Q610 {257 + w * .85:.1f} 735 130 "
                f"Q823 {41 - w * .53:.1f} 957 {-12 + w * 2.6:.1f}")
        opacity = .81 if i in (-7, 0, 9) else .36 if i in (-4, 5, 12) else .13
        pieces.append(f'<path d="{path}" stroke="url(#tail)" stroke-width="{1.4 if i == 0 else .72}" '
                      f'fill="none" opacity="{opacity}"/>')
    pieces.append('<g transform="translate(735 130)">')
    pieces.append('<g class="halo"><circle r="123" fill="url(#blue)"/><circle r="79" fill="url(#violet)"/></g>')
    pieces += [
        '<g class="nova">',
        '<use xlink:href="#ray" transform="rotate(45) scale(67)" fill="#bbd4ff" opacity=".62"/>',
        '<use xlink:href="#ray" transform="rotate(-45) scale(50)" fill="#dacbff" opacity=".5"/>',
        '<path d="M0-92C-9-23-23-8-85 0L0 0Z" fill="url(#ice)"/>',
        '<path d="M0-92C9-23 23-8 85 0L0 0Z" fill="url(#iris)"/>',
        '<path d="M85 0C23 8 9 23 0 92L0 0Z" fill="url(#rose)"/>',
        '<path d="M0 92C-9 23-23 8-85 0L0 0Z" fill="url(#iris)"/>',
        '<circle r="27" fill="url(#nucleus)"/>',
        '<use xlink:href="#ray" transform="scale(125 108)" fill="#fbfdff" opacity=".92"/>',
        '<use xlink:href="#spark" transform="scale(29 38)" fill="white"/>',
        '</g></g>',
    ]
    for i, (x, y, r) in enumerate(((592, 77, 9), (651, 38, 4), (822, 89, 6), (844, 181, 15),
                                   (621, 179, 4), (790, 239, 7), (667, 286, 5), (866, 306, 4))):
        pieces.append(f'<g transform="translate({x} {y})"><g class="twinkle" style="animation-delay:-{i*.71:.2f}s">'
                      f'<use xlink:href="#spark" transform="scale({r})" fill="url(#prism)"/></g></g>')
    return "\n".join(pieces)


def terminal() -> str:
    parts = [
        '<rect y="31" width="574" height="38" fill="url(#prompt)"/>',
        '<path d="M37 44l7 6-7 6" stroke="#c1cadd" fill="none" stroke-width="2"/>',
        '<text x="60" y="56" class="prompt" fill="#f3f5fc" font-weight="600">Show me how the spinner works.</text>',
        '<g fill="#a3afc5"><circle cx="41" cy="94" r="1.8"/><circle cx="37" cy="101" r="1.8"/>'
        '<circle cx="45" cy="101" r="1.8"/></g>',
        '<text x="60" y="104" class="summary" fill="#a7b2c8" font-style="italic">Thought for 3s <tspan class="detail">(Tracing the animation)</tspan></text>',
        '<use xlink:href="#spark" transform="translate(41 140) scale(7)" fill="#a6e3a1"/>',
        '<text x="60" y="146" class="tool" fill="#f0f3ff"><tspan font-weight="bold">Read</tspan>'
        '<tspan fill="#b2bed2">  agy_patch/pending.py</tspan></text>',
        '<g transform="translate(41 184)"><g class="spinner" fill="#b4c4f4">'
        '<use xlink:href="#spark" transform="scale(10)"/></g></g>',
    ]
    parts.append('<g class="activity">')
    for i, char in enumerate(VERB):
        parts.append(f'<text x="{60 + 10.86*i:.2f}" y="190" class="c{i}" fill="{P.GEMINI_BAND_DARK[i % 5]}" '
                     f'font-weight="600">{escape(char)}</text>')
    parts += [
        '<text x="192" y="190" fill="#b7c4d8">(</text>',
        *[f'<text x="203" y="190" class="seconds" fill="#b7c4d8" opacity="{int(i == 0)}" '
          f'style="animation-delay:-{(12-i)%12}s">{12 + i}</text>' for i in range(12)],
        '<text x="225" y="190" fill="#b7c4d8">s<tspan class="detail"> ⋅ thinking with high effort</tspan>)</text></g>',
        '<path d="M35 226H865M35 273H865" stroke="#8998bb" stroke-opacity=".4"/>',
        '<path d="M37 244l7 6-7 6" stroke="#b7c4d8" stroke-width="2" fill="none"/>',
        '<rect x="60" y="239" width="10" height="21" rx="1" fill="#c4d3f5" class="cursor"/>',
        ribbon(),
    ]
    return "\n".join(parts)


def main() -> None:
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"
    width="900" height="350" viewBox="0 0 900 350" font-family="{FONT}" font-size="18" role="img" aria-labelledby="title desc">
<title id="title">agy-neo in the terminal</title>
<desc id="desc">The agent reads the spinner code. A breathing star beside Stargazing echoes the large star on the right. The status line shows the model, branch, speed, context use and cache.</desc>
{DEFS}
<style>
@media (max-width: 560px) {{
  .detail {{display:none}}
  .summary,.tool {{font-size:29px}}
  .prompt {{font-size:27px}}
  .activity {{transform-origin:60px 184px;transform:scale(1.52)}}
  .ribbon {{transform:translate(35px,305px) scale(1.71)}}
}}
@media (prefers-reduced-motion: no-preference) {{
{motion()}
@keyframes glow {{0%,100%{{opacity:.6}} 50%{{opacity:1}}}}
@keyframes pulse {{0%,100%{{transform:scale(.94)}} 50%{{transform:scale(1.04)}}}}
@keyframes blink {{50%{{opacity:0}}}}
@keyframes tick {{0%{{opacity:1}} 8.333333%,100%{{opacity:0}}}}
.seconds {{animation:tick 12s steps(1,end) infinite}}
.halo {{animation:glow 4.8s ease-in-out infinite}}
.nova {{animation:pulse 4.8s ease-in-out infinite}}
.twinkle {{animation:glow 3.8s ease-in-out infinite}}
.cursor {{animation:blink 1.2s steps(1,end) infinite}}
}}
</style>
<g clip-path="url(#frame)">
<rect width="900" height="350" fill="url(#night)"/>
{sky()}
{terminal()}
</g>
</svg>
"""
    (REPO / "assets/hero.svg").write_text(svg, encoding="utf-8")


if __name__ == "__main__":
    main()
