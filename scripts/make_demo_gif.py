#!/usr/bin/env python3
"""Render the real ``agenttaint demo`` output as a terminal-style GIF.

The text is whatever the installed CLI prints (no hand-written frames), revealed
line by line. Usage::

    python3 scripts/make_demo_gif.py --out docs/media/quickstart-demo.gif
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
BG = (13, 17, 23)
FG = (201, 209, 217)
DIM = (125, 133, 144)
COLORS = {"ALLOW": (63, 185, 80), "CONFIRM": (210, 153, 34), "BLOCK": (248, 81, 73)}
PROMPT = (88, 166, 255)
COLS = 100
FONT_SIZE = 14


def demo_lines(command: list[str]) -> list[str]:
    out = subprocess.run(command, check=True, capture_output=True, text=True).stdout
    return out.rstrip("\n").splitlines()


def draw_line(draw: ImageDraw.ImageDraw, y: int, line: str, font, cw: int, x0: int) -> None:
    color = FG
    stripped = line.strip()
    if stripped.startswith("|") or stripped.startswith("Every decision"):
        color = DIM
    if line.startswith("$ "):
        draw.text((x0, y), "$", font=font, fill=PROMPT)
        draw.text((x0 + 2 * cw, y), line[2:], font=font, fill=FG)
        return
    for word, verdict_color in COLORS.items():
        if stripped.startswith(word + " "):
            start = line.index(word)
            draw.text((x0, y), line[:start], font=font, fill=FG)
            draw.text((x0 + start * cw, y), word, font=font, fill=verdict_color)
            draw.text(
                (x0 + (start + len(word)) * cw, y), line[start + len(word) :], font=font, fill=FG
            )
            return
    draw.text((x0, y), line, font=font, fill=color)


def render(lines: list[str], out: Path, title: str) -> None:
    font = ImageFont.truetype(FONT, FONT_SIZE)
    cw = int(font.getlength("M"))
    lh = FONT_SIZE + 5
    pad = 16
    bar = 28
    width = pad * 2 + cw * COLS
    height = bar + pad * 2 + lh * len(lines)

    def frame(n: int) -> Image.Image:
        img = Image.new("RGB", (width, height), BG)
        d = ImageDraw.Draw(img)
        d.rectangle([0, 0, width, bar], fill=(22, 27, 34))
        for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
            d.ellipse([12 + i * 20, 9, 24 + i * 20, 21], fill=c)
        d.text((width // 2 - int(font.getlength(title)) // 2, 6), title, font=font, fill=DIM)
        for i, line in enumerate(lines[:n]):
            draw_line(d, bar + pad + i * lh, line[:COLS], font, cw, pad)
        return img

    frames: list[Image.Image] = []
    durations: list[int] = []
    for n in range(1, len(lines) + 1):
        frames.append(frame(n))
        line = lines[n - 1]
        pause = 900 if line.strip().startswith(("BLOCK", "CONFIRM", "ALLOW")) else 0
        durations.append((700 if n == 1 else 110) + pause)
    durations[-1] = 6000
    # One palette for every frame, taken from the last (it has every colour), so the
    # verdict colours do not drift between frames.
    reference = frames[-1].quantize(colors=32, method=Image.Quantize.MEDIANCUT)
    palette = [f.quantize(palette=reference, dither=Image.Dither.NONE) for f in frames]
    out.parent.mkdir(parents=True, exist_ok=True)
    palette[0].save(
        out,
        save_all=True,
        append_images=palette[1:],
        duration=durations,
        loop=0,
        optimize=True,
        disposal=1,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="docs/media/quickstart-demo.gif")
    parser.add_argument("--preset", default="balanced")
    args = parser.parse_args()
    command = [sys.executable, "-m", "agenttaint_cli.main", "--no-color", "demo"]
    if args.preset != "balanced":
        command += ["--preset", args.preset]
    shown = "uvx agenttaint demo" + (
        "" if args.preset == "balanced" else f" --preset {args.preset}"
    )
    lines = [f"$ {shown}", *demo_lines(command)]
    render(lines, Path(args.out), "agenttaint demo")
    print(f"wrote {args.out} ({len(lines)} lines)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
