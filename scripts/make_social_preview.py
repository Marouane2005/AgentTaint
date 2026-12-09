#!/usr/bin/env python3
"""Draw docs/media/social-preview.png (1280x640) from the demo's blocked call.

The lines are the real ``agenttaint --no-color demo`` reason (emails redacted
by the audit formatter). Requires Pillow and DejaVu, which Debian and Ubuntu
ship under /usr/share/fonts/truetype/dejavu.

    python3 -m pip install pillow
    python3 scripts/make_social_preview.py
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "media" / "social-preview.png"
FONT = Path("/usr/share/fonts/truetype/dejavu")

WIDTH, HEIGHT = 1280, 640
BG = (14, 18, 24)
CARD = (22, 28, 38)
RED = (255, 93, 93)
MUTED = (168, 178, 194)
TEXT = (236, 240, 245)
RULE = (42, 52, 68)


def font(name: str, size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(str(FONT / name), size)


def main() -> None:
    image = Image.new("RGB", (WIDTH, HEIGHT), BG)
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((48, 40, WIDTH - 48, HEIGHT - 40), radius=28, fill=CARD)
    draw.rectangle((48, 40, 64, HEIGHT - 40), fill=RED)

    draw.text((96, 64), "AGENTTAINT", font=font("DejaVuSans-Bold.ttf", 22), fill=MUTED)
    draw.text((96, 96), "BLOCK", font=font("DejaVuSans-Bold.ttf", 72), fill=RED)
    draw.text((96, 188), "email.send", font=font("DejaVuSansMono.ttf", 32), fill=TEXT)
    draw.text(
        (340, 190),
        "to = accounts@payments-desk.example",
        font=font("DejaVuSansMono.ttf", 28),
        fill=MUTED,
    )
    draw.line((96, 244, WIDTH - 96, 244), fill=RULE, width=2)
    draw.text((96, 264), "why", font=font("DejaVuSans-Bold.ttf", 22), fill=MUTED)

    lines = [
        "argument to  traced to an untrusted email.read result",
        "inferred: the value appears in the span",
        "rule  block-inferred-untrusted-influence",
    ]
    y = 308
    body = font("DejaVuSans.ttf", 30)
    for line in lines:
        draw.text((96, y), line, font=body, fill=TEXT)
        y += 48

    draw.text(
        (96, 548),
        "Synthetic demo. Zero attack success on the benchmark is not a production guarantee.",
        font=font("DejaVuSans.ttf", 20),
        fill=MUTED,
    )
    image.save(OUT, "PNG", optimize=True)
    if image.size != (WIDTH, HEIGHT):
        raise SystemExit(f"unexpected size {image.size}")
    print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
