"""Record docs/images/demo.gif by running the real CLI and drawing its output.

Usage: pip install pillow && python scripts/make_demo_gif.py
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).parent.parent / "docs" / "images" / "demo.gif"
FONTS = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
SIZE, LINE, PAD, ROWS, WIDTH = 17, 24, 20, 23, 900
COLORS = {"0": "#d7dee8", "31": "#ff7b72", "32": "#56d364", "33": "#e3b341", "90": "#8b949e"}
BACKGROUND, BAR = "#0d1117", "#1c232d"
font = ImageFont.truetype(os.environ.get("DEMO_FONT", FONTS), SIZE)


def run(*args: str) -> list[str]:
    env = {**os.environ, "FORCE_COLOR": "1"}
    command = [sys.executable, "-m", "llmscan", *args]
    return subprocess.run(command, env=env, capture_output=True, text=True).stdout.splitlines()


def frame(lines: list[str]) -> Image.Image:
    image = Image.new("RGB", (WIDTH, 40 + PAD + ROWS * LINE + PAD), BACKGROUND)
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 0, WIDTH, 40), fill=BAR)
    draw.text((PAD, 10), "llm-scan", font=font, fill=COLORS["90"])
    for row, line in enumerate(lines[-ROWS:]):
        x, color = float(PAD), COLORS["0"]
        for part in re.split(r"(\x1b\[\d+m)", line):
            code = re.fullmatch(r"\x1b\[(\d+)m", part)
            if code:
                color = COLORS[code[1]]
            else:
                draw.text((x, 40 + PAD + row * LINE), part, font=font, fill=color)
                x += font.getlength(part)
    return image.quantize(32, dither=Image.Dither.NONE)


def main() -> None:
    frames: list[Image.Image] = []
    times: list[int] = []

    def show(lines: list[str], ms: int) -> None:
        frames.append(frame(lines))
        times.append(ms)

    for args, title in (
        (["demo"], "# 1. Scan an app with known weaknesses"),
        (["demo", "--hardened"], "# 2. Scan the fixed version"),
    ):
        screen = [f"\x1b[90m{title}\x1b[0m"]
        command = "$ llm-scan " + " ".join(args)
        for end in range(2, len(command) + 1, 2):
            show([*screen, command[:end]], 60)
        screen += [command, ""]
        show(screen, 500)
        for line in run(*args):
            screen.append(line)
            show(screen, 110)
        show(screen, 3500)
    frames[0].save(
        OUT, save_all=True, append_images=frames[1:], duration=times, loop=0, optimize=True
    )
    print(f"{OUT}: {len(frames)} frames, {OUT.stat().st_size // 1024} KB")


if __name__ == "__main__":
    main()
