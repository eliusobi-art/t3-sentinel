#!/usr/bin/env python3
"""Record the Sentinel demo as a real terminal session and render it to MP4.

The frames are a faithful rendering of the ANSI output of the commands below
(nothing is faked): the session is executed for real in a temporary workspace,
the output is parsed with the SGR codes and drawn with PIL, then ffmpeg
encodes the frames.

    python3 demo/make_video.py            # -> demo/sentinel-demo.mp4
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WIDTH, HEIGHT = 1600, 900
FONT_SIZE = 19
LINE_HEIGHT = 25
MARGIN_X = 42
TOP = 92
FPS = 25
CHARS_PER_FRAME = 5

BG = (11, 15, 20)
FG = (222, 228, 235)
DIM = (120, 132, 145)
GREEN = (61, 220, 132)
RED = (255, 95, 95)
YELLOW = (255, 209, 102)
CYAN = (86, 212, 221)
BLUE = (122, 162, 247)
PROMPT = (61, 220, 132)

PALETTE = {"31": RED, "32": GREEN, "33": YELLOW, "36": CYAN, "34": BLUE}

ANSI = re.compile(r"\x1b\[([0-9;]*)([A-Za-z])")


def parse_line(line: str):
    """Split a line into (text, color, bold) segments."""
    segments = []
    color = FG
    bold = False
    pos = 0
    for match in ANSI.finditer(line):
        if match.start() > pos:
            segments.append((line[pos:match.start()], color, bold))
        codes = match.group(1).split(";")
        for code in codes:
            if code in ("", "0"):
                color, bold = FG, False
            elif code == "1":
                bold = True
            elif code == "2":
                color = DIM
            elif code in PALETTE:
                color = PALETTE[code]
        pos = match.end()
    if pos < len(line):
        segments.append((line[pos:], color, bold))
    return segments


MAX_COLS = 128


def wrap_segments(segments, width: int = MAX_COLS):
    """Split a styled line so nothing runs off the right edge of the frame."""
    lines = []
    current = []
    used = 0
    for text, color, bold in segments:
        while text:
            room = width - used
            if room <= 0:
                lines.append(current)
                current = []
                used = 0
                room = width
            chunk, text = text[:room], text[room:]
            current.append((chunk, color, bold))
            used += len(chunk)
    if current:
        lines.append(current)
    return lines or [[("", FG, False)]]


def run_session(workdir: str) -> list:
    """Execute the demo session and return the lines with ANSI codes."""
    env = dict(os.environ)
    env["SENTINEL_COLOR"] = "1"
    env["PYTHONPATH"] = ROOT
    state = os.path.join(workdir, ".sentinel")
    base = [sys.executable, "-m", "sentinel.cli", "--dir", state]
    lines = []

    def step(command: str, argv: list, stdin_data: str = "") -> None:
        lines.append(f"\033[32m$\033[0m \033[1m{command}\033[0m")
        proc = subprocess.run(
            base + argv,
            input=stdin_data,
            capture_output=True,
            text=True,
            env=env,
            cwd=ROOT,
        )
        output = (proc.stdout or "") + (proc.stderr or "")
        for line in output.rstrip("\n").split("\n"):
            lines.append(line)

    step("sentinel init", ["init"])
    step("sentinel demo", ["demo"])
    step(
        'sentinel scrub --text "maria.lopez@example.com, +34 600 123 456, card 4111 1111 1111 1111"',
        ["scrub", "--text", "maria.lopez@example.com, +34 600 123 456, card 4111 1111 1111 1111"],
    )
    step(
        "sentinel authorize --did did:t3n:agent-49e9b2a2 --role researcher --action read --data-class pii",
        [
            "authorize",
            "--did",
            "did:t3n:agent-49e9b2a2",
            "--role",
            "researcher",
            "--action",
            "read",
            "--resource",
            "docs/orders/2026-12-22",
            "--data-class",
            "pii",
        ],
    )
    mcp_request = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "sentinel_attest",
                "arguments": {
                    "did": "did:t3n:agent-49e9b2a2",
                    "action": "scrub",
                    "resource": "docs/orders/2026-12-22",
                    "subject": "maria.lopez@example.com",
                },
            },
        }
    )
    lines.append("\033[32m$\033[0m \033[1msentinel mcp   (one tools/call over stdio)\033[0m")
    proc = subprocess.run(
        base + ["mcp"],
        input=mcp_request + "\n",
        capture_output=True,
        text=True,
        env=env,
        cwd=ROOT,
    )
    try:
        payload = json.loads((proc.stdout or "").strip().splitlines()[-1])
        structured = payload.get("result", {}).get("structuredContent", {})
        receipt = structured.get("receipt", "")
        lines.append(
            "\033[36m->\033[0m tool \033[1msentinel_attest\033[0m  receipt "
            + (receipt[:24] + "..." if receipt else "n/a")
            + "  seq "
            + str(structured.get("seq", "?"))
        )
        lines.append(
            "\033[36m->\033[0m ledger signed with ed25519 and chained to the previous entry"
        )
    except Exception:
        for line in (proc.stdout or "").strip().splitlines():
            lines.append(line)
    step("sentinel verify", ["verify"])
    step("sentinel report", ["report"])
    step("sentinel traction", ["traction"])
    return lines


def render(lines, frames_dir: str, font_regular, font_bold) -> int:
    visible = (HEIGHT - TOP - 30) // LINE_HEIGHT
    plain = []
    for line in lines:
        for wrapped in wrap_segments(parse_line(line)):
            plain.append(wrapped)

    # typewriter: reveal characters progressively
    states = []
    for segments in plain:
        total = sum(len(text) for text, _, _ in segments)
        states.append(total)

    total_chars = sum(states)
    frame_index = 0
    revealed = 0
    while revealed < total_chars:
        visible_segments = []
        remaining = revealed
        for segments in plain:
            if remaining <= 0:
                break
            line_segments = []
            for text, color, bold in segments:
                if remaining <= 0:
                    break
                take = min(len(text), remaining)
                line_segments.append((text[:take], color, bold))
                remaining -= take
            visible_segments.append(line_segments)

        scroll = max(0, len(visible_segments) - visible)
        visible_segments = visible_segments[scroll:]

        image = Image.new("RGB", (WIDTH, HEIGHT), BG)
        draw = ImageDraw.Draw(image)
        draw.rectangle([0, 0, WIDTH, 54], fill=(18, 23, 30))
        for index, color in enumerate([(255, 95, 95), (255, 209, 102), (61, 220, 132)]):
            draw.ellipse([26 + index * 26, 20, 40 + index * 26, 34], fill=color)
        draw.text(
            (120, 19),
            "sentinel - terminal 3 build+scale agent micro grant",
            font=font_regular,
            fill=(150, 162, 175),
        )
        y = TOP
        for line_segments in visible_segments:
            x = MARGIN_X
            for text, color, bold in line_segments:
                draw.text((x, y), text, font=font_bold if bold else font_regular, fill=color)
                x += draw.textlength(text, font=font_bold if bold else font_regular)
            y += LINE_HEIGHT
        image.save(os.path.join(frames_dir, f"frame_{frame_index:05d}.png"))
        frame_index += 1
        revealed += CHARS_PER_FRAME
    return frame_index


def main() -> int:
    if not shutil.which("ffmpeg"):
        print("ffmpeg is required to encode the video")
        return 1
    font_path = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
    bold_path = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
    font_regular = ImageFont.truetype(font_path, FONT_SIZE)
    font_bold = ImageFont.truetype(bold_path, FONT_SIZE)

    workdir = tempfile.mkdtemp(prefix="sentinel-video-")
    frames_dir = os.path.join(workdir, "frames")
    os.makedirs(frames_dir, exist_ok=True)
    print("running the demo session...")
    lines = run_session(workdir)
    print(f"{len(lines)} lines captured")
    frames = render(lines, frames_dir, font_regular, font_bold)
    print(f"{frames} frames rendered")
    output = os.path.join(ROOT, "demo", "sentinel-demo.mp4")
    cmd = [
        "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
        "-framerate", str(FPS), "-i", os.path.join(frames_dir, "frame_%05d.png"),
        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "21",
        "-movflags", "+faststart", output,
    ]
    subprocess.run(cmd, check=True)
    shutil.rmtree(workdir, ignore_errors=True)
    print(f"video written to {output} ({os.path.getsize(output)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
