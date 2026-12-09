#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Make the app icons from packaging/icons/knight-penguin-source.jpg (needs Pillow).
The white background around the penguin is made transparent (flood fill from the edges, so the
white belly and the check mark inside the outline stay white), then the picture is cropped square
and saved as PNG in the sizes the desktop, the AppImage and AppImageHub use.
Run:  python3 packaging/make-icons.py"""
import os
from collections import deque
from PIL import Image, ImageFilter

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "icons", "knight-penguin-source.jpg")
OUT = os.path.join(HERE, "icons")
SIZES = (16, 22, 24, 32, 48, 64, 128, 256, 512)
WHITE = 232          # a pixel this light (all three channels) counts as background when it touches it


def cut_out(im):
    im = im.convert("RGB")
    w, h = im.size
    px = im.load()
    bg = bytearray(w * h)
    q = deque()
    for x in range(w):
        q.extend(((x, 0), (x, h - 1)))
    for y in range(h):
        q.extend(((0, y), (w - 1, y)))
    while q:
        x, y = q.popleft()
        i = y * w + x
        if bg[i]:
            continue
        r, g, b = px[x, y]
        if min(r, g, b) < WHITE:
            continue
        bg[i] = 1
        if x > 0: q.append((x - 1, y))
        if x < w - 1: q.append((x + 1, y))
        if y > 0: q.append((x, y - 1))
        if y < h - 1: q.append((x, y + 1))
    mask = Image.frombytes("L", (w, h), bytes(255 if v else 0 for v in bg))
    # soft edge: the ring of light pixels next to the background gets partial transparency
    ring = mask.filter(ImageFilter.MaxFilter(5))
    rp, mp = ring.load(), mask.load()
    out = Image.new("RGBA", (w, h))
    op = out.load()
    for y in range(h):
        for x in range(w):
            r, g, b = px[x, y]
            if mp[x, y]:
                op[x, y] = (255, 255, 255, 0)
            elif rp[x, y]:
                light = min(r, g, b)
                a = 255 if light < 120 else max(0, min(255, int((255 - light) * 255 / (255 - 120))))
                if a == 0:
                    op[x, y] = (255, 255, 255, 0)
                else:                          # take the white out of the colour (un-blend from white)
                    k = 255 / a
                    op[x, y] = tuple(max(0, min(255, int(255 - (255 - c) * k))) for c in (r, g, b)) + (a,)
            else:
                op[x, y] = (r, g, b, 255)
    return out


def square(im, pad=0.03):
    box = im.getchannel("A").point(lambda v: 255 if v > 8 else 0).getbbox()
    im = im.crop(box)
    side = int(max(im.size) * (1 + 2 * pad))
    sq = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    sq.paste(im, ((side - im.width) // 2, (side - im.height) // 2), im)
    return sq


def main():
    big = square(cut_out(Image.open(SRC)))
    for s in SIZES:
        big.resize((s, s), Image.LANCZOS).save(os.path.join(OUT, f"linux-guard-{s}.png"), optimize=True)
    print("icons written:", ", ".join(f"{s}px" for s in SIZES), "from a", f"{big.width}px square")


if __name__ == "__main__":
    main()
