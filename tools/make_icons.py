"""Generate PWA icons (pure Python, no Pillow). Run: python tools/make_icons.py"""
import math
import struct
import zlib
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "pwa" / "icons"
BG_TOP, BG_BOT = (7, 11, 20), (22, 48, 104)
SHIELD, CHECK = (76, 141, 255), (7, 11, 20)


def in_shield(x, y):
    """Shield outline in unit coords (0..1)."""
    if not (0.22 <= x <= 0.78 and 0.16 <= y <= 0.84):
        return False
    if y <= 0.52:
        return True
    # bottom half narrows to a point at (0.5, 0.84)
    t = (y - 0.52) / (0.84 - 0.52)
    half = 0.28 * (1 - t ** 1.6)
    return abs(x - 0.5) <= half


def in_check(x, y):
    def seg(ax, ay, bx, by, w=0.045):
        dx, dy = bx - ax, by - ay
        t = max(0, min(1, ((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy)))
        return math.hypot(x - (ax + t * dx), y - (ay + t * dy)) <= w
    return seg(0.37, 0.50, 0.46, 0.60) or seg(0.46, 0.60, 0.64, 0.38)


def render(size, maskable):
    scale = 0.78 if maskable else 1.0    # maskable icons need a bigger safe zone
    rows = []
    for py in range(size):
        row = bytearray([0])
        for px in range(size):
            x, y = px / size, py / size
            t = y
            col = tuple(int(BG_TOP[i] + (BG_BOT[i] - BG_TOP[i]) * t) for i in range(3))
            alpha = 255
            if not maskable:  # rounded square
                cx, cy = abs(x - 0.5) - 0.5 + 0.18, abs(y - 0.5) - 0.5 + 0.18
                if cx > 0 and cy > 0 and math.hypot(cx, cy) > 0.18:
                    alpha = 0
            sx, sy = (x - 0.5) / scale + 0.5, (y - 0.5) / scale + 0.5
            if in_shield(sx, sy):
                col = CHECK if in_check(sx, sy) else SHIELD
            row += bytes((*col, alpha))
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    for name, size, mask in [("icon-192.png", 192, False), ("icon-512.png", 512, False),
                             ("icon-maskable-512.png", 512, True), ("apple-touch-icon.png", 180, True)]:
        (OUT / name).write_bytes(render(size, mask))
        print("wrote", name)
