#!/usr/bin/env python3
"""生成网页应用（R173 PWA）的图标：蓝色圆角方块上的白色 “N”，与页面顶部条的标志一致。

只用标准库（zlib + struct）画 PNG，不用任何第三方素材或字体。输出到 web/icons/：
icon-192.png、icon-512.png（purpose any）、maskable-512.png（全出血、内容在安全区内）、apple-touch-icon.png（180）。
用法：python3 tools/web-icons.py；输出是确定的，重复运行得到同样的文件。
"""
import struct
import zlib
from pathlib import Path

TOP = (0x00, 0x71, 0xE3)  # --action
BOTTOM = (0x00, 0x4F, 0xA8)
SS = 4  # 每边超采样倍数（抗锯齿）


def n_polys(cx, cy, h):
    """“N” 的三笔：左竖、右竖、斜笔（单位是像素，中心 (cx, cy)，字高 h）。"""
    w = h * 0.78
    t = h * 0.19  # 笔画粗细
    x0, x1 = cx - w / 2, cx + w / 2
    y0, y1 = cy - h / 2, cy + h / 2
    left = [(x0, y0), (x0 + t, y0), (x0 + t, y1), (x0, y1)]
    right = [(x1 - t, y0), (x1, y0), (x1, y1), (x1 - t, y1)]
    diag = [(x0, y0), (x0 + t * 1.15, y0), (x1, y1), (x1 - t * 1.15, y1)]
    return [left, right, diag]


def inside(poly, x, y):
    hit = False
    n = len(poly)
    for i in range(n):
        (ax, ay), (bx, by) = poly[i], poly[(i + 1) % n]
        if (ay > y) != (by > y) and x < (bx - ax) * (y - ay) / (by - ay) + ax:
            hit = not hit
    return hit


def in_rounded(x, y, size, r):
    if r <= 0:
        return 0 <= x < size and 0 <= y < size
    cx = min(max(x, r), size - r)
    cy = min(max(y, r), size - r)
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r


def render(size, radius_frac, glyph_frac):
    r = size * radius_frac
    polys = n_polys(size / 2, size / 2, size * glyph_frac)
    rows = []
    for py in range(size):
        row = bytearray([0])
        for px in range(size):
            bg = fg = 0
            for sy in range(SS):
                for sx in range(SS):
                    x = px + (sx + 0.5) / SS
                    y = py + (sy + 0.5) / SS
                    if in_rounded(x, y, size, r):
                        bg += 1
                        if any(inside(p, x, y) for p in polys):
                            fg += 1
            total = SS * SS
            k = py / max(1, size - 1)
            base = [round(TOP[i] * (1 - k) + BOTTOM[i] * k) for i in range(3)]
            if bg == 0:
                row += bytes(4)
                continue
            a = fg / bg
            rgb = [round(base[i] * (1 - a) + 255 * a) for i in range(3)]
            row += bytes(rgb + [round(255 * bg / total)])
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def main():
    out = Path(__file__).resolve().parent.parent / "web" / "icons"
    out.mkdir(parents=True, exist_ok=True)
    jobs = {
        "icon-192.png": (192, 0.22, 0.46),
        "icon-512.png": (512, 0.22, 0.46),
        # maskable：全出血（不透明方块），字在中间 40% 的安全区内。
        "maskable-512.png": (512, 0.0, 0.36),
        # iOS 自己加圆角：给不透明方块。
        "apple-touch-icon.png": (180, 0.0, 0.46),
    }
    for name, (size, radius, glyph) in jobs.items():
        (out / name).write_bytes(render(size, radius, glyph))
        print(f"{out / name}")


if __name__ == "__main__":
    main()
