"""Generate the four SensusProbe icon slots as plain PNGs (no PIL needed).
Slot sizes per vbf-usb-pack FORMAT.md: icon 84x84, otaicon 84x84, miniicon 80x80,
tile 176x176. Simple design: dark navy rounded-ish field + magnifier motif
built from filled rects/circles in pure python."""
import struct
import zlib
import pathlib


def png_bytes(width: int, height: int, rgba_rows) -> bytes:
    """rgba_rows: list of rows, each row a list of (r,g,b,a) tuples."""
    raw = b"".join(
        b"\x00" + b"".join(struct.pack("4B", *px) for px in row) for row in rgba_rows
    )

    def chunk(tag: bytes, data: bytes) -> bytes:
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def make_icon(size: int) -> bytes:
    mid = (31, 58, 84, 255)       # lighter navy field
    fg = (231, 237, 245, 255)     # near-white
    ac = (96, 165, 250, 255)      # blue accent
    # the canvas starts FULLY TRANSPARENT - the store checker measures the
    # alpha, not the color: an opaque background is "0 clear" and fails.
    rows = [[(0, 0, 0, 0)] * size for _ in range(size)]
    # store rule (SPAppstore check-conflicts): >=8% clear on every side -
    # it demanded 15 of 176, and size//14 gave 12 -> FAILED on tile.png.
    # 10% of canvas: 176->18, 84->8, 80->8.
    pad = max(1, round(size * 0.10))

    def inside(x, y):
        return pad <= x < size - pad and pad <= y < size - pad

    # rounded field
    r = size // 7
    cx, cy = (size - 1) / 2, (size - 1) / 2
    for y in range(size):
        for x in range(size):
            if inside(x, y):
                dx = min(abs(x - pad), abs(x - (size - 1 - pad)))
                dy = min(abs(y - pad), abs(y - (size - 1 - pad)))
                if dx >= r or dy >= r or (r - dx) ** 2 + (r - dy) ** 2 <= r * r:
                    rows[y][x] = mid
    # magnifier: ring at (0.40,0.40)*size radius 0.22, handle to bottom-right
    mcx, mcy = 0.42 * size, 0.40 * size
    rr = 0.21 * size
    th = max(2, size // 22)
    for y in range(size):
        for x in range(size):
            if not inside(x, y):
                continue
            d2 = (x - mcx) ** 2 + (y - mcy) ** 2
            if (rr - th) ** 2 <= d2 <= (rr + th) ** 2:
                rows[y][x] = fg
    # handle
    hx0, hy0 = mcx + rr * 0.62, mcy + rr * 0.62
    for t in range(int(0.30 * size)):
        hx, hy = hx0 + t, hy0 + t
        for oy in range(th):
            for ox in range(th):
                x, y = int(hx) + ox, int(hy) + oy
                if inside(x, y):
                    rows[y][x] = ac
    return png_bytes(size, size, rows)


out = pathlib.Path(__file__).resolve().parent.parent / "pkg"
out.mkdir(parents=True, exist_ok=True)
for name, size in [("icon.png", 84), ("otaicon.png", 84), ("miniicon.png", 80), ("tile.png", 176)]:
    (out / name).write_bytes(make_icon(size))
    print(f"wrote pkg/{name} ({size}x{size})")
