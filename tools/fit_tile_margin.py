"""Re-fit an existing pkg/tile.png to a store-compliant clear margin.

The SPAppstore check-conflicts demands >= 8% transparent on every side
(15 of 176; import_icons.py's default --tile-glyph 0.86 gave 12 and FAILED).
The original artwork file was never committed, so this tool treats the
composited tile itself as the art: it crops the transparent border off,
then re-centers the content at a smaller glyph fraction - pure stdlib,
reusing import_icons' decoder/resampler/encoder.

    python tools/fit_tile_margin.py            # 176 slot, glyph 0.82 (16 px clear)
    python tools/fit_tile_margin.py --frac 0.80
"""
import argparse
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import import_icons as icons  # noqa: E402  (guarded __main__)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tile", nargs="?", default="pkg/tile.png")
    ap.add_argument("--frac", type=float, default=0.82,
                    help="glyph fraction of the canvas (0.82 -> 144 glyph, 16 clear)")
    a = ap.parse_args()

    path = pathlib.Path(a.tile)
    sw, sh, rows = icons.png_decode(path.read_bytes())
    if sw != sh:
        sys.exit("tile is %dx%d - not square" % (sw, sh))

    # crop to the alpha bounding box (content, including its rounded field)
    FAINT = 8
    x0, y0, x1, y1 = sw, sh, -1, -1
    for y in range(sh):
        for x in range(sw):
            if rows[y][x][3] > FAINT:
                if x < x0: x0 = x
                if x > x1: x1 = x
                if y < y0: y0 = y
                if y > y1: y1 = y
    if x1 < 0:
        sys.exit("tile is fully transparent")
    art = [r[x0:x1 + 1] for r in rows[y0:y1 + 1]]
    aw, ah = x1 - x0 + 1, y1 - y0 + 1

    made = icons.compose([("tile.png", sw)], art, aw, ah, a.frac, a.frac)
    name, data, glyph = made[0]
    path.write_bytes(data)
    clear = (sw - glyph) // 2
    need = -int(-0.08 * sw // 1)
    print("%s: content %dx%d -> glyph %d, clear %d px (store needs %d+) -> %s"
          % (name, aw, ah, glyph, clear, need,
             "OK" if clear >= need else "STILL TOO SMALL"))
    if clear < need:
        sys.exit(1)


if __name__ == "__main__":
    main()
