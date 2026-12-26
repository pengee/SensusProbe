"""Import one artwork PNG into the four SensusProbe icon slots, correctly.

Slot sizes are FIXED by the OEM manifest (vbf-usb-pack FORMAT.md 4.5, and the
working third-party apps use exactly these): icon.png 84x84 (launch pane),
otaicon.png 84x84 (OTA screen), miniicon.png 80x80 (minimized), tile.png
176x176 (maximized tile). PNG BYTE size is not checked by anything - pixel
dimensions and PNG shape are. The IHU decoder is old: baseline (non-interlaced)
8-bit RGB/RGBA/palette only. A wrong-pixel-size file is what makes the HMI
render garbage ("pointing several slots at one image makes the wrong-sized
icons appear" - FORMAT.md).

Discord "56x56" note: 56x56 is NOT a slot size; it is the natural GLYPH size
inside the 84px slot (84 * 2/3 - the same visual margin community apps bake
in). This tool fits your art centered into each slot at a glyph fraction, so
a 56px glyph looks right on every surface and you never fight the slots.

Usage:
    python tools/import_icons.py <art.png> [--out pkg] [--glyph 0.667]
                                 [--tile-glyph 0.86]

Art guidance: square-ish source >= 176px is best (downscale is clean, upscale
is nearest-neighbor + warning); transparency fine; interlaced/16-bit rejected
with a clear message (flatten via any viewer's export first).

Pure stdlib (zlib/struct): decodes 8-bit gray/RGB/palette/RGBA PNGs, filters
0-4, tRNS; resamples alpha-weighted box; writes colortype-6 baseline PNGs
identical in shape to make_icons.py output.
"""
import argparse
import pathlib
import struct
import sys
import zlib

SLOTS = [("icon.png", 84), ("otaicon.png", 84),
         ("miniicon.png", 80), ("tile.png", 176)]


def die(msg):
    sys.exit("import_icons: " + msg)


# --------------------------------------------------------------- PNG decode
def png_decode(data):
    """-> (width, height, rows) rows = list of list of (r,g,b,a)."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        die("not a PNG (no signature)")
    pos = 8
    idat = b""
    w = h = bd = ct = inter = None
    plte = None
    trns = None
    while pos + 8 <= len(data):
        ln, tag = struct.unpack(">I4s", data[pos:pos + 8])
        body = data[pos + 8:pos + 8 + ln]
        crc = struct.unpack(">I", data[pos + 8 + ln:pos + 12 + ln])[0]
        if zlib.crc32(tag + body) & 0xFFFFFFFF != crc:
            die("CRC mismatch in %r chunk (corrupt file)" % tag)
        pos += 12 + ln
        if tag == b"IHDR":
            w, h, bd, ct, cm, fl, inter = struct.unpack(">IIBBBBB", body)
        elif tag == b"PLTE":
            plte = body
        elif tag == b"tRNS":
            trns = body
        elif tag == b"IDAT":
            idat += body
        elif tag == b"IEND":
            break
    if w is None:
        die("no IHDR")
    if inter:
        die("interlaced PNG not supported by the IHU - re-export as "
            "baseline/non-interlaced")
    if bd != 8:
        die("bit depth %d not supported (need 8) - re-export as 24/32-bit "
            "PNG" % bd)
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(ct)
    if channels is None:
        die("color type %d unknown" % ct)
    stride = w * channels
    try:
        raw = zlib.decompress(idat)
    except zlib.error as e:
        die("IDAT inflate failed: %s" % e)
    prev = bytearray(stride)
    rows_px = []
    i = 0
    for _ in range(h):
        ft = raw[i]; i += 1
        line = bytearray(raw[i:i + stride]); i += stride
        if len(line) != stride:
            die("truncated image data")
        if ft == 1:
            for x in range(channels, stride):
                line[x] = (line[x] + line[x - channels]) & 0xFF
        elif ft == 2:
            for x in range(stride):
                line[x] = (line[x] + prev[x]) & 0xFF
        elif ft == 3:
            for x in range(stride):
                a = line[x - channels] if x >= channels else 0
                line[x] = (line[x] + ((a + prev[x]) >> 1)) & 0xFF
        elif ft == 4:
            for x in range(stride):
                a = line[x - channels] if x >= channels else 0
                b = prev[x]
                c = prev[x - channels] if x >= channels else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                line[x] = (line[x] + pr) & 0xFF
        elif ft != 0:
            die("unknown filter %d" % ft)
        prev = line
        px = []
        for x in range(w):
            o = x * channels
            if ct == 6:
                px.append((line[o], line[o + 1], line[o + 2], line[o + 3]))
            elif ct == 2:
                a = 255
                if trns and len(trns) >= 6:
                    tr, tg, tb = struct.unpack(">HHH", trns[:6])
                    if (line[o], line[o + 1], line[o + 2]) == (tr, tg, tb):
                        a = 0
                px.append((line[o], line[o + 1], line[o + 2], a))
            elif ct == 0:
                g = line[o]
                a = 255
                if trns and len(trns) >= 2 and g == struct.unpack(">H", trns[:2])[0]:
                    a = 0
                px.append((g, g, g, a))
            elif ct == 4:
                g, al = line[o], line[o + 1]
                px.append((g, g, g, al))
            else:  # palette
                idx = line[o]
                if not plte or idx * 3 + 2 >= len(plte):
                    die("palette index out of range")
                r, g, b = plte[idx * 3], plte[idx * 3 + 1], plte[idx * 3 + 2]
                a = 255
                if trns and idx < len(trns):
                    a = trns[idx]
                px.append((r, g, b, a))
        rows_px.append(px)
    return w, h, rows_px


# --------------------------------------------------------------- resampling
def box_resample(rows, sw, sh, dw, dh):
    """alpha-weighted box (good for icon downscale; nearest-ish for upscale)"""
    out = []
    sx0, sy0 = sw / dw, sh / dh
    for y in range(dh):
        row = []
        y0, y1 = int(y * sy0), max(int(y * sy0) + 1, int((y + 1) * sy0))
        y1 = min(y1, sh)
        for x in range(dw):
            x0, x1 = int(x * sx0), max(int(x * sx0) + 1, int((x + 1) * sx0))
            x1 = min(x1, sw)
            ra = ga = ba = sa = 0.0
            for sy in range(y0, y1):
                rrow = rows[sy]
                for sx in range(x0, x1):
                    r, g, b, a = rrow[sx]
                    ra += r * a; ga += g * a; ba += b * a; sa += a
            if sa > 0:
                row.append((int(ra / sa), int(ga / sa), int(ba / sa),
                            min(255, int(sa / ((y1 - y0) * (x1 - x0))))))
            else:
                row.append((0, 0, 0, 0))
        out.append(row)
    return out


# ----------------------------------------------------------------- encoder
def png_bytes(width, height, rgba_rows):
    raw = b"".join(b"\x00" + b"".join(struct.pack("4B", *px) for px in row)
                   for row in rgba_rows)

    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def compose(slots, src_rows, sw, sh, glyph_frac, tile_frac):
    made = []
    for name, size in slots:
        frac = tile_frac if size >= 176 else glyph_frac
        glyph = max(8, int(size * frac + 0.5))
        margin = (size - glyph) // 2
        canvas = [[(0, 0, 0, 0)] * size for _ in range(size)]
        res = box_resample(src_rows, sw, sh, glyph, glyph)
        for y in range(glyph):
            for x in range(glyph):
                canvas[y + margin][x + margin] = res[y][x]
        made.append((name, png_bytes(size, size, canvas), glyph))
    return made


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("art", help="source PNG (square-ish; >=176px ideal)")
    ap.add_argument("--out", default=str(pathlib.Path(__file__).resolve().parent.parent / "pkg"))
    ap.add_argument("--glyph", type=float, default=0.667,
                    help="glyph fraction of 84/80 slots (default 0.667: a "
                         "56px glyph inside 84 - the community margin)")
    ap.add_argument("--tile-glyph", type=float, default=0.86,
                    help="glyph fraction of the 176 tile slot")
    a = ap.parse_args()

    data = pathlib.Path(a.art).read_bytes()
    sw, sh, rows = png_decode(data)
    if sw != sh:
        print("note: source %dx%d not square - fit to square canvas" % (sw, sh))
    if max(sw, sh) < 176:
        print("warning: source only %dx%d - the 176 tile is upscaled "
              "(nearest); artwork above 56px will look soft" % (sw, sh))
    out = pathlib.Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for name, blob, glyph in compose(SLOTS, rows, sw, sh, a.glyph, a.tile_glyph):
        (out / name).write_bytes(blob)
        print("wrote %s (%dB, glyph %dpx)" % (out / name, len(blob), glyph))
    print("next: repack (python tools\\build_vbf.py <VER>), validate, update "
          "the VERSIONS row sha, then uninstall tile -> flash")


if __name__ == "__main__":
    main()
