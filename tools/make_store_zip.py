# make_store_zip.py — build the SPAppstore zip for SensusProbe from the staged
# pkg/ files named in SensusProbe.vbf.json (same file set the VBF carries), so a
# manifest-only change (e.g. ApplicationVersion bump) can ship without a new
# sw_version letter/rebuild. Legacy pkg/ leftovers stay out.
import json, pathlib, sys, zipfile

REPO = pathlib.Path(__file__).resolve().parent.parent
spec = json.loads((REPO / "SensusProbe.vbf.json").read_text())
out = pathlib.Path(sys.argv[1])
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for f in spec["files"]:
        p = REPO / f["path"]
        z.write(p, f["name"])
print(f"wrote {out} ({out.stat().st_size} bytes): {', '.join(f['name'] for f in spec['files'])}")
