#!/usr/bin/env python3
"""A picture of every screen, for human review: CI uploads them every push.

  shots.py package-folder/ output-folder/

Each moment is its own simulator run, waited for with `expect` (never a
wall-clock guess): the tile glance, the picker, the capture screen around 40 %
of the session, and the done screen. Text lines of every `look` are printed so
the CI job summary shows the screens without opening the PNGs.
"""
import sys
import shutil
from pathlib import Path

APP, out = Path(__file__).resolve().parents[1], Path(sys.argv[2])
sys.path.insert(0, str(APP.parents[1] / 'sim'))
import ihu_look  # noqa: E402

# mock timeline (src/engine.rs): scan 1.2 s, harvest 1.0 s, report 0.5 s, capture 8 s.
# 40 % of the session lands ~3.2 s into the capture leg; 'session 4' matches 40..49 %.
MOMENTS = {
    'tile': ['tile', 'look tile'],
    'picker': ['full', 'expect NOR DRF1 full device 12MiB', 'look picker'],
    'capture': ['full', 'expect NOR DRF1 full device 12MiB', 'tap START', 'wait 4', 'expect capturing', 'expect session 4', 'look capture'],
    'done': ['full', 'expect NOR DRF1 full device 12MiB', 'tap START', 'wait 4', 'expect capturing', 'wait 6', 'expect Capture OK', 'look done'],
}

shutil.rmtree(out, ignore_errors=True)
bad = []
for name, steps in MOMENTS.items():
    d = out / name
    (d / 'root/HDD3/Qt/0x00000086/data').mkdir(parents=True)
    (d / 'root/HDD3/homebrew/logs/SensusprobeUi').mkdir(parents=True)
    log, code = ihu_look.run(APP, steps, d)
    (d / 'log.txt').write_text(log)
    png = d / f'{name}.png'
    if code or not png.exists():
        bad.append(f'{name}: no picture (exit {code})')
        print(f'--- {name} log tail ---\n' + '\n'.join(log.splitlines()[-12:]))
    for m in ihu_look.mistakes(png, APP) if png.exists() else []:
        bad.append(f'{name}: {m}')
    print(f'{name}: {(d / (name + ".json")).exists() and "ok" or "?"} -> {png.name}')
for line in (out / 'picker' / 'log.txt').read_text().splitlines() if (out / 'picker' / 'log.txt').exists() else []:
    if line.startswith('[see]'):
        print(line)
print('shots:', 'clean' if not bad else 'PROBLEMS ' + ' ; '.join(bad))
sys.exit(int(bool(bad)))
