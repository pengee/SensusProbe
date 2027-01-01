#!/usr/bin/env python3
"""Uses the built package in the simulator, several scenes at a time.

  run.py package-folder/ output-folder/

Every `look` in a scene is also checked for mistakes in the screen (sim/ihu_look.py has the steps and the checks).
This shows that the program works against stand-ins for Qt and the HMI. It does not show that a car accepts it."""
import json
import re
import shutil
import struct
import sys
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

APP, out = Path(__file__).resolve().parents[1], Path(sys.argv[2])
sys.path.insert(0, str(APP.parents[1] / 'sim'))
import ihu_look  # noqa: E402
import ihu_logs  # noqa: E402
import ihu_loop  # noqa: E402
import ihu_trouble  # noqa: E402

DATA, LOGS = 'root/HDD3/Qt/0x00000086/data', 'root/HDD3/homebrew/logs/SensusprobeUi'


def saved(text, number=1):
    """a file as unit::save writes it"""
    b = text.encode()
    return b'IHU1' + struct.pack('<III', number, len(b), zlib.crc32(struct.pack('<II', number, len(b)) + b)) + b


def kept(d, name):
    """what unit::load would find in the scene's folder after the run"""
    files = [f.read_bytes() for f in (d / DATA).glob(name + '.[ab]')]
    return max(files, key=lambda b: struct.unpack('<I', b[4:8]))[16:].decode() if files else None


# ---- the app's own scenes: one per thing the app does ----
# name -> steps; then optionally: files before the start, what must be saved
# after it, simulator arguments. Mock timeline (engine.rs): scan 1.2 s,
# harvest 1.0 s, report 0.5 s, capture 8.0 s. expect waits up to 3 s itself.
TAIL = 'SWDL tail 1312MiB (subset eMMC)'
READY = 'NOR DRF1 full device 12MiB'   # picker-ready anchor: the first row's label
SCENES = {
    # the picker: all five rows visible (QZ amendment), toggling works both ways
    'picker': (['full', f'expect {READY}', 'look picker',
                f'tap {TAIL}', f'expect-off {TAIL}',
                f'tap {TAIL}', f'expect-on {TAIL}'],),
    # the Forensics row: starts off with its state in the label (SD field note:
    # permanently disabled read as broken - the C offers the export lane always)
    'forensics': (['full', f'expect {READY}', 'expect-off Forensics nothing harvested',
                   'tap Forensics nothing harvested', 'expect-on Forensics nothing harvested'],),
    # the happy path: START -> consent harvest -> report -> capture -> done;
    # the subsumed tail stays unchecked when you come back (mask written back)
    'session': (['full', f'expect {READY}', 'tap START', 'expect harvesting backup keys',
                 'wait 2', 'expect capturing', 'wait 7', 'expect Capture OK',
                 'expect mock session, nothing written', 'look done',
                 'tap New run', f'expect {READY}', f'expect-off {TAIL}'],),
    # CANCEL is honoured at the next file boundary, never mid-file (cap32 rule).
    # The 'cancelling' notice is a transient under mock compression (boundaries
    # are ~150 ms apart, not the real ~20 s) - the Cancelled outcome proves the
    # boundary honour; the notice wording itself is engine + golden territory.
    'cancel': (['full', f'expect {READY}', 'tap START', 'wait 3', 'tap CANCEL',
                'expect Cancelled at file boundary', 'look cancelled'],),
    # single task (user bar contract 2026-12-31): NOR alone - session and task
    # bars walk together; the single-roster path must still close cleanly
    'single': (['full', f'expect {READY}',
                'tap eMMC DSK0 6560MiB->emmc-000..25', f'tap {TAIL}', 'tap Backup keys (walks @START)',
                'expect-off eMMC DSK0 6560MiB->emmc-000..25',
                'tap START', 'wait 2', 'expect capturing', 'wait 9', 'expect Capture OK'],),
    # forensics is a REAL task since SG (SF field question "did forensics
    # happen?"): NOR + forensics walks the export pass last, the done line
    # names it, and the row carries the state after - a checked row that
    # produced no trace read as broken work
    'dual': (['full', f'expect {READY}',
              'tap eMMC DSK0 6560MiB->emmc-000..25', f'tap {TAIL}', 'tap Backup keys (walks @START)',
              'tap Forensics nothing harvested', 'expect-on Forensics nothing harvested',
              'tap START', 'wait 2', 'expect capturing', 'wait 9', 'expect Capture OK',
              'expect exported',
              'tap New run', 'expect-on Forensics exported 2 files'],),
    # NOR + SWDL, eMMC off (the SH field selection): the tail lane writes
    # swdl-tail.bin beside nor-full.bin - before SH the part loop ignored the
    # eMMC row, so this exact run walked 26 phantom parts and said "27 files"
    'nortail': (['full', f'expect {READY}',
                 'tap eMMC DSK0 6560MiB->emmc-000..25', 'tap Backup keys (walks @START)',
                 'expect-off eMMC DSK0 6560MiB->emmc-000..25',
                 'tap START', 'wait 2', 'expect capturing', 'wait 9',
                 'expect Capture OK', 'expect (2 files + capture.txt'],),
    # nothing selected: START keeps the picker (the START band is still there)
    'nothing': (['full', f'expect {READY}',
                 'tap NOR DRF1 full device 12MiB', 'tap eMMC DSK0 6560MiB->emmc-000..25',
                 f'tap {TAIL}', 'tap Backup keys (walks @START)', 'expect-off NOR DRF1 full device 12MiB',
                 'tap START', 'expect START'],),
    # the open tile: the app asks for full by itself (no Open step since SC) -
    # reaching the picker's START proves the auto-open, whatever the look caught
    'tile': (['tile', 'look tile', 'expect START'],),
}


# ---- what holds for every app; no need to change it ----
def scene(name, args=(), want=()):
    steps, files, after, args = (SCENES[name] + ({}, {}, ())[len(SCENES[name]) - 1:]) if name in SCENES else (UNIT[name][0], {}, {}, args)
    d = out / name
    (d / DATA).mkdir(parents=True)
    (d / LOGS).mkdir(parents=True)
    (d / LOGS / 'view.log').write_text('the run before')
    (d / 'root/UH1').mkdir()                                       # a USB stick
    # the real engine is the default now; these scenes are the mock era's
    # look-tests and replay its fixture, so they force mock the way a field
    # engineer would: a word in SensusprobeUi-engine.txt on the stick
    (d / 'root/UH1' / 'SensusprobeUi-engine.txt').write_text('mock')
    for f, b in files.items(): (d / DATA / f).write_bytes(b)
    log, code = ihu_look.run(APP, steps, d, args=args)
    (d / 'log.txt').write_text(log)
    bad = [ln for ln in log.splitlines() if re.search('PROBLEM|ERROR|NOT |panick|Traceback', ln)] + [f'exit code {code}'] * bool(code)
    bad += [f'no {t!r} in the log' for t in want if t not in log]
    bad += [f'{f.stem}: {m}' for f in sorted(d.glob('*.json')) for m in ihu_look.mistakes(f, APP)]
    bad += [f'saved {k} is {kept(d, k)!r}, not {v!r}' for k, v in after.items() if kept(d, k) != v]
    bad += [f'{f} is not on the USB stick' for f in ('SensusprobeUi.log', 'SensusprobeUi-before.log') if 'disk' not in args and not (d / 'root/UH1' / f).exists()]
    if name == 'idle' and (fps := [1000 * int(m[1]) / int(m[2]) for m in re.finditer(r'(\d+) frames in (\d+) ms', log)][1:]) and max(fps) > 5:
        bad.append(f'nothing changes on the tile, yet it draws {max(fps):.0f} times a second')
    return bad


# name -> steps, arguments for the simulator, texts that must be in the log
UNIT = {
    'idle': (['tile', 'wait 10.5'], (), ()),
    'a15': (['tile', 'wait 1', 'full', 'hide'], ('--cpu', 'a15'), ('hidden',)),                       # the processor of the IHU 3.2
    'no-hmi': (['wait 2'], ('--without', 'iviextension.dll'), ('IVIExtension.dll: error', 'state 4', 'first frame')),
}

def band_lock():
    """The successor of the shipped host_test.c band locks: START on the picker
    and CANCEL while running must render inside the digitizer-proven device
    window (sp.h RA amendment: the bottom edge under-reports; field band is
    770..876, nothing above y~822 ever missed). Read from the rendered look
    JSON, so it catches Slint scale/placement mistakes, not just the constants."""
    bad = []
    for name, steps, want in (
        ('band-picker', ['full', 'expect NOR DRF1 full device 12MiB', 'look p'], 'START'),
        ('band-run', ['full', 'expect NOR DRF1 full device 12MiB', 'tap START', 'wait 2', 'look r'], 'CANCEL'),
    ):
        d = out / name
        (d / DATA).mkdir(parents=True)
        (d / LOGS).mkdir(parents=True)
        (d / 'root/UH1').mkdir(parents=True)                               # mock era look-test, like scene()
        (d / 'root/UH1' / 'SensusprobeUi-engine.txt').write_text('mock')
        log, code = ihu_look.run(APP, steps, d)
        js = d / (steps[-1][5:] + '.json')
        if code or not js.exists():
            bad.append(f'{name}: the simulator produced no look (exit {code})')
            continue
        s = json.loads(js.read_text(encoding='utf-8'))
        _, py, _, _ = s['place']
        hits = [t for t in s['things'] if t['kind'] == 'button' and t['name'] == want]
        if not hits:
            bad.append(f'{name}: no {want} button on screen')
            continue
        x, y, w, h = hits[0]['at']
        top, bot = py + y, py + y + h
        # field law (sp.h RA): top must stay at or under the 822 success line,
        # the bottom edge must not enter the under-reporting zone past ~876,
        # and nothing belongs in the shell-crop header band (0..144).
        if not (144 < top <= 822 and bot <= 876):
            bad.append(f'{name}: {want} at device y {top}..{bot} outside the proven window (top<=822, bottom<=876)')
        if h < 60:
            bad.append(f'{name}: {want} is only {h} px tall (glove floor is 60)')
    return bad


shutil.rmtree(out, ignore_errors=True)
with ThreadPoolExecutor(5) as pool:
    loop = pool.submit(ihu_loop.check, APP / 'build/pkg', out / 'loop')      # starts that fail right after the unit's own
    results = dict(zip((*SCENES, *UNIT), pool.map(lambda n: scene(n, *UNIT.get(n, ((),))[1:]), (*SCENES, *UNIT))))
    results['loop'] = loop.result()
    results['trouble'] = ihu_trouble.check(APP / 'build/pkg', out / 'trouble')        # no memory, no disk and the like
    results['logs'] = ihu_logs.check(APP / 'build/pkg', out / 'logs')                 # where they are, and how many
results['model'] = ihu_look.rust(APP / 'tests/unit.rs', out / 'unit-test')            # src/model.rs on a PC: the locks ported from the app's host_test.c
results['band'] = band_lock()                                        # START/CANCEL inside the digitizer-proven window
for name, bad in results.items():
    print('PASS' if not bad else 'FAIL', name, *bad, sep='  ')
sys.exit(int(any(results.values())))
