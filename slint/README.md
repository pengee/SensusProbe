# slint-ui: the UI rebuilt on Slint

This branch prototypes SensusProbe's screens in Rust + Slint on
[sensus-slint](https://github.com/AYastrebov/sensus-slint) / sensus-kit (pinned as
`kit/`), with the goal of replacing the hand-painted UI in `../src` if it proves out.
Nothing here touches the shipped app: `master` keeps building the current tool with
`CMakeLists.txt` + `tools/build_vbf.py`, and the store PackageID 0x82 stays with it.

- `apps/sensusprobe-ui/` — the prototype app (PackageID 0x86 during the prototype, so
  both can sit side by side on a unit). Mock engine first; porting the capture engine
  to this toolchain is a later, separate decision.
- `kit`, `sim`, `tools`, `OpenIHU` — the sensus-kit submodule and the symlinks its
  Makefile convention expects. Builds run in CI only (`.github/workflows/probe.yml`);
  the toolchain is Linux + clang/rust nightly, nothing here builds with MSVC.
- The app is GPL-3.0 (Slint's licence); the files marked `SPDX-License-Identifier: MIT`
  (the host) are also under MIT. `master` stays MIT until and unless this branch is
  promoted.
