# Contributing

Issues and pull requests are welcome.

## The one rule

**Nothing from the game goes in the repository.** No game files, no unwrapped
or baked executables (`work/xwa.exe`, `work/xwau.exe`), no lifted C
(`src/recomp/gen*/`), no catalogs (`work/`), no disassembly listings, nothing
generated from `xwingalliance.exe`. The same goes for the X-Wing Alliance
Upgrade: its files, hooks and renderer stay with their authors. The tool
ships; its output is made on each person's machine from their own copy.
`.gitignore` covers the usual paths; check `git status` before you commit
anyway. Screenshots of the game running are fine.

## Where your code comes from

Write it yourself, from the game's own behavior, Microsoft's documentation and
pcrecomp. Don't bring in code from GPL or LGPL projects (Wine, ReactOS,
DOSBox, ScummVM) or from wrappers such as dgVoodoo or nGlide, and don't write
code with them open. Permissively licensed code is fine with its notice kept:
add a row to [NOTICE](NOTICE) and its license text under `LICENSES/`.

## Before a pull request

1. Build from a clean lift: `py -3 run_lift.py --all` (expected: `errors 0`),
   then `build.cmd`.
2. Check it: `tools/mission1.keys` must still fly campaign mission 1 to
   victory (`build\xwarecomp.exe --run --keys "<contents of mission1.keys>"`,
   [tools/README.md](tools/README.md)). A new behavior comes with a key script
   that shows it.
3. A change to the XWAU build is checked the same way from the XWAU game
   folder ([docs/xwau.md](docs/xwau.md), "Using it").

## Where a fix belongs

- A bug in the lifter, the catalog or the `native32` runtime belongs in
  [pcrecomp](https://github.com/sp00nznet/pcrecomp), not here.
- A fix to the game itself is a patch in `run_lift.py` or the host
  (`src/runtime/`), with a comment that says what it fixes and why.
