# Star Wars: X-Wing Alliance — Static Recompilation

Static recompilation of **Star Wars: X-Wing Alliance** (Totally Games /
LucasArts, 1999) from the Steam edition's executable, v2.02, to native C: a
32-bit Windows program running the game's own code, recompiled, with no
emulator. It runs on the host and remaster of the
[X-Wing vs TIE Fighter recomp](https://github.com/sp00nznet/xvt-recomp),
itself from the [X-Wing](https://github.com/sp00nznet/xwing-recomp) and
[TIE Fighter](https://github.com/sp00nznet/tiefighter-recomp) recomps; XWA
does not have the remaster's options yet.

Built on the [pcrecomp](https://github.com/sp00nznet/pcrecomp) toolchain: the
game's x86 code is lifted to C by pcrecomp and runs on its `native32` runtime,
following its house style.

![Campaign mission 1 in flight: the YT-1300 cockpit and HUD, drawn by the recompiled game](docs/screenshots/flight.png)

## The X-Wing Alliance Upgrade build

A second build, `xwaurecomp.exe`, runs the community
[X-Wing Alliance Upgrade](https://www.xwaupgrade.com/) (XWAU) 2025 on the
recomp: its hook DLLs, its Direct3D 11 renderer, its HD art and ship models.
It gets through pilot creation, the HD family room and the briefing into
flight: mission 1 launches and flies with XWAU's cockpit, HUD and models.
None of XWAU is in this repository; you download it from its authors. How it
works and how to set it up: [docs/xwau.md](docs/xwau.md).

![XWAU in flight: the YT-1300 cockpit and XWAU's HUD](docs/screenshots/xwau-flight.png)

## Getting Started

You need **your own copy**: the Steam edition of *Star Wars: X-Wing
Alliance* (v2.02), the folder `Star Wars X-Wing Alliance`. Nothing from the
game is in this repository or downloaded for you; everything is built on your
machine from your copy.

### The installer (easiest)

1. Download `XWA-Recomp-Installer-windows-x64.exe`: from the
   [releases](https://github.com/sp00nznet/xwa/releases) once there is one, until then from the newest run
   of the [installer workflow](https://github.com/sp00nznet/xwa/actions/workflows/installer.yml) (signed
   in to GitHub, under **Artifacts**).
2. Open it. It finds your game in Steam, or you point it at the folder.
3. Press **Build my recomp**, and when it's done, **Play**.

The first build takes about an hour and leaves about 2 GB: 79 minutes on a
clean Windows VM with 8 threads, which includes installing what it needs
(Python, and Visual Studio's Build Tools, about 3 GB more; Windows asks for
permission once). The installer isn't signed yet: SmartScreen asks first
(**More info**, then **Run anyway**).

### The setup script

1. Download this repository (the green **Code** button, then **Download ZIP**)
   and unzip it somewhere with 3 GB free.
2. Double-click **`Setup.cmd`**.
3. Play with `X-Wing Alliance (recomp)` in that folder.

The script asks before installing anything, finds the game in Steam
(`Setup.cmd -GameDir <folder>` names it; `-Yes` answers yes to everything),
copies it into `game\`, removes the SteamStub DRM from your copy, catalogs, lifts and builds it,
and makes the shortcut. A rerun skips finished steps; if it stops, it says why
in one sentence, and the details are in `setup.log`.

### Step by step

You need:

- Visual Studio 2022 (any edition, or the Build Tools) with the C++ x86 tools;
  CMake and Ninja come with them;
- Python 3.10 or later with `pefile`, `capstone` and `cryptography`
  (`py -3 -m pip install pefile capstone cryptography`);
- [pcrecomp](https://github.com/sp00nznet/pcrecomp), cloned beside this
  folder (`..\pcrecomp`).

1. Copy the Steam folder `Star Wars X-Wing Alliance` into `game/`.
2. Remove the SteamStub DRM with pcrecomp's `steamstub.py`, which decrypts the
   code with the key the stub carries (statically: nothing is run):
   ```
   mkdir work
   py -3 ..\pcrecomp\tools\drm\steamstub.py game\xwingalliance.exe work\xwa.exe
   ```
   It prints:
   ```
   SteamStub 3.x (signature 0xC0DEC0DE): app 361670, header 0x00B11220
     .text 0x00401000+0x1A7C00 decrypted (AES-256-CBC); OEP 0x0059CD60
   wrote work\xwa.exe
   ```
3. Catalog and lift it (expected: `errors 0`):
   ```
   py -3 ..\pcrecomp\tools\disasm\disasm32.py work\xwa.exe -o work\functions.json
   py -3 run_lift.py --all
   ```
4. Build: `build.cmd`.
5. Run: `build\xwarecomp.exe --run`

Usual trip-ups: `py` is the Python launcher; if only `python` answers, use
that. The Microsoft Store's `python` alias opens the Store instead of running
Python (turn it off in Settings, Apps, Advanced app settings, App execution
aliases). A new install changes PATH only in a new window.

### Key scripts

`--keys` drives the game from a script: keys, clicks, the stick, waits, and an
autopilot that steers at a target. `tools/mission1.keys` flies campaign
mission 1 (Aeron's Lesson) from the intro to victory:

    build\xwarecomp.exe --run --keys "<contents of mission1.keys>"

The steps are listed in [tools/README.md](tools/README.md).

### The X-Wing Alliance Upgrade build

It needs the plain build working first and a separate copy of the game to
install XWAU onto; the steps (baking the hooks, the lift against pcrecomp's
`main`, the build) are in [docs/xwau.md](docs/xwau.md).

## Status

**No release yet, in progress.** The game lifts clean, boots, plays the intro
movies, and goes through the concourse, mission overview and briefing into
flight. Campaign mission 1 plays to victory under a test script, and two
machines fly a LAN skirmish together.

| Stage | State |
|---|---|
| Version recompiled | the Steam edition, v2.02 (`xwingalliance.exe`, SteamStub removed by pcrecomp's `steamstub.py`) |
| Lift | 10,108 functions, 0 errors; pcrecomp `disasm32` catalog |
| Intro movies, concourse, mission overview, briefing | work |
| Flight | campaign mission 1 flies in 3D at 800x600, 32-bit, with the full cockpit and HUD |
| Sound | effects and voice; music plays when it is on in the game's sound options |
| Campaign mission 1 | plays to victory under a test script (`tools/mission1.keys`) with the host's autopilot |
| Multiplayer | the host's own DirectPlay (TCP 47700; XWA makes DirectPlay through COM, which the host answers): two machines host and join a TCP/IP skirmish and fly it together (netlab `scenarios/xwa/lan.sh`) |
| Remaster options | not yet |
| X-Wing Alliance Upgrade build (`xwaurecomp.exe`) | pilot creation, the HD family room and the briefing work; mission 1 launches and flies with XWAU's cockpit, HUD and models ([docs/xwau.md](docs/xwau.md)) |

A first run starts with "3D Hardware" on. The original starts with it off. If
you turn it off in Video Options, missions fly, but the HUD text and some
cockpit panels are drawn striped.

[ROADMAP.md](ROADMAP.md) lists what comes next.

## Screenshots

Recorded from the recompiled game:

| | |
|---|---|
| ![Intro](docs/screenshots/intro.png) | ![Main menu](docs/screenshots/menu.png) |
| ![Multiplayer, host](docs/screenshots/mp-host.png) | ![Multiplayer, joiner](docs/screenshots/mp-joiner.png) |

The X-Wing Alliance Upgrade build:

| | |
|---|---|
| ![XWAU family room](docs/screenshots/xwau-familyroom.png) | ![Briefing, with XWAU's YT-1300](docs/screenshots/xwau-briefing.png) |
| ![Flight: XWAU's cargo canisters and station](docs/screenshots/xwau-cargo.png) | |

## Documentation

- [docs/xwau.md](docs/xwau.md): the X-Wing Alliance Upgrade build: how XWAU's hooks run on recompiled code, setting it up, debug switches
- [tools/README.md](tools/README.md): the key scripts, the mission 1 script and the autopilot
- [ROADMAP.md](ROADMAP.md), [CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md)

## License

MIT for this repository's own code ([LICENSE](LICENSE)). Star Wars: X-Wing
Alliance is © Lucasfilm / LucasArts / Totally Games; none of its files, and
nothing generated from them, is in this repository ([NOTICE](NOTICE)). The
X-Wing Alliance Upgrade, its hooks and its renderer belong to the XWAU team
and Jérémy Ansel; the XWAU build loads them from your install and does not
include them.
