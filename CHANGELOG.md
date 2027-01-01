# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[SemVer](https://semver.org/).

## [Unreleased]

### Added
- `Setup.cmd` (`tools/setup.ps1`): from a download to a build in one
  double-click. It checks the tools and asks before installing any, copies the
  game from Steam into `game\`, removes the SteamStub DRM, catalogs, lifts and
  builds, and leaves `X-Wing Alliance (recomp)`. A rerun skips finished steps.
- `launcher/launcher.json` and an installer workflow for recomp-launcher, run
  on pushes to main and on `v*` tags.
- X-Wing Alliance (Steam, v2.02) on the X-Wing vs TIE Fighter recomp's host:
  lifted clean, boots, plays the intro movies, reaches the main menu.
- Flight: 32-bit display modes in the software DirectDraw, Direct3D and GPU
  paths; campaign mission 1 flies in 3D.
- Flight HUD: 32-bit texture formats, 3D at the target's own size (800x600),
  and the in-flight menu shown as 16-bit.
- Sound: `DSOUND.dll#1`, XWA's import of DirectSound by ordinal, goes through
  the DirectSound shim; flight audio confirmed.
- Key scripts: `shift+<key>`, the `[ ] \ . -` keys, `type:TEXT`, and `on:a|b`
  waits; `tools/mission1.keys` flies campaign mission 1.
- An autopilot and conditions for test scripts; mission 1 flown to victory.
- DirectPlay for XWA: `CoCreateInstance` of DirectPlay and DirectPlayLobby
  gets the host's own (CreateCompoundAddress, InitializeConnection, Open,
  EnumSessions), and a joiner on another machine joins the host's skirmish
  lobby. `DirectDrawEnumerateExA` comes from the system ddraw.
- The GPU path reports the first 3D frame, since a slow machine may not reach
  the next frame report.
- The X-Wing Alliance Upgrade build (`xwaurecomp.exe`): XWAU's own hooks and
  renderer run on the recomp, and mission 1 launches and flies.
- `docs/xwau.md`, `NOTICE`, screenshots.

### Changed
- The SteamStub DRM is removed with pcrecomp's `tools/drm/steamstub.py`
  instead of Steamless, so nothing outside the toolkit is needed.
- README in the house order (Getting Started, Status, Screenshots,
  Documentation, License); `CHANGELOG.md`, `ROADMAP.md` and `CONTRIBUTING.md`
  added.

### Fixed
- A first run starts with "3D Hardware" on: with no `config.cfg` in the game
  folder, the host makes one with the two lines the original launcher adds,
  set to 1 instead of 0. An existing `config.cfg` is never touched.
- Launching a mission with "3D Hardware" off no longer crashes. The game draws
  a cockpit panel that ends 5 rows below the screen, which was video memory on
  a real card and is now spare rows in softdd's surfaces.
- Relifted against pcrecomp main 6ab912a (sp00nznet/pcrecomp#398 and later). MSVC had thrown
  away the code for table index 0, so turning "3D Hardware" off in Video
  Options did not reach the renderer, and opening a mission briefing after
  that crashed.
- The game no longer thinks every key is held down on a PC that has been up
  for 25 to 50 days. The options menu closed by itself there.
- XWAU build: XWAU's renderer now draws ships, lasers, HUD text and backdrops
  itself: cockpit lights glow and HUD text is clean. It patches the game for
  that only in a process named XWingAlliance.exe; `hookbake` bakes those
  patches and the host answers to that name. Rebake and relift to get it.
  Found while checking VR for [@ivan-ef](https://github.com/ivan-ef) (#1).
- softdd: text and pictures the game draws with GDI on an 8-bit surface get
  the current palette. The surface kept the colors it was made with, often
  from before the palette was set. Found by
  [@CodaLilitari](https://github.com/CodaLilitari) (sp00nznet/swgb-recomp#8).
- Stale scripted keys are dropped.
- Textures: a new surface no longer matches a freed one's cached picture.
