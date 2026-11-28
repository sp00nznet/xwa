# Roadmap

## Next
- **The remaster options**: XWA runs on the X-Wing vs TIE Fighter recomp's
  host and remaster, but does not have the remaster's options yet.
- **XWAU build**: the briefing's craft name is sometimes printed one letter
  per line.
- **XWAU build**: the tech room door animation may play wrong. One hook flips
  an opcode back and forth, and a baked exe can only hold one of the two
  states ([docs/xwau.md](docs/xwau.md), "Code the hooks rewrite").

## Later
- **The XWAU lift on pcrecomp `main`**: its lifter and runtime changes are on
  the pcrecomp branch `xwau/code-sites`.

## Out of scope
- Shipping X-Wing Alliance's files or anything generated from them (the
  unwrapped or baked executables, lifted C, catalogs, disassembly, symbol
  maps): you build from your own copy.
- Shipping the X-Wing Alliance Upgrade, its hooks or its renderer: you
  download them from their authors.
