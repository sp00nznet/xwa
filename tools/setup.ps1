# One-click setup for the X-Wing Alliance static recompilation.
# Run it by double-clicking Setup.cmd in the repo folder; the README's "Step by
# step" is the same thing by hand, command for command.
#
# It checks the tools, copies your Steam copy of the game into game\, removes
# the SteamStub DRM from its executable with pcrecomp's steamstub.py
# (statically: nothing is run, and the result stays in work\), catalogs and
# lifts it, builds the host and leaves a shortcut to it. Each step is
# skipped when its output already exists (-Force redoes them), so a rerun
# after a failure resumes. Everything it does goes to setup.log.
#
#   -GameDir <the game's Steam folder>  skip the question (-Game works too)
#   -Yes                                answer yes to every install question
#
# The toolkit is ..\pcrecomp on main (PCRECOMP overrides it). Under
# recomp-launcher (RECOMP_LAUNCHER=1) it never waits for Enter, and exit code
# 0 means the shortcuts are there.
param([switch]$Force, [switch]$Yes, [Alias('Game')][string]$GameDir = "")
$Game = $GameDir

# ---------------------------------------------------------------- this game
$Title = 'X-Wing Alliance'
$Proof = 'XWINGALLIANCE.EXE'                   # a folder holding it is the game
$SteamDir = 'Star Wars X-Wing Alliance'        # under steamapps\common
$Sub = ''                                      # the game's folder inside it
$Size = '850 MB'
# Each executable lifted, and the host built from it. The X-Wing Alliance
# Upgrade build is separate and by hand (docs/xwau.md).
$Games = @(
  @{ Name = 'X-Wing Alliance'; Exe = 'game\XWINGALLIANCE.EXE'; Work = 'work\xwa.exe'; Cat = 'work\functions.json'
     Gen = 'src\recomp\gen'; Lift = @(); Host = 'build\xwarecomp.exe' }
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Toolkit = $env:PCRECOMP
if (-not $Toolkit) { $Toolkit = Join-Path (Split-Path -Parent $Root) 'pcrecomp' }
$env:PCRECOMP = $Toolkit   # run_lift.py reads it too
$T = Join-Path $Toolkit 'tools'
$Log = Join-Path $Root 'setup.log'
Set-Location $Root
# A log line that cannot be written (the log open in another program) is not
# a reason to stop the setup.
function Log($t) { try { Add-Content -Path $Log -Value $t -Encoding UTF8 -ErrorAction Stop } catch {} }
Log "==== setup $(Get-Date -Format s)"

function Say($t, $c = 'Gray') { Write-Host $t -ForegroundColor $c; Log $t }
function Step($n, $t) { Write-Host ""; Say "[$n/7] $t" 'Cyan' }
function Pause-End { if (-not $Yes -and $env:RECOMP_LAUNCHER -ne '1') { Read-Host "Press Enter to close" | Out-Null } }
function Fail($t) {
  Say ""; Say "Setup stopped: $t" 'Red'
  Say "The details are in $Log. Fix that and run Setup.cmd again; finished steps are skipped." 'Yellow'
  Pause-End; exit 1
}
trap { Fail "$_" }
# cmd.exe, which the build runs through, splits a path at '&'.
if ($Root -match '&') { Fail "this folder's path has an '&' in it, which the build cannot handle. Move the folder (for example to C:\recomp) and run Setup.cmd from there." }
function Ask($q) { if ($Yes) { Say "$q yes"; return $true }; $a = Read-Host "$q [Y/n]"; return -not ($a -match '^[nN]') }
function Refresh-Path {
  $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
}
# Run a program with its output in the log. Windows PowerShell turns a native
# program's stderr into errors, so 'Stop' is off while it runs.
function Exec([string[]]$cmd) {
  $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  $rest = @($cmd | Select-Object -Skip 1)   # @(): a one-element slice would splat as characters
  & $cmd[0] @rest 2>&1 | ForEach-Object { Log "$_" }
  $code = $LASTEXITCODE
  $ErrorActionPreference = $old
  return $code
}
function Run($what, [string[]]$cmd) {
  Say "  $what..."
  $code = Exec $cmd
  if ($code -ne 0) { Fail "$what failed (exit code $code)." }
}

if ($env:RECOMP_LAUNCHER -ne '1') { Clear-Host }
Say "$($Title): static recompilation setup" 'White'
Say "You need your own Steam copy of the game (see the README) and about 3 GB free."
Say "Cataloging, lifting and building take about an hour, once (79 minutes on an 8-thread machine, tools included)."

# ---------------------------------------------------------------- tools
Step 1 "Checking the tools"
# A Python that answers "Python 3.x". The Store's placeholder "python" (the
# one that opens the Store) answers nothing, so asking is the reliable test.
function Find-Python {
  # The per-user install winget makes, before PATH has it.
  $user = @(Get-ChildItem "$env:LOCALAPPDATA\Programs\Python\Python3*\python.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | ForEach-Object { ,@($_.FullName) })
  foreach ($c in (@(@('py', '-3'), @('python'), @('python3')) + $user)) {
    if (-not (Get-Command $c[0] -ErrorAction SilentlyContinue)) { continue }
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $rest = @($c | Select-Object -Skip 1)
    $v = (& $c[0] @rest --version 2>&1 | Out-String).Trim()
    $ErrorActionPreference = $old
    if ($v -match '^Python 3\.(\d+)' -and [int]$Matches[1] -ge 10) { return ,$c }
  }
  return $null
}
$pyargs = Find-Python
if (-not $pyargs) {
  Say "  Python 3.10 or newer is not installed."
  if (-not (Ask "  Install Python 3.12 now (winget, for your user only, about 30 MB)?")) { Fail "Python 3 is required." }
  if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
    Fail "winget is missing. Install 'App Installer' from the Microsoft Store, or install Python yourself."
  }
  Exec @('winget', 'install', '-e', '--id', 'Python.Python.3.12', '--scope', 'user', '--accept-package-agreements', '--accept-source-agreements') | Out-Null
  Refresh-Path
  $pyargs = Find-Python
  if (-not $pyargs) { Fail "Python installed, but it can't be found. Install Python 3.12 from python.org yourself." }
}
Say "  Python: $($pyargs -join ' ')"

# pefile and capstone for the catalog and the lift; cryptography for
# steamstub.py's AES.
if ((Exec ($pyargs + @('-c', 'import pefile, capstone, cryptography'))) -ne 0) {
  Say "  The Python packages pefile, capstone and cryptography are missing (about 30 MB)."
  if (-not (Ask "  Install them now (pip, for your user only)?")) { Fail "pefile, capstone and cryptography are required." }
  Run "Installing pefile, capstone and cryptography" ($pyargs + @('-m', 'pip', 'install', '--user', 'pefile', 'capstone', 'cryptography'))
}

if (-not (Test-Path (Join-Path $T 'lift\lift32.py'))) {
  Say "  The pcrecomp toolkit is not beside this folder ($Toolkit)."
  if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    if (-not (Ask "  git is needed to fetch it. Install Git for Windows now (winget, about 60 MB)?")) { Fail "git is needed to fetch pcrecomp." }
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) { Fail "winget is missing. Install Git for Windows yourself." }
    Exec @('winget', 'install', '-e', '--id', 'Git.Git', '--accept-package-agreements', '--accept-source-agreements') | Out-Null
    Refresh-Path
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) { Fail "Git did not install. Install Git for Windows yourself." }
  }
  if (-not (Ask "  Download it now (git, about 20 MB)?")) { Fail "pcrecomp is required at $Toolkit." }
  Run "Cloning pcrecomp" @('git', 'clone', '--depth', '1', 'https://github.com/sp00nznet/pcrecomp', $Toolkit)
}
# What this build needs from the toolkit (all on main), each found by a file
# and, where an older checkout has the file without it, by a line it adds.
# steamstub.py's V3_COPY_LOOP came with the 3.x forms these Steam builds use
# (pcrecomp#207).
$need = @(@('the native32 runtime', 'runtime\native32\native32.c', ''),
          @('the SteamStub remover for these Steam builds', 'tools\drm\steamstub.py', 'V3_COPY_LOOP'),
          @('the catalog', 'tools\disasm\disasm32.py', ''))
function Missing { @($need | Where-Object {
  $f = Join-Path $Toolkit $_[1]
  -not ((Test-Path $f) -and (-not $_[2] -or (Select-String -Path $f -Pattern $_[2] -SimpleMatch -Quiet))) } | ForEach-Object { $_[0] }) }
$missing = Missing
if ($missing -and (Test-Path (Join-Path $Toolkit '.git')) -and (Ask "  Your pcrecomp is missing $($missing -join ', '). Update it now (git pull)?")) {
  Run "Updating pcrecomp" @('git', '-C', $Toolkit, 'pull', '--ff-only')
  $missing = Missing
}
if ($missing) {
  Fail "your pcrecomp at $Toolkit is missing $($missing -join ', '). Update it to main (git -C `"$Toolkit`" checkout main; git -C `"$Toolkit`" pull), or point PCRECOMP at a checkout that has it."
}
Say "  pcrecomp: $Toolkit"

# Visual Studio 2022 or its Build Tools, with the C++ x86 compiler; CMake and
# Ninja ship inside that workload, so build.cmd needs nothing else.
function Find-VS {
  foreach ($p in @("${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe",
                   "$env:ProgramFiles\Microsoft Visual Studio\Installer\vswhere.exe")) {
    if (Test-Path $p) {
      $vs = & $p -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
      if ($vs) { return $vs }
    }
  }
  return $null
}
if (-not (Find-VS)) {
  Say "  Visual Studio 2022 with the C++ tools is not installed. The recompiled game is C, and this is the compiler."
  if (-not (Ask "  Install the Visual Studio 2022 Build Tools with the C++ workload now (winget, about 3 GB)?")) { Fail "a C compiler (Visual Studio 2022 C++) is required." }
  if (-not (Get-Command winget -ErrorAction SilentlyContinue)) { Fail "winget is missing. Install Visual Studio 2022 Build Tools with 'Desktop development with C++' yourself." }
  Exec @('winget', 'install', '-e', '--id', 'Microsoft.VisualStudio.2022.BuildTools', '--accept-package-agreements', '--accept-source-agreements',
         '--override', '--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended') | Out-Null
  if (-not (Find-VS)) { Fail "the Build Tools did not install. Install Visual Studio 2022 with 'Desktop development with C++' yourself." }
}
Say "  C compiler: $(Find-VS)"

# ---------------------------------------------------------------- the game
# Copied, not linked: the remaster writes the game's config files (the 3D
# hardware switches, the pilots) into its folder, and your Steam install
# stays as it was.
Step 2 "Copying your copy of the game into game\"
# The game's folder, given the Steam folder or the game's own: "" if neither.
# No trailing \: robocopy reads \" at the end of a quoted path as a quote.
function Game-In($d) {
  if (-not $d) { return "" }
  if ($d -notmatch '^[A-Za-z]:\\?$') { $d = $d.TrimEnd('\') }
  $c = @($d); if ($Sub) { $c = @((Join-Path $d $Sub), $d) }
  foreach ($x in $c) { if (Test-Path (Join-Path $x $Proof)) { return $x } }
  return ""
}
function Find-Steam {
  $roots = @()
  foreach ($k in 'HKCU:\Software\Valve\Steam', 'HKLM:\SOFTWARE\WOW6432Node\Valve\Steam') {
    try { $roots += (Get-ItemProperty $k -ErrorAction Stop).SteamPath } catch {}
    try { $roots += (Get-ItemProperty $k -ErrorAction Stop).InstallPath } catch {}
  }
  foreach ($r in ($roots | Where-Object { $_ } | Select-Object -Unique)) {
    $libs = @($r)
    $vdf = Join-Path $r 'steamapps\libraryfolders.vdf'
    if (Test-Path $vdf) {
      $libs += (Select-String -Path $vdf -Pattern '"path"\s+"([^"]+)"' | ForEach-Object { $_.Matches[0].Groups[1].Value -replace '\\\\', '\' })
    }
    foreach ($l in $libs) {
      $d = Game-In (Join-Path $l "steamapps\common\$SteamDir")
      if ($d) { return $d }
    }
  }
  return ""
}
if ((Test-Path "game\$Proof") -and -not $Force) {
  Say "  Already in game\ (skipping)."
} else {
  $src = Game-In $Game.Trim('"', ' ')
  if (-not $src) {
    $src = Find-Steam
    if ($src) { Say "  Found it in your Steam library: $src" }
  }
  if (-not $src -and $Yes) { Fail "$Title was not found in Steam. Give its folder with -GameDir." }
  while (-not $src) {
    $src = Game-In (Read-Host "  Paste the folder $Title is installed in (the one with $Proof)").Trim('"', ' ')
    if (-not $src) { Say "  No $Proof in that folder." 'Yellow' }
  }
  Say "  Copying $src (about $Size)..."
  # /XD: this folder may be inside the install, and would copy into itself.
  $code = Exec @('robocopy', $src, (Join-Path $Root 'game'), '/E', '/NFL', '/NDL', '/NJH', '/NP', '/R:1', '/W:1', '/XD', $Root)
  if ($code -ge 8) { Fail "copying the game failed (robocopy exit code $code)." }   # robocopy: <8 is success
}
$Games = @($Games | Where-Object {
  if (Test-Path $_.Exe) { return $true }
  if (-not $_.Optional) { Fail "game\ has no $($_.Exe -replace '^game\\', ''): copy the whole Steam folder." }
  Say "  No $($_.Name) in $($_.Exe -replace '\\[^\\]+$', ''): building the rest without it." 'Yellow'
  return $false
})

# ---------------------------------------------------------------- DRM
# The unwrap Steam does at every launch, done once on the file: the code
# section is decrypted with the key the stub carries.
Step 3 "Removing the SteamStub DRM from your copy (seconds)"
New-Item -ItemType Directory -Force 'work' | Out-Null
foreach ($g in $Games) {
  if ((Test-Path $g.Work) -and -not $Force) { Say "  $($g.Name): already done (skipping)." }
  else { Run "$($g.Name): steamstub.py" ($pyargs + @("$T\drm\steamstub.py", $g.Exe, $g.Work)) }
}

# ---------------------------------------------------------------- catalog
Step 4 "Finding every function (5 to 10 minutes)"
foreach ($g in $Games) {
  if ((Test-Path $g.Cat) -and -not $Force) { Say "  $($g.Name): already done (skipping)." }
  else { Run "$($g.Name): disasm32.py" ($pyargs + @("$T\disasm\disasm32.py", $g.Work, '-o', $g.Cat)) }
}

# ---------------------------------------------------------------- lift
Step 5 "Recompiling to C (a few minutes)"
foreach ($g in $Games) {
  if ((Test-Path "$($g.Gen)\recomp_dispatch.c") -and -not $Force) { Say "  $($g.Name): already done (skipping)." }
  else { Run "$($g.Name): run_lift.py" ($pyargs + @('run_lift.py', '--all') + $g.Lift) }
}

# ---------------------------------------------------------------- build
# Always: the build only compiles what changed (seconds when nothing did), so
# a pulled fix to the host reaches the exe.
Step 6 "Building $(($Games | ForEach-Object { $_.Host }) -join ' and ') (10 to 20 minutes the first time)"
$env:CMAKE_ARGS = "-DPCRECOMP=$($Toolkit -replace '\\', '/')"
Run "Compiling" @('cmd', '/d', '/c', "`"$Root\build.cmd`"")

# ---------------------------------------------------------------- shortcuts
Step 7 "Making the shortcuts"
$made = @()
foreach ($g in $Games) {
  if (-not (Test-Path $g.Host)) { Fail "the build left no $($g.Host)." }
  $lnk = Join-Path $Root "$($g.Name) (recomp).cmd"
  Set-Content -Path $lnk -Encoding ASCII -Value @(
    '@echo off',
    'rem Plays the recompiled game in its own window: settings F10, fullscreen F11, scaling F12.',
    'cd /d "%~dp0"',
    "start `"`" $($g.Host) --run %*")
  Say "  $lnk"
  $made += "'$($g.Name) (recomp)'"
}

Write-Host ""
Say "Done. Double-click $($made -join ' or ') in this folder to play." 'Green'
Say "F10 opens the settings: scaling, fullscreen, the 3D renderer."
Pause-End
exit 0
