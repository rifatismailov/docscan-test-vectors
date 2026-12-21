# DocScan test run, part 1 - on the HOST (the PC with the compiler): build the commit under test.
# Nothing here runs a sample: test data and malware are fetched later, inside Windows Sandbox (run-all.ps1).
#
#   host-build.ps1 -Commit <sha|branch> [-Project C:\ci\yara] [-Out C:\ci\build] [-Fuzz] [-Llvm "C:\Program Files\LLVM"]
#
# Needs: git, Go, VS 2022 Build Tools (C++ x64 + Windows SDK); for -Fuzz also LLVM (clang-cl, libFuzzer, ASan).
# Result in -Out (mapped read-only into the sandbox):
#   bin\        yara64.exe, yarac64.exe + the VC++ runtime next to them (the sandbox has no VC++ runtime)
#   dist\       DocScan-<version>.zip - the package (build_package.ps1 of the project)
#   rules\      DocScan-rules-bundle.zip - the latest rules release (for install_smoke), unpacked\ - the rules for the scans
#   fuzz\       docscan_parsers_fuzzer.exe + clang_rt.asan_dynamic-x86_64.dll (only with -Fuzz)
#   fixes\      ArchiveResources.psd1 (Windows Sandbox lacks it: Expand-Archive fails without it)
#   build.json  commit, version, what was built
param(
  [Parameter(Mandatory = $true)][string]$Commit,
  [string]$Project = "C:\ci\yara",
  [string]$Out = "C:\ci\build",
  [string]$Url = "https://github.com/rifatismailov/yara-docscan.git",
  [string]$RulesUrl = "https://github.com/rifatismailov/yara-docscan-rules/releases/latest/download/DocScan-rules-bundle.zip",
  [switch]$Fuzz,
  [string]$Llvm = "C:\Program Files\LLVM"
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
function Fail($m) { Write-Host "ERROR: $m" -ForegroundColor Red; exit 1 }
function Step($m) { Write-Host "== $m" -ForegroundColor Cyan }
function Native($what) { if ($LASTEXITCODE) { Fail "$what (exit $LASTEXITCODE)" } }

# --- the project at the commit (code only: the tests and their data come from this repository) ---
Step "project $Commit"
if (-not (Test-Path "$Project\.git")) {
  git clone -q --filter=blob:none --sparse $Url $Project; Native "git clone"
  git -C $Project sparse-checkout set --no-cone "/*" "!/docscan-project/test-samples/" "!/docscan-project/fuzz/external/"; Native "sparse-checkout"
}
git -C $Project fetch -q origin; Native "git fetch"
git -C $Project checkout -q --detach $Commit; Native "git checkout $Commit"
$sha = (git -C $Project rev-parse HEAD).Trim()
"commit $sha"

Remove-Item $Out -Recurse -Force -EA SilentlyContinue
New-Item -ItemType Directory -Force "$Out\bin", "$Out\dist", "$Out\rules", "$Out\fixes" | Out-Null

# --- yara / yarac: MSBuild Release x64 (as cirun) ---
Step "yara64 / yarac64 (MSBuild)"
Push-Location $Project
try {
  $nuget = "$env:TEMP\nuget.exe"
  if (-not (Test-Path $nuget)) { Invoke-WebRequest -UseBasicParsing https://dist.nuget.org/win-x86-commandline/latest/nuget.exe -OutFile $nuget }
  & $nuget restore windows\vs2019\yara.sln 2>&1 | Select-Object -Last 2; Native "nuget restore"
  $mb = Get-ChildItem "C:\Program Files*\Microsoft Visual Studio\*\*\MSBuild\Current\Bin\MSBuild.exe" -EA 0 | Select-Object -First 1 -Expand FullName
  if (-not $mb) { Fail "MSBuild not found (VS 2022 Build Tools with C++ x64)" }
  & $mb windows\vs2019\yara.sln "/t:yara;yarac" /p:Configuration=Release /p:Platform=x64 /p:PlatformToolset=v143 /m /v:m /nologo 2>&1 |
    Select-String -Pattern "error|warning C|->" | % { $_.Line }
  Native "MSBuild"
} finally { Pop-Location }
$rel = "$Project\windows\vs2019\Release"
Copy-Item "$rel\yara64.exe", "$rel\yarac64.exe" "$Out\bin"
"yara64: " + (& "$Out\bin\yara64.exe" --version)

# --- the package: Go services are built fresh by build_package.ps1 (old exes removed first) ---
Step "package"
Remove-Item "$Project\docscan-project\services\cmd\*\docscan-*.exe" -Force -EA SilentlyContinue
$ver = (Get-Date -Format yyyyMMdd) + "-" + $sha.Substring(0, 8)
& powershell -NoProfile -ExecutionPolicy Bypass -File "$Project\docscan-project\deploy\build_package.ps1" -Repo $Project -Out "$Out\dist" -Version $ver 2>&1 | Select-Object -Last 5
Native "build_package.ps1"
$pkg = Get-ChildItem "$Out\dist\DocScan-*.zip" | Select-Object -First 1
if (-not $pkg) { Fail "no package in $Out\dist" }
# the VC++ runtime from the package, next to the test yara64 (Windows Sandbox has none)
$tmp = Join-Path $env:TEMP ("docscan-pkg-" + [guid]::NewGuid())
Expand-Archive $pkg.FullName $tmp
Get-ChildItem $tmp -Recurse -Filter "vcruntime140*.dll" | % { Copy-Item $_.FullName "$Out\bin" -Force }
Get-ChildItem $tmp -Recurse -Filter "msvcp140*.dll" | % { Copy-Item $_.FullName "$Out\bin" -Force }
Remove-Item $tmp -Recurse -Force

# --- rules bundle (as a PC gets it) and the sandbox fix ---
Step "rules bundle"
Invoke-WebRequest -UseBasicParsing $RulesUrl -OutFile "$Out\rules\DocScan-rules-bundle.zip"
# unpacked too: the scan stages (verdicts, critical, hostile, corpus, malware) use rules\unpacked\docscan-index.yar
$rb = Join-Path $env:TEMP ("docscan-rules-" + [guid]::NewGuid())
Expand-Archive "$Out\rules\DocScan-rules-bundle.zip" $rb
Expand-Archive "$rb\DocScan-rules.zip" "$Out\rules\unpacked"
Remove-Item $rb -Recurse -Force
if (-not (Test-Path "$Out\rules\unpacked\docscan-index.yar")) { Fail "the rules bundle has no docscan-index.yar" }
"rules: " + (Get-ChildItem "$Out\rules\unpacked" -Recurse -Filter *.yar).Count + " .yar files"
Get-ChildItem "$PSHOME\Modules\Microsoft.PowerShell.Archive" -Recurse -Filter ArchiveResources.psd1 -EA SilentlyContinue |
  Select-Object -First 1 | % { Copy-Item $_.FullName "$Out\fixes" }

# --- the parsers fuzzer (clang-cl + libFuzzer + ASan): built here, run in the sandbox ---
$fz = "skipped (no -Fuzz)"
if ($Fuzz) {
  Step "fuzzer"
  if (-not (Test-Path "$Llvm\bin\clang-cl.exe")) { Fail "LLVM not found in $Llvm (clang-cl.exe) - install LLVM or VS component 'C++ Clang tools for Windows'" }
  & powershell -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\tests\docscan-project\fuzz\build_windows.ps1" -Repo $Project -Out "$Out\fuzz" -Llvm $Llvm
  Native "fuzzer build"
  $fz = "built"
}

# the commit of THIS repository: run-all.ps1 downloads exactly it in the sandbox when the host copy has no test files
$tvCommit = "$(git -C $PSScriptRoot rev-parse HEAD 2>$null)".Trim()
[IO.File]::WriteAllText("$Out\build.json", (@{ commit = $sha; version = $ver; package = $pkg.Name; fuzzer = $fz; tests_commit = $tvCommit; built = (Get-Date -Format s) } | ConvertTo-Json))
Get-Content "$Out\build.json"
Write-Host "OK: build in $Out - now run-all.ps1 inside Windows Sandbox (sandbox.wsb)" -ForegroundColor Green
