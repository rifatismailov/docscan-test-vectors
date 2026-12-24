# DocScan test run, part 2 - INSIDE Windows Sandbox (sandbox.wsb): every stage on the build of host-build.ps1.
# Live malware is downloaded and unpacked only here; the sandbox is thrown away with everything in it.
#
#   run-all.ps1 [-Build C:\host\build] [-Project C:\host\yara] [-Out C:\out] [-Skip fuzz,smoke] [-FuzzSeconds 600]
#
# Stages (in order; each writes <Out>\<stage>.log, the summary is <Out>\summary.txt):
#   fetch     test data of this repository's release: malware, seeds, corpus (fetch.ps1, SHA256 checked; the
#             archives' password from start-sandbox.ps1 or typed)
#   gotest    go test ./... of the project (the Go services' unit tests live with their code)
#   verdicts  78 generated samples: verdict, disarm, verdict after disarm against ci\expected-verdicts.tsv
#   confine   yara64 --docscan-confine-check: the parser worker is locked down (job object, no privileges);
#             ci\check_links.ps1: disarm refuses a junction / hard link / symbolic link (failed:path)
#   critical  pass 3 (critical information): test-critical\run_tests.py
#   hostile   35 hostile files built from the seeds (broken, giant, deep nesting): no crash, no hang
#   corpus    ~4 000 public documents: no error, verdicts -> corpus-verdicts.tsv
#   malware   950 live samples: every path in expected.txt detected (scan only, never executed)
#   fuzz      the parsers fuzzer: regressions, then -FuzzSeconds of fuzzing (needs host-build.ps1 -Fuzz)
#   smoke     install_smoke.ps1: the package installed as on a PC, services, web sign-in, uninstall
param(
  [string]$Build = "C:\host\build",
  [string]$Project = "C:\host\yara",
  [string]$Out = "C:\out",
  [string]$Work = "C:\work",
  [string[]]$Skip = @(),
  [int]$FuzzSeconds = 600,
  [string]$Go = "C:\host\tools\go\bin\go.exe",
  [string]$Python = "",
  # the rules: downloaded HERE, in the sandbox (never in clear on the host) - the base of DocScan's rules, the
  # Anthophila_Pollen edition full (detection + critical\), the same a new PC gets by default
  [string]$RulesUrl = "https://raw.githubusercontent.com/rifatismailov/Anthophila_Pollen/main/full/DocScan-rules-bundle.zip"
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$Tv = $PSScriptRoot                                  # this repository
$Y = "$Build\bin\yara64.exe"; $YC = "$Build\bin\yarac64.exe"
# rules: downloaded and unpacked in the sandbox below (-RulesUrl)
$RulesBundle = "$Work\rules\DocScan-rules-bundle.zip"
$Rules = "$Work\rules\unpacked\docscan-index.yar"
New-Item -ItemType Directory -Force $Out, $Work | Out-Null
# first of all: the archives' password off the host folder (start-sandbox.ps1 waits for exactly this) - into the
# sandbox's own disk, thrown away with it; fetch.ps1 reads and deletes it
$pwHost = "$Out\archive-pw.txt"; $pwFile = "$Work\archive-pw.txt"
if (Test-Path $pwHost) { Move-Item $pwHost $pwFile -Force }
# a trace on the host from the first second: if anything below fails, the reason is in run-all.log
Start-Transcript -Path "$Out\run-all.log" -Force | Out-Null
"run-all started $(Get-Date -Format s) on $env:COMPUTERNAME"
trap { "FATAL: $($_.Exception.Message)  ($($_.InvocationInfo.PositionMessage))"; Stop-Transcript | Out-Null; exit 2 }
$results = [ordered]@{}

function Stage($name, [scriptblock]$body) {
  if ($Skip -contains $name) { $results[$name] = "SKIP"; return }
  $log = "$Out\$name.log"
  Write-Host "== $name" -ForegroundColor Cyan
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $global:LASTEXITCODE = 0
  # Windows PowerShell 5.1: stderr of a native tool with *>&1 under "Stop" would throw - the exit code decides
  $eap = $ErrorActionPreference; $ErrorActionPreference = "Continue"
  try {
    & $body *>&1 | Tee-Object -FilePath $log | Out-Host
    $st = if ($global:LASTEXITCODE -eq 3) { "SKIP" } elseif ($global:LASTEXITCODE) { "FAIL (exit $global:LASTEXITCODE)" } else { "PASS" }
  } catch { "EXCEPTION: $($_.Exception.Message)" | Tee-Object -FilePath $log -Append | Out-Host; $st = "FAIL (exception)" }
  finally { $ErrorActionPreference = $eap }
  $results[$name] = "{0}  {1:N0} s" -f $st, $sw.Elapsed.TotalSeconds
  Write-Host "   $name -> $($results[$name])"
}

# --- the environment of the sandbox ---
if (-not (Test-Path $Y)) { throw "no $Y - run host-build.ps1 on the host first" }
Get-Content "$Build\build.json" -EA SilentlyContinue
# Windows Sandbox lacks ArchiveResources.psd1: Expand-Archive (install_smoke, install.ps1) fails without it
# (PowerShell 5.1: the module has no version subfolder - its .psd1/.psm1 sit right in Microsoft.PowerShell.Archive)
$ar = "$PSHOME\Modules\Microsoft.PowerShell.Archive"
if ((Test-Path $ar) -and (Test-Path "$Build\fixes\ArchiveResources.psd1")) {
  foreach ($c in @("en-US", (Get-UICulture).Name) | Select-Object -Unique) {
    if (-not (Test-Path "$ar\$c\ArchiveResources.psd1")) {
      New-Item -ItemType Directory -Force "$ar\$c" | Out-Null
      Copy-Item "$Build\fixes\ArchiveResources.psd1" "$ar\$c\"
      "fix: ArchiveResources.psd1 -> $ar\$c"
    }
  }
}
New-Item -ItemType Directory -Force "$Work\rules" | Out-Null
Invoke-WebRequest -UseBasicParsing $RulesUrl -OutFile $RulesBundle
Expand-Archive $RulesBundle "$Work\rules\b" -Force
Expand-Archive "$Work\rules\b\DocScan-rules.zip" "$Work\rules\unpacked" -Force
if (-not (Test-Path $Rules)) { throw "the rules bundle $RulesUrl has no docscan-index.yar" }
"rules: $RulesUrl - " + (Get-Content "$Work\rules\unpacked\VERSION.txt" -TotalCount 1)
# the test files: from this copy, or - when the host keeps them out (an antivirus there would delete the samples:
# a sparse checkout without test-samples / regressions) - this repository at the same commit, downloaded HERE
if (-not (Test-Path "$Tv\tests\docscan-project\test-samples\generated") -or -not (Test-Path "$Tv\tests\docscan-project\fuzz\regressions")) {
  $tc = (Get-Content "$Build\build.json" -Raw | ConvertFrom-Json).tests_commit
  if (-not $tc) { throw "the host copy has no test files and build.json no tests_commit - run host-build.ps1 of this repository" }
  $tz = "$Work\tv.zip"
  Invoke-WebRequest -UseBasicParsing "https://github.com/rifatismailov/docscan-test-vectors/archive/$tc.zip" -OutFile $tz
  Expand-Archive $tz "$Work\tv-src" -Force; Remove-Item $tz
  $Tv = (Get-ChildItem "$Work\tv-src" -Directory | Select-Object -First 1).FullName
  "test files: downloaded at $tc -> $Tv"
}
$T = "$Tv\tests\docscan-project"   # test scripts and small test data
# Python: the one given, on PATH, or the embeddable one from python.org (the scripts need only the standard library)
if (-not $Python -and (Test-Path "C:\host\tools\python\python.exe")) { $Python = "C:\host\tools\python\python.exe" }   # the host's portable one
if (-not $Python) { $Python = (Get-Command python.exe -EA SilentlyContinue | ? { $_.Source -notlike "*WindowsApps*" } | Select-Object -First 1).Source }
if (-not $Python) {
  # the full CPython from the python.org NuGet package (a zip; no installer, no ._pth limits of the embeddable one)
  $pz = "$Work\python.zip"
  Invoke-WebRequest -UseBasicParsing "https://www.nuget.org/api/v2/package/python/3.12.8" -OutFile $pz
  Expand-Archive $pz "$Work\python" -Force; Remove-Item $pz
  $Python = "$Work\python\tools\python.exe"
}
$pd = Split-Path $Python
if (Get-ChildItem $pd -Filter "python*._pth" -EA SilentlyContinue) {
  # the embeddable Python: its ._pth keeps the script's folder out of sys.path - a copy here without it
  Copy-Item $pd "$Work\python-emb" -Recurse -Force
  Get-ChildItem "$Work\python-emb" -Filter "python*._pth" | Remove-Item -Force
  $Python = "$Work\python-emb\python.exe"
}
"python: $Python ($(& $Python --version 2>&1))"
$env:PYTHONIOENCODING = "utf-8"
$TD = "$Work\tests"   # downloaded test data

Stage "fetch" {
  # the archives' password: start-sandbox.ps1 puts it into <Out>\archive-pw.txt, fetch.ps1 reads and deletes it;
  # without the file fetch.ps1 asks for it (typed into this window)
  $pf = $pwFile
  if (Test-Path $pf) { & powershell -NoProfile -ExecutionPolicy Bypass -File "$Tv\fetch.ps1" -Out $TD -PasswordFile $pf }
  else { & powershell -NoProfile -ExecutionPolicy Bypass -File "$Tv\fetch.ps1" -Out $TD }
  Remove-Item $pf -Force -EA SilentlyContinue
}
Stage "gotest" {
  if (-not (Test-Path $Go)) { "no Go at $Go"; $global:LASTEXITCODE = 1; return }
  $env:GOFLAGS = "-buildvcs=false"; $env:GOTOOLCHAIN = "local"
  Push-Location "$Project\docscan-project\services"
  try { & $Go test ./... 2>&1 } finally { Pop-Location }
}
Stage "verdicts" {
  & $Python "$T\ci\check_verdicts.py" --yara $Y --rules $Rules --samples "$T\test-samples\generated" --expected "$T\ci\expected-verdicts.tsv" --workdir "$Work\verdicts"
}
Stage "confine" {
  & $Y --docscan-confine-check x 2>&1 | % { "$_" }
  $cc = $LASTEXITCODE
  # disarm never follows a junction / hard link / symbolic link (the service runs as SYSTEM in users' folders)
  & powershell -NoProfile -ExecutionPolicy Bypass -File "$T\ci\check_links.ps1" -Yara $Y -Rules $Rules -Samples "$T\test-samples\generated" -Work "$Work\links"
  if ($cc) { $global:LASTEXITCODE = $cc }
}
Stage "critical" {
  & $Python "$T\test-critical\run_tests.py" --yara $Y
}
Stage "hostile" {
  & $Python "$T\test-critical\hostile.py" "$TD\seeds" "$Work\hostile"
  if ($LASTEXITCODE) { return }
  & $Python "$T\test-critical\hostile_run.py" $Y $Rules "$T\test-critical\crit-test.yar" "$Work\hostile" 120
}
Stage "corpus" {
  & $Python "$T\ci\check_corpus.py" --yara $Y --yarac $YC --rules $Rules --dir "$TD\corpus" --out "$Out\corpus-verdicts.tsv"
}
Stage "malware" {
  & $Python "$T\ci\check_corpus.py" --yara $Y --yarac $YC --rules $Rules --dir "$TD\malware" --out "$Out\malware-verdicts.tsv" --expect "$Tv\expected.txt"
}
Stage "fuzz" {
  $fz = "$Build\fuzz\docscan_parsers_fuzzer.exe"
  if (-not (Test-Path $fz)) { "no fuzzer in $Build\fuzz (host-build.ps1 -Fuzz)"; $global:LASTEXITCODE = 3; return }
  $f = "$Work\fuzz"; New-Item -ItemType Directory -Force "$f\corpus", "$f\crashes" | Out-Null
  $bad = 0; $nr = 0
  foreach ($r in (Get-ChildItem "$T\fuzz\regressions" -Filter "parsers-*" -File)) {
    $nr++
    & $fz -timeout=10 -rss_limit_mb=2048 $r.FullName *> $null
    if ($LASTEXITCODE -ne 0) { "regression FAIL: " + $r.Name; $bad++ }
  }
  "regressions: $nr, failed: $bad"
  # seeds: every test file except malware; @(...) - one folder left would be a string, splatted char by char
  $seeds = @(@("$TD\corpus", "$TD\seeds", "$T\test-samples\generated") | Where-Object { Test-Path $_ })
  "seed folders: " + ($seeds -join ', ')
  & $fz "-dict=$T\fuzz\docscan.dict" -max_len=262144 "-max_total_time=$FuzzSeconds" -timeout=20 -rss_limit_mb=2048 "-artifact_prefix=$f\crashes\" "$f\corpus" @seeds 2>&1 |
    Select-String -Pattern "^#|Done|ERROR|crash|INITED" | Select-Object -Last 15 | % { $_.Line }
  $rc = $LASTEXITCODE
  # failures: crash-* / timeout-* / oom-* / leak-*; slow-unit-* is only reported
  $all = @(Get-ChildItem "$f\crashes" -File)
  $n = @($all | Where-Object { $_.Name -match '^(crash|timeout|oom|leak)-' }).Count
  "crash/timeout inputs: $n"
  foreach ($s in @($all | Where-Object { $_.Name -like 'slow-unit-*' })) { "slow input (not a failure): $($s.Name) ($($s.Length) bytes)" }
  if ($all.Count) { Compress-Archive -Path "$f\crashes\*" -DestinationPath "$Out\fuzz-crashes.zip" -Force }
  $global:LASTEXITCODE = if ($bad -or $rc -or $n) { 1 } else { 0 }
}
Stage "smoke" {
  $pkg = Get-ChildItem "$Build\dist\DocScan-*.zip" | Select-Object -First 1
  & powershell -NoProfile -ExecutionPolicy Bypass -File "$T\ci\install_smoke.ps1" -Package $pkg.FullName -Repo "$Tv\tests" -Work "$Work\smoke" -Rules $RulesBundle
}

# --- summary ---
$sum = @("DocScan test run $(Get-Date -Format s)", (Get-Content "$Build\build.json" -Raw -EA SilentlyContinue), "")
foreach ($k in $results.Keys) { $sum += "{0,-9} {1}" -f $k, $results[$k] }
$failed = @($results.Values | Where-Object { $_ -like "FAIL*" }).Count
$sum += "", $(if ($failed) { "RESULT: FAIL ($failed stage(s))" } else { "RESULT: OK" })
$sum | Set-Content "$Out\summary.txt" -Encoding UTF8
$sum | Out-Host
# the malware never leaves the sandbox: only logs and verdict lists are in $Out
Stop-Transcript | Out-Null
exit $(if ($failed) { 1 } else { 0 })
