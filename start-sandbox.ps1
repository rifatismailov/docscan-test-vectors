# DocScan test run, part 2 - start Windows Sandbox (sandbox.wsb) with the archives' password, on the HOST.
#
#   start-sandbox.ps1 -SavePassword     once: asks for the password (password manager: CI/docscan-test-vectors) and
#                                       keeps it encrypted for THIS Windows account (DPAPI), C:\ci\secrets\test-vectors.xml
#   start-sandbox.ps1 [-Wsb <file>]     a run: the password -> C:\ci\out\archive-pw.txt for a moment, the sandbox
#                                       starts; run-all.ps1 / fetch.ps1 inside read it and DELETE it. If the sandbox
#                                       has not taken it within -WaitMin minutes, the file is deleted here.
# The password never goes into this repository, a log or the sandbox configuration.
param(
  [switch]$SavePassword,
  [string]$Wsb = "$PSScriptRoot\sandbox.wsb",
  [string]$Secret = "C:\ci\secrets\test-vectors.xml",
  [string]$OutDir = "C:\ci\out",
  [int]$WaitMin = 15
)
$ErrorActionPreference = "Stop"
function Fail($m) { Write-Host "ERROR: $m" -ForegroundColor Red; exit 1 }

if ($SavePassword) {
  New-Item -ItemType Directory -Force (Split-Path $Secret) | Out-Null
  $s = Read-Host "password of the test archives (password manager: CI/docscan-test-vectors)" -AsSecureString
  $s | Export-Clixml -LiteralPath $Secret            # DPAPI: only this Windows account on this PC can decrypt it
  icacls $Secret /inheritance:r /grant:r "${env:USERNAME}:F" | Out-Null
  "saved (DPAPI, $env:USERNAME): $Secret"
  exit 0
}

if (-not (Test-Path -LiteralPath $Secret)) { Fail "no saved password: run start-sandbox.ps1 -SavePassword first" }
$sb = Get-Command WindowsSandbox.exe -EA SilentlyContinue
if (-not $sb) { Fail "Windows Sandbox is not enabled (Containers-DisposableClientVM)" }
New-Item -ItemType Directory -Force $OutDir | Out-Null
# Windows Sandbox with little free RAM hangs in its boot and never runs the LogonCommand (seen: 1.7-2.2 GB free)
$freeMb = [int]((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1024)
$wantMb = 3072
if ($freeMb -lt $wantMb) { Fail "only $freeMb MB of RAM free, the sandbox needs ~$wantMb MB: close programs (browser, IDE) and run again" }
"free RAM: $freeMb MB"
Remove-Item -LiteralPath (Join-Path $OutDir "run-all.log"), (Join-Path $OutDir "summary.txt") -Force -EA SilentlyContinue
$pf = Join-Path $OutDir "archive-pw.txt"
$s = Import-Clixml -LiteralPath $Secret
$pw = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))
[IO.File]::WriteAllText($pf, $pw); $pw = $null
try {
  Start-Process $sb.Source -ArgumentList "`"$Wsb`""
  "sandbox started; waiting for it to take the password (up to $WaitMin min)"
  for ($t = 0; $t -lt $WaitMin * 60 -and (Test-Path -LiteralPath $pf); $t += 5) { Start-Sleep 5 }
  if (Test-Path -LiteralPath $pf) {
    if (Test-Path -LiteralPath (Join-Path $OutDir "run-all.log")) { "run-all started but did not take the password: see $OutDir\run-all.log" }
    else { "the sandbox did not take the password in $WaitMin min and run-all never started (no $OutDir\run-all.log): the sandbox did not finish its boot - free RAM, close the sandbox, run again" }
  }
  else { "password taken; the run goes on in the sandbox - result: $OutDir\summary.txt" }
} finally {
  Remove-Item -LiteralPath $pf -Force -EA SilentlyContinue
}
