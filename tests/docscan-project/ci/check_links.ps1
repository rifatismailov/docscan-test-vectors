# Windows: disarm never follows a link (yara64 broker / in-process, libyara/modules/docscan/disarm.c,
# docscan_disarm_apply_ex). A user can put a junction, a hard link or a symbolic link where the service (SYSTEM)
# disarms a file; the file behind it ("protected", a stand-in for a system file) must stay byte for byte as it was,
# and the action must be failed:path. A plain copy (control) is disarmed as usual.
#
#   check_links.ps1 -Yara <yara64.exe> -Rules <docscan-index.yar> -Samples <test-samples\generated> -Work <folder>
#
# Runs in the confine stage of run-all.ps1 (as an administrator: symbolic links need it; junctions and hard links
# do not - that is the point).
param(
  [Parameter(Mandatory)] [string]$Yara,
  [Parameter(Mandatory)] [string]$Rules,
  [Parameter(Mandatory)] [string]$Samples,
  [Parameter(Mandatory)] [string]$Work
)
$ErrorActionPreference = "Stop"
$fail = 0
function Check($name, [bool]$ok, $detail) {
  if ($ok) { "PASS  $name" } else { "FAIL  $name  $detail"; $script:fail++ }
}
function Disarm($path, [switch]$NoSandbox) {
  $bak = Join-Path $Work "backup"
  New-Item -ItemType Directory -Force $bak | Out-Null
  $a = @("-w", "--docscan-json", "--docscan-disarm", "--docscan-backup-dir=$bak")
  if ($NoSandbox) { $a += "--docscan-no-sandbox" }
  $eap = $ErrorActionPreference; $ErrorActionPreference = "Continue"
  $out = & $Yara @a $Rules $path 2>&1 | % { "$_" }
  $ErrorActionPreference = $eap
  $l = $out | ? { $_ -like "docscan-disarm:*" } | Select-Object -Last 1
  if ($l) { ($l -split " -> ")[-1].Trim() } else { "(no disarm line) " + ($out -join " | ") }
}
function Sha($p) { (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash }

# a document the rules disarm in place (macros removed) and one they quarantine (delete)
$docm = Join-Path $Samples "macro_suspicious.docm"
$zip = Join-Path $Samples "archive_docm.zip"
foreach ($s in $docm, $zip) { if (-not (Test-Path $s)) { "no sample $s"; exit 1 } }

if (Test-Path $Work) { Remove-Item -Recurse -Force $Work }
$prot = Join-Path $Work "protected"
New-Item -ItemType Directory -Force $prot | Out-Null

foreach ($mode in "sandbox", "in-process") {
  $ns = $mode -eq "in-process"
  $m = Join-Path $Work $mode
  New-Item -ItemType Directory -Force $m | Out-Null

  # control: a plain file is disarmed
  $c = Join-Path $m "plain.docm"; Copy-Item $docm $c
  $act = Disarm $c -NoSandbox:$ns
  Check "$mode control: plain file disarmed" ($act -like "removed*") $act

  foreach ($kind in @(@{n = "replace"; s = $docm; e = ".docm"}, @{n = "delete"; s = $zip; e = ".zip"})) {
    # 1. junction: the folder of the path is a junction to the protected folder
    $victim = Join-Path $prot "$mode-$($kind.n)-j$($kind.e)"; Copy-Item $kind.s $victim
    $h = Sha $victim
    $jd = Join-Path $m "junction-$($kind.n)"
    cmd /c mklink /J "$jd" "$prot" | Out-Null
    $act = Disarm (Join-Path $jd (Split-Path $victim -Leaf)) -NoSandbox:$ns
    Check "$mode $($kind.n) through a junction: refused" ($act -eq "failed:path") $act
    Check "$mode $($kind.n) through a junction: protected file untouched" ((Test-Path $victim) -and (Sha $victim) -eq $h) ""

    # 2. hard link to the protected file
    $victim = Join-Path $prot "$mode-$($kind.n)-h$($kind.e)"; Copy-Item $kind.s $victim
    $h = Sha $victim
    $hl = Join-Path $m "hardlink-$($kind.n)$($kind.e)"
    cmd /c mklink /H "$hl" "$victim" | Out-Null
    $act = Disarm $hl -NoSandbox:$ns
    Check "$mode $($kind.n) of a hard link: refused" ($act -eq "failed:path") $act
    Check "$mode $($kind.n) of a hard link: protected file untouched" ((Test-Path $victim) -and (Sha $victim) -eq $h) ""

    # 3. symbolic link to the protected file
    $victim = Join-Path $prot "$mode-$($kind.n)-s$($kind.e)"; Copy-Item $kind.s $victim
    $h = Sha $victim
    $sl = Join-Path $m "symlink-$($kind.n)$($kind.e)"
    cmd /c mklink "$sl" "$victim" | Out-Null
    if (Test-Path $sl) {
      $act = Disarm $sl -NoSandbox:$ns
      Check "$mode $($kind.n) of a symbolic link: refused" ($act -eq "failed:path") $act
      Check "$mode $($kind.n) of a symbolic link: protected file untouched" ((Test-Path $victim) -and (Sha $victim) -eq $h) ""
    } else { "SKIP  $mode $($kind.n) of a symbolic link (mklink needs an administrator)" }
  }
}
"links: $fail failure(s)"
exit $(if ($fail) { 1 } else { 0 })
