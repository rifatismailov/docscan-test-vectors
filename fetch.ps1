# DocScan test vectors: download the release assets, check SHA256, unpack.
# ONLY inside a disposable environment (Windows Sandbox / a throw-away VM): malware.7z holds live malware.
#
#   fetch.ps1 -Out C:\work\tests [-Only malware|seeds|corpus] [-PasswordFile <file>] [-Tag v2] [-Repo owner/name]
#
# malware.7z / seeds.7z: 7z, AES-256 with encrypted headers. The password is private (the team's password manager),
# it is not in this repository. It comes from -PasswordFile (read, then DELETED) or is asked for (typed, not shown).
# corpus.tar.gz: public documents, not encrypted.
# Result: <Out>\malware\... (with expected.txt), <Out>\seeds\..., <Out>\corpus\...; exit 1 on any error.
param(
  [Parameter(Mandatory = $true)][string]$Out,
  [ValidateSet("", "malware", "seeds", "corpus")][string]$Only = "",
  [string]$PasswordFile = "",
  [string]$Tag = "v2",
  [string]$Repo = "rifatismailov/docscan-test-vectors"
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"   # Windows PowerShell 5.1: the progress bar slows big downloads many times
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
function Fail($m) { Write-Host "ERROR: $m" -ForegroundColor Red; exit 1 }

# 7zr.exe (the official standalone 7-Zip, reads AES-256 .7z): a fixed version, checked by its SHA256
$z7Url = "https://github.com/ip7z/7zip/releases/download/26.06/7zr.exe"
$z7Sum = "e80db2dad715a6c5adabe292d31ed54e11f4e9b99ca349827b50573b175891bc"

# checksums: from this release (the same tag), not from a local copy that might be older
$base = "https://github.com/$Repo/releases/download/$Tag"
$sums = @{}
foreach ($l in (Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/$Repo/$Tag/SHA256SUMS.txt").Content -split "`n") {
  if ($l -match '^([0-9a-f]{64})\s+(\S+)') { $sums[$Matches[2]] = $Matches[1] }
}
if (-not $sums.Count) { Fail "SHA256SUMS.txt of ${Repo} ${Tag}: empty or not found" }

$need = @(@("malware", "seeds", "corpus") | ? { -not $Only -or $Only -eq $_ })
$pw = $null
if ($need -contains "malware" -or $need -contains "seeds") {
  if ($PasswordFile) {
    if (-not (Test-Path -LiteralPath $PasswordFile)) { Fail "-PasswordFile $PasswordFile not found" }
    $pw = (Get-Content -LiteralPath $PasswordFile -Raw).Trim()
    Remove-Item -LiteralPath $PasswordFile -Force   # read once: no password left on a disk
  } else {
    $s = Read-Host "password of the test archives (password manager: CI/docscan-test-vectors)" -AsSecureString
    $pw = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))
  }
  if (-not $pw) { Fail "no password for the test archives" }
}

New-Item -ItemType Directory -Force $Out | Out-Null
$z7 = Join-Path $Out "7zr.exe"
if ($pw) {
  Invoke-WebRequest -UseBasicParsing $z7Url -OutFile $z7
  if ((Get-FileHash -LiteralPath $z7 -Algorithm SHA256).Hash.ToLower() -ne $z7Sum) { Remove-Item $z7 -Force; Fail "7zr.exe: SHA256 does not match" }
}

foreach ($a in $need) {
  $file = if ($a -eq "corpus") { "corpus.tar.gz" } else { "$a.7z" }
  $arc = Join-Path $Out $file
  $sw = [Diagnostics.Stopwatch]::StartNew()
  Invoke-WebRequest -UseBasicParsing "$base/$file" -OutFile $arc
  $want = $sums[$file]
  $have = (Get-FileHash -LiteralPath $arc -Algorithm SHA256).Hash.ToLower()
  if ($have -ne $want) { Remove-Item -LiteralPath $arc -Force; Fail "${file}: SHA256 $have, expected $want" }
  $dst = Join-Path $Out $a
  Remove-Item -LiteralPath $dst -Recurse -Force -EA SilentlyContinue
  New-Item -ItemType Directory -Force $dst | Out-Null
  if ($a -eq "corpus") {
    # corpus/ + seeds/ inside: only corpus/ (the seeds come from seeds.7z)
    & tar.exe -xzf $arc -C $dst --strip-components 1 corpus
  } else {
    & $z7 x -y -bso0 -bsp0 "-p$pw" "-o$dst" $arc
  }
  if ($LASTEXITCODE) { Remove-Item -LiteralPath $arc -Force; Fail "${file}: could not unpack it (exit $LASTEXITCODE; wrong password?)" }
  Remove-Item -LiteralPath $arc -Force
  "{0}: {1} files, {2:N0} s" -f $a, (Get-ChildItem -LiteralPath $dst -Recurse -File).Count, $sw.Elapsed.TotalSeconds
}
$pw = $null
