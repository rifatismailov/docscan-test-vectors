# DocScan test vectors: download the release assets, check SHA256, unpack (password "infected").
# ONLY inside a disposable environment (Windows Sandbox / a throw-away VM): malware.zip holds live malware.
#
#   fetch.ps1 -Out C:\ci\tests [-Only malware|seeds] [-Tag v1] [-Repo owner/name]
#
# Result: <Out>\malware\... (with expected.txt), <Out>\seeds\..., <Out>\corpus\... (public documents); exit 1 on any error.
param(
  [Parameter(Mandatory = $true)][string]$Out,
  [ValidateSet("", "malware", "seeds", "corpus")][string]$Only = "",
  [string]$Tag = "v1",
  [string]$Repo = "rifatismailov/docscan-test-vectors"
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"   # Windows PowerShell 5.1: the progress bar slows big downloads many times
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
function Fail($m) { Write-Host "ERROR: $m" -ForegroundColor Red; exit 1 }

# checksums: from this release (the same tag), not from a local copy that might be older
$base = "https://github.com/$Repo/releases/download/$Tag"
$sums = @{}
foreach ($l in (Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/$Repo/$Tag/SHA256SUMS.txt").Content -split "`n") {
  if ($l -match '^([0-9a-f]{64})\s+(\S+)') { $sums[$Matches[2]] = $Matches[1] }
}
if (-not $sums.Count) { Fail "SHA256SUMS.txt of ${Repo} ${Tag}: empty or not found" }

New-Item -ItemType Directory -Force $Out | Out-Null
# corpus.tar.gz: public documents, not encrypted; corpus/ + seeds/ inside - only corpus/ is taken (seeds: seeds.zip)
foreach ($a in "malware", "seeds", "corpus") {
  if ($Only -and $Only -ne $a) { continue }
  $file = if ($a -eq "corpus") { "corpus.tar.gz" } else { "$a.zip" }
  $zip = Join-Path $Out $file
  $sw = [Diagnostics.Stopwatch]::StartNew()
  Invoke-WebRequest -UseBasicParsing "$base/$file" -OutFile $zip
  $want = $sums[$file]
  $have = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLower()
  if ($have -ne $want) { Remove-Item -LiteralPath $zip -Force; Fail "${file}: SHA256 $have, expected $want" }
  $dst = Join-Path $Out $a
  Remove-Item -LiteralPath $dst -Recurse -Force -EA SilentlyContinue
  New-Item -ItemType Directory -Force $dst | Out-Null
  if ($a -eq "corpus") {
    & tar.exe -xzf $zip -C $dst --strip-components 1 corpus
  } else {
    & tar.exe -xf $zip --passphrase infected -C $dst
  }
  if ($LASTEXITCODE) { Fail "${file}: tar.exe could not unpack it" }
  Remove-Item -LiteralPath $zip -Force
  "{0}: {1} files, {2:N0} s" -f $a, (Get-ChildItem -LiteralPath $dst -Recurse -File).Count, $sw.Elapsed.TotalSeconds
}
