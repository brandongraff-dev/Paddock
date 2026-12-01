<#
Paddock installer for Windows.
  irm https://raw.githubusercontent.com/brandongraff-dev/Paddock/main/scripts/install.ps1 | iex
Optional: $env:PADDOCK_VERSION = "0.1.0"
Testing: $env:PADDOCK_BASE_URL = "http://127.0.0.1:8000" (serves <base>/download/v<ver>/<files>; needs PADDOCK_VERSION)
#>
$ErrorActionPreference = "Stop"
$repo = "brandongraff-dev/Paddock"
$base = if ($env:PADDOCK_BASE_URL) { $env:PADDOCK_BASE_URL.TrimEnd("/") } else { "https://github.com/$repo/releases" }

$arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }
if ($env:PADDOCK_VERSION) { $ver = $env:PADDOCK_VERSION.TrimStart("v") }
else {
  if ($env:PADDOCK_BASE_URL) { throw "PADDOCK_BASE_URL needs PADDOCK_VERSION" }
  $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest"
  $ver = ([string]$rel.tag_name).TrimStart("v")
  if (-not $ver) { throw "could not find the latest release" }
}
$name = "paddock_${ver}_windows_${arch}"
$dest = Join-Path $env:LOCALAPPDATA "Programs\Paddock"

Write-Host "Paddock installer. This will:"
Write-Host "  1. download $name.zip from github.com/$repo (release v$ver)"
Write-Host "  2. verify its sha256 against sha256sums.txt from the same release"
Write-Host "  3. copy paddock.exe into $dest"
Write-Host "  4. add that folder to your user PATH"
Write-Host "It changes nothing else. Nothing is sent anywhere."
Write-Host ""

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("paddock-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  $zip = Join-Path $tmp "$name.zip"
  Invoke-WebRequest -UseBasicParsing -Uri "$base/download/v$ver/$name.zip" -OutFile $zip
  $sums = (Invoke-WebRequest -UseBasicParsing -Uri "$base/download/v$ver/sha256sums.txt").Content
  # GitHub may serve this as application/octet-stream, which PowerShell returns as bytes
  if ($sums -is [byte[]]) { $sums = [Text.Encoding]::UTF8.GetString($sums) }
  $want = ($sums -split "`n" | Where-Object { $_ -match "\s\*?$([regex]::Escape("$name.zip"))\s*$" } | Select-Object -First 1) -split "\s+" | Select-Object -First 1
  if (-not $want) { throw "no checksum listed for $name.zip" }
  $got = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLower()
  if ($want.ToLower() -ne $got) { throw "checksum mismatch (wanted $want, got $got); not installing" }
  Write-Host "checksum ok"

  Expand-Archive -Path $zip -DestinationPath $tmp -Force
  New-Item -ItemType Directory -Path $dest -Force | Out-Null
  Copy-Item (Join-Path $tmp "$name\paddock.exe") (Join-Path $dest "paddock.exe") -Force

  $userPath = [string][Environment]::GetEnvironmentVariable("Path", "User")  # may be unset
  if (($userPath -split ";") -notcontains $dest) {
    $newPath = if ($userPath.Trim()) { $userPath.TrimEnd(";") + ";" + $dest } else { $dest }
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    Write-Host "added $dest to your user PATH (open a new terminal to pick it up)"
  }
} finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
Write-Host ""
Write-Host "Installed paddock v$ver. The horse is in the stable."
Write-Host "Next: run  paddock"
