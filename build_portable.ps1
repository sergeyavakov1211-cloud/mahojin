param(
    [string]$OutFile = "mahojin-portable.zip"
)

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
$OutPath = Join-Path $Root $OutFile
$Staging = Join-Path $env:TEMP ("mahojin-portable-" + [guid]::NewGuid().ToString("n"))

Write-Host "Staging: $Staging"
New-Item -ItemType Directory -Path $Staging | Out-Null

$excludePatterns = @(
    "__pycache__",
    ".venv",
    ".git",
    "*.pyc",
    "*.zip"
)

Get-ChildItem -Path $Root -Force | Where-Object {
    $name = $_.Name
    if ($name -eq $OutFile) { return $false }
    if ($name -eq "build_portable.ps1") { return $false }
    if ($name -eq "portable_exclude.txt") { return $false }
    if ($name -eq ".env") { return $false }
    return $true
} | ForEach-Object {
    Copy-Item -Path $_.FullName -Destination (Join-Path $Staging $_.Name) -Recurse -Force
}

function Remove-MatchedItems {
    param([string]$Base)
    Get-ChildItem -Path $Base -Recurse -Force -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -eq "__pycache__" -or $_.Name -eq ".venv" -or $_.Extension -eq ".pyc"
    } | ForEach-Object {
        Remove-Item -Path $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Remove-MatchedItems -Base $Staging

if (Test-Path $OutPath) {
    Remove-Item $OutPath -Force
}

Compress-Archive -Path (Join-Path $Staging "*") -DestinationPath $OutPath -CompressionLevel Optimal
Remove-Item -Path $Staging -Recurse -Force

$sizeMb = [math]::Round((Get-Item $OutPath).Length / 1MB, 2)
Write-Host "Created: $OutPath ($sizeMb MB)"
