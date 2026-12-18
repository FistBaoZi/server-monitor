param(
    [ValidateSet('amd64', 'arm64')]
    [string]$Architecture = 'amd64'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$oldGoos = $env:GOOS
$oldGoarch = $env:GOARCH
$oldCgo = $env:CGO_ENABLED
Push-Location $root
try {
    New-Item -ItemType Directory -Force 'dist' | Out-Null
    $env:GOOS = 'linux'
    $env:GOARCH = $Architecture
    $env:CGO_ENABLED = '0'
    $output = "dist/server-monitor-linux-$Architecture"
    go build -trimpath -ldflags='-s -w' -o $output .
    Write-Host "Built $(Join-Path $root $output)"
}
finally {
    if ($null -eq $oldGoos) { Remove-Item Env:GOOS -ErrorAction SilentlyContinue } else { $env:GOOS = $oldGoos }
    if ($null -eq $oldGoarch) { Remove-Item Env:GOARCH -ErrorAction SilentlyContinue } else { $env:GOARCH = $oldGoarch }
    if ($null -eq $oldCgo) { Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue } else { $env:CGO_ENABLED = $oldCgo }
    Pop-Location
}
