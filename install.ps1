# Installs the latest tunnel on Windows, in a PowerShell opened as administrator:
#   irm https://raw.githubusercontent.com/matrixdurden/tunnel/main/install.ps1 | iex
# Run again, it installs the latest release over the one there, and starts again what was running.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'tunnel: open PowerShell as administrator and run this again'
    return
}
$asset = 'tunnel-windows-x86_64.exe'
$base = 'https://github.com/matrixdurden/tunnel/releases/latest/download'
$temp = Join-Path ([IO.Path]::GetTempPath()) ('tunnel-' + [Guid]::NewGuid())
New-Item -ItemType Directory $temp | Out-Null
try {
    Invoke-WebRequest "$base/$asset" -OutFile "$temp\$asset" -UseBasicParsing
    Invoke-WebRequest "$base/checksums.txt" -OutFile "$temp\checksums.txt" -UseBasicParsing
    $line = Get-Content "$temp\checksums.txt" | Where-Object { $_ -match " $([regex]::Escape($asset))$" }
    $want = ($line -split '\s+')[0]
    if ((Get-FileHash "$temp\$asset" -Algorithm SHA256).Hash -ne $want) { throw 'tunnel: the download does not match its checksum' }
    $folder = Join-Path $env:ProgramFiles 'tunnel'
    $running = @(Get-Service tunnel-client, tunnel-server -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running')
    $running | Stop-Service -Force
    New-Item -ItemType Directory $folder -Force | Out-Null
    foreach ($try in 1..50) {
        try { Copy-Item "$temp\$asset" (Join-Path $folder 'tunnel.exe') -Force; break }
        catch { if ($try -eq 50) { throw }; Start-Sleep -Milliseconds 100 }
    }
    $path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    if (($path -split ';') -notcontains $folder) { [Environment]::SetEnvironmentVariable('Path', "$path;$folder", 'Machine') }
    if (($env:Path -split ';') -notcontains $folder) { $env:Path += ";$folder" }
    $running | Start-Service
    Write-Host "tunnel $(& (Join-Path $folder 'tunnel.exe') version) is installed: tunnel help"
} finally {
    Remove-Item $temp -Recurse -Force -ErrorAction SilentlyContinue
}
