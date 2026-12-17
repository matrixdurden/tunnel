# Installs the latest tunnel on Windows, in PowerShell:
#   irm https://raw.githubusercontent.com/matrixdurden/tunnel/main/install.ps1 | iex
# It asks for administrator permission with Windows' own prompt. Run again, it installs the latest release over the
# one there, and starts again what was running.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$folder = Join-Path $env:ProgramFiles 'tunnel'
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    # The same install, run as administrator in a hidden window; what it writes is shown here, its error too: an error
    # that stops a script is not one of the streams *> sends to the file.
    $answer = Join-Path $env:TEMP ('tunnel-install-' + [Guid]::NewGuid() + '.txt')
    $command = @'
& { try { irm 'https://raw.githubusercontent.com/matrixdurden/tunnel/main/install.ps1' | iex } catch { $said = "$_"; if ($said -notlike 'tunnel:*') { $said = "tunnel: $said" }; $said } } *> 'ANSWER'
'@.Replace('ANSWER', $answer)
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    try {
        Start-Process (Get-Process -Id $PID).Path -Verb RunAs -WindowStyle Hidden -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded
    } catch {
        Write-Host 'tunnel: installing needs administrator permission, which was not given; nothing has changed'
        return
    }
    if (Test-Path $answer) {
        Get-Content $answer | Write-Host
        Remove-Item $answer -Force
    } else {
        Write-Host 'tunnel: the install as administrator wrote nothing'
    }
    if (($env:Path -split ';') -notcontains $folder) { $env:Path += ";$folder" }
    return
}
$asset = 'tunnel-windows-x86_64.exe'
$base = 'https://github.com/matrixdurden/tunnel/releases/latest/download'
$temp = Join-Path ([IO.Path]::GetTempPath()) ('tunnel-' + [Guid]::NewGuid())
New-Item -ItemType Directory $temp | Out-Null
# What was running is started again however the install ends: a copy that fails leaves the old program, not none.
$running = @()
try {
    Invoke-WebRequest "$base/$asset" -OutFile "$temp\$asset" -UseBasicParsing
    Invoke-WebRequest "$base/checksums.txt" -OutFile "$temp\checksums.txt" -UseBasicParsing
    $line = Get-Content "$temp\checksums.txt" | Where-Object { $_ -match " $([regex]::Escape($asset))$" }
    $want = ($line -split '\s+')[0]
    if ((Get-FileHash "$temp\$asset" -Algorithm SHA256).Hash -ne $want) { throw 'tunnel: the download does not match its checksum' }
    $running = @(Get-Service tunnel-client, tunnel-server -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running')
    $running | Stop-Service -Force
    New-Item -ItemType Directory $folder -Force | Out-Null
    foreach ($try in 1..50) {
        try { Copy-Item "$temp\$asset" (Join-Path $folder 'tunnel.exe') -Force; break }
        catch {
            if ($try -eq 50) {
                throw "tunnel: $folder\tunnel.exe is in use, by a tunnel screen left open perhaps; close it and run this again (nothing has changed)"
            }
            Start-Sleep -Milliseconds 100
        }
    }
    $path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    if (($path -split ';') -notcontains $folder) { [Environment]::SetEnvironmentVariable('Path', "$path;$folder", 'Machine') }
    if (($env:Path -split ';') -notcontains $folder) { $env:Path += ";$folder" }
    Write-Host "tunnel $(& (Join-Path $folder 'tunnel.exe') version) is installed: tunnel help"
} finally {
    foreach ($service in $running) {
        try { Start-Service $service.Name } catch { Write-Host "tunnel: $($service.Name) did not start again: $_" }
    }
    Remove-Item $temp -Recurse -Force -ErrorAction SilentlyContinue
}
