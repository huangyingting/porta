<#
.SYNOPSIS
Installs or uninstalls the privileged PortaClient Windows Service so the Porta
Flutter desktop UI (porta.exe) can run without UAC prompts via the hardened
\\.\pipe\porta-client-control Named Pipe.

.EXAMPLE
.\scripts\install-windows-service.ps1 -InstallDir "C:\Program Files\Porta"
.\scripts\install-windows-service.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Split-Path -Parent $MyInvocation.MyCommand.Path),
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$serviceName = "PortaClient"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run install-windows-service.ps1 from an elevated Administrator PowerShell prompt."
}

if ($Uninstall) {
    $existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($existing) {
        if ($existing.Status -ne "Stopped") {
            Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
        }
        & sc.exe delete $serviceName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "sc.exe delete $serviceName failed ($LASTEXITCODE)" }
        Write-Host "Removed Windows service '$serviceName'."
    } else {
        Write-Host "Windows service '$serviceName' is not installed."
    }
    return
}

$cliPath = Join-Path $InstallDir "porta-cli.exe"
$dllPath = Join-Path $InstallDir "porta_windows.dll"
if (-not (Test-Path -LiteralPath $cliPath)) {
    throw "Missing $cliPath — pass -InstallDir pointing to your extracted Porta folder."
}
if (-not (Test-Path -LiteralPath $dllPath)) {
    throw "Missing $dllPath — pass -InstallDir pointing to your extracted Porta folder."
}

$binPath = "`"$cliPath`" --service"
$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne "Stopped") {
        Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
    }
    & sc.exe config $serviceName binPath= $binPath start= auto | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe config failed ($LASTEXITCODE)" }
} else {
    & sc.exe create $serviceName binPath= $binPath start= auto DisplayName= "Porta VPN Service" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe create failed ($LASTEXITCODE)" }
}

& sc.exe description $serviceName "Privileged Porta VPN tunnel, Wintun, and WFP leak-protection service." | Out-Null
& sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null
Start-Service -Name $serviceName
Write-Host "PortaClient Windows Service installed and started ($binPath)."
