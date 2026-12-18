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

function Test-PrivilegedObjectSecurity {
    param(
        [Parameter(Mandatory = $true)][string]$TargetPath,
        [Parameter(Mandatory = $true)][bool]$IsDirectory
    )

    $privilegedSids = @(
        "S-1-5-18", # NT AUTHORITY\SYSTEM
        "S-1-5-32-544", # BUILTIN\Administrators
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" # NT SERVICE\TrustedInstaller
    )
    # FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_DELETE_CHILD |
    # FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER |
    # GENERIC_ALL | GENERIC_WRITE
    $writeRightsMask = 0x500D0156

    $attrs = [System.IO.File]::GetAttributes($TargetPath)
    if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to register '$serviceName' because '$TargetPath' is a symlink or junction."
    }
    $actualDir = ($attrs -band [System.IO.FileAttributes]::Directory) -ne 0
    if ($actualDir -ne $IsDirectory) {
        throw "Refusing to register '$serviceName' because '$TargetPath' has an unexpected file type."
    }

    $acl = Get-Acl -LiteralPath $TargetPath
    $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($privilegedSids -notcontains $ownerSid) {
        throw "Refusing to register '$serviceName' (LocalSystem) because '$TargetPath' is owned by non-privileged principal $ownerSid. Install Porta in an administrator-protected directory such as 'C:\Program Files\Porta'."
    }

    $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    if ($null -eq $rules -or $rules.Count -eq 0) {
        throw "Refusing to register '$serviceName' (LocalSystem) because '$TargetPath' has no explicit DACL entries."
    }
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
            continue
        }
        $sid = $rule.IdentityReference.Value
        # Match Windows Program Files default inherit-only CREATOR OWNER placeholder.
        if ($IsDirectory -and $sid -eq "S-1-3-0" -and (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0)) {
            continue
        }
        $rights = [int]$rule.FileSystemRights
        if ((($rights -band $writeRightsMask) -ne 0) -and ($privilegedSids -notcontains $sid)) {
            throw "Refusing to register '$serviceName' (LocalSystem) because '$TargetPath' grants write/modify permissions to non-privileged principal $sid. Install Porta in an administrator-protected directory such as 'C:\Program Files\Porta' or restrict owner and write permissions to SYSTEM and Administrators."
        }
    }
}

$resolvedDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InstallDir)
if ($resolvedDir.Length -gt 3) {
    $resolvedDir = $resolvedDir.TrimEnd('\')
}
if (-not [System.IO.Directory]::Exists($resolvedDir)) {
    throw "Install directory '$resolvedDir' does not exist."
}

$cliPath = Join-Path $resolvedDir "porta-cli.exe"
$dllPath = Join-Path $resolvedDir "porta_windows.dll"
if (-not (Test-Path -LiteralPath $cliPath)) {
    throw "Missing $cliPath — pass -InstallDir pointing to your extracted Porta folder."
}
if (-not (Test-Path -LiteralPath $dllPath)) {
    throw "Missing $dllPath — pass -InstallDir pointing to your extracted Porta folder."
}

# Validate every ancestor (rejecting symlinks/junctions and user-writable parent
# folders), the install directory itself, the service binaries, and all EXE/DLL
# files inside it (including Hidden/System files via -Force) before registering
# a LocalSystem service.
$parent = [System.IO.Directory]::GetParent($resolvedDir)
while ($null -ne $parent) {
    $parentPath = $parent.FullName
    $parentAttrs = [System.IO.File]::GetAttributes($parentPath)
    if (($parentAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to register '$serviceName' because ancestor '$parentPath' is a symlink or junction."
    }
    $grandParent = [System.IO.Directory]::GetParent($parentPath)
    if ($null -ne $grandParent) {
        Test-PrivilegedObjectSecurity -TargetPath $parentPath -IsDirectory $true
    }
    $parent = $grandParent
}
Test-PrivilegedObjectSecurity -TargetPath $resolvedDir -IsDirectory $true
Test-PrivilegedObjectSecurity -TargetPath $cliPath -IsDirectory $false
Test-PrivilegedObjectSecurity -TargetPath $dllPath -IsDirectory $false
foreach ($bin in (Get-ChildItem -LiteralPath $resolvedDir -Force | Where-Object { $_.Extension -ieq ".exe" -or $_.Extension -ieq ".dll" })) {
    Test-PrivilegedObjectSecurity -TargetPath $bin.FullName -IsDirectory $false
}

$binPath = "`"$cliPath`" --service"
$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne "Stopped") {
        Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
    }
    & sc.exe delete $serviceName | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe delete $serviceName failed ($LASTEXITCODE)" }
    Start-Sleep -Seconds 1
}

# Use New-Service so PowerShell 5.1 preserves embedded quotes around paths with spaces.
New-Service `
    -Name $serviceName `
    -BinaryPathName $binPath `
    -DisplayName "Porta VPN Service" `
    -Description "Privileged Porta VPN tunnel, Wintun, and WFP leak-protection service." `
    -StartupType Automatic | Out-Null

& sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null
Start-Service -Name $serviceName
Write-Host "PortaClient Windows Service installed and started ($binPath)."
