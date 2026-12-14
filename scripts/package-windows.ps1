<#
.SYNOPSIS
Builds the Windows Rust binaries, Flutter desktop UI (when -CliOnly is not set),
downloads and verifies Wintun, and packages porta-client-windows-<arch>.zip.
#>
[CmdletBinding()]
param(
    [ValidateSet("amd64", "arm64")]
    [string]$Arch = "amd64",
    [switch]$CliOnly,
    [string]$OutputZip = "",
    [string]$PackageDir = ""
)

$ErrorActionPreference = "Stop"

if (-not $OutputZip) {
    $OutputZip = "porta-client-windows-$Arch.zip"
}

$wintunVersion = "0.14.1"
$wintunUrl = "https://www.wintun.net/builds/wintun-$wintunVersion.zip"
$wintunSha256 = "07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51"
$wintunAmd64DllSha256 = "E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE"
$wintunArm64DllSha256 = "F7BA89005544BE9D85231A9E0D5F23B2D15B3311667E2DAD0DEBD344918A3F80"

if ($Arch -eq "arm64") {
    $rustTarget = "aarch64-pc-windows-msvc"
    $wintunDllSha256 = $wintunArm64DllSha256
    $wintunBinSubdir = "arm64"
    $flutterBuildSubdir = "arm64"
    cargo build --manifest-path rust/Cargo.toml --locked --release `
        --target aarch64-pc-windows-msvc `
        --package porta-client-rust `
        --package porta-windows
} else {
    $rustTarget = "x86_64-pc-windows-msvc"
    $wintunDllSha256 = $wintunAmd64DllSha256
    $wintunBinSubdir = "amd64"
    $flutterBuildSubdir = "x64"
    cargo build --manifest-path rust/Cargo.toml --locked --release `
        --target x86_64-pc-windows-msvc `
        --package porta-client-rust `
        --package porta-windows
}
if ($LASTEXITCODE -ne 0) { throw "Rust Windows ($Arch) build failed" }

if (-not $CliOnly) {
    Push-Location app
    try {
        flutter pub get
        if ($LASTEXITCODE -ne 0) { throw "Flutter pub get failed" }
        flutter build windows --release
        if ($LASTEXITCODE -ne 0) { throw "Flutter Windows build failed" }
    } finally {
        Pop-Location
    }
}

$stagingRoot = Join-Path ([IO.Path]::GetTempPath()) ("porta-win-pkg-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $stagingRoot -Force | Out-Null
$createdStagingRoot = $true
$stageDir = Join-Path $stagingRoot "bundle"
New-Item -ItemType Directory -Path $stageDir -Force | Out-Null

try {
    if ($PackageDir) {
        if (Test-Path -LiteralPath $PackageDir) {
            throw "Refusing to overwrite pre-existing PackageDir '$PackageDir'; specify a non-existent path or omit -PackageDir."
        }
        New-Item -ItemType Directory -Path $PackageDir -Force | Out-Null
        $stageDir = $PackageDir
    }

    $cargoTargetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { "rust\target" }
    if (-not $CliOnly) {
        Copy-Item "app\build\windows\$flutterBuildSubdir\runner\Release\*" -Destination $stageDir -Recurse -Force
    }
    Copy-Item (Join-Path $cargoTargetDir "$rustTarget\release\porta_windows.dll") (Join-Path $stageDir "porta_windows.dll")
    Copy-Item (Join-Path $cargoTargetDir "$rustTarget\release\porta-client.exe") (Join-Path $stageDir "porta-cli.exe")

    $wintunZip = Join-Path $stagingRoot "wintun.zip"
    $wintunDir = Join-Path $stagingRoot "wintun"
    $wintunCachePath = Join-Path ([IO.Path]::GetTempPath()) "porta-wintun-$wintunVersion.zip"
    if ((Test-Path -LiteralPath $wintunCachePath) -and ((Get-FileHash $wintunCachePath -Algorithm SHA256).Hash -eq $wintunSha256)) {
        Copy-Item -LiteralPath $wintunCachePath -Destination $wintunZip -Force
    } else {
        $downloaded = $false
        $lastErr = $null
        for ($attempt = 1; $attempt -le 4; $attempt++) {
            try {
                if ($attempt -le 2) {
                    Invoke-WebRequest -Uri $wintunUrl -OutFile $wintunZip
                } else {
                    & curl.exe --fail --silent --show-error --location --retry 2 --output $wintunZip $wintunUrl
                    if ($LASTEXITCODE -ne 0) {
                        throw "curl.exe failed with exit code $LASTEXITCODE"
                    }
                }
                if ((Test-Path -LiteralPath $wintunZip) -and ((Get-FileHash $wintunZip -Algorithm SHA256).Hash -eq $wintunSha256)) {
                    $downloaded = $true
                    break
                }
                $lastErr = "Wintun archive checksum mismatch on attempt $attempt"
            } catch {
                $lastErr = $_.Exception.Message
            }
            if (Test-Path -LiteralPath $wintunZip) {
                Remove-Item -LiteralPath $wintunZip -Force -ErrorAction SilentlyContinue
            }
            if ($attempt -lt 4) {
                Start-Sleep -Seconds ($attempt * 3)
            }
        }
        if (-not $downloaded) {
            throw "Failed to download verified Wintun archive: $lastErr"
        }
        Copy-Item -LiteralPath $wintunZip -Destination $wintunCachePath -Force -ErrorAction SilentlyContinue
    }
    if ((Get-FileHash $wintunZip -Algorithm SHA256).Hash -ne $wintunSha256) {
        throw "Wintun archive checksum mismatch"
    }
    New-Item -ItemType Directory -Path $wintunDir -Force | Out-Null
    Expand-Archive -LiteralPath $wintunZip -DestinationPath $wintunDir
    $wintunDll = Join-Path $wintunDir "wintun\bin\$wintunBinSubdir\wintun.dll"
    if ((Get-FileHash $wintunDll -Algorithm SHA256).Hash -ne $wintunDllSha256) {
        throw "Extracted wintun.dll ($Arch) checksum mismatch"
    }
    Copy-Item -LiteralPath $wintunDll -Destination (Join-Path $stageDir "wintun.dll")

    if ($CliOnly) {
        if (Test-Path -LiteralPath $OutputZip) {
            Remove-Item -LiteralPath $OutputZip -Force
        }
        Compress-Archive -Path (Join-Path $stageDir "*") -DestinationPath $OutputZip -CompressionLevel Optimal
    } else {
        foreach ($requiredData in @("data\icudtl.dat", "data\app.so", "data\flutter_assets")) {
            $fullDataPath = Join-Path $stageDir $requiredData
            if (-not (Test-Path -LiteralPath $fullDataPath)) {
                throw "Flutter Windows release bundle is missing required asset: $requiredData"
            }
        }

        $previousWintunEnv = $env:PORTA_WINTUN_DLL_SHA256
        $env:PORTA_WINTUN_DLL_SHA256 = $wintunDllSha256
        try {
            cargo run --manifest-path rust/Cargo.toml --locked --release `
                --package porta-windows-package -- $OutputZip $stageDir
            if ($LASTEXITCODE -ne 0) { throw "Windows packaging failed" }
        } finally {
            $env:PORTA_WINTUN_DLL_SHA256 = $previousWintunEnv
        }
    }
} finally {
    if ($createdStagingRoot -and (Test-Path -LiteralPath $stagingRoot)) {
        Remove-Item -LiteralPath $stagingRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
