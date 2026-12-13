<#
.SYNOPSIS
Builds the Windows Rust binaries, Flutter desktop UI, downloads and verifies
Wintun, and packages porta-client-windows-amd64.zip.
#>
[CmdletBinding()]
param(
    [string]$OutputZip = "porta-client-windows-amd64.zip",
    [string]$PackageDir = ""
)

$ErrorActionPreference = "Stop"

$wintunVersion = "0.14.1"
$wintunUrl = "https://www.wintun.net/builds/wintun-$wintunVersion.zip"
$wintunSha256 = "07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51"
$wintunDllSha256 = "E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE"

cargo build --manifest-path rust/Cargo.toml --locked --release `
    --target x86_64-pc-windows-msvc `
    --package porta-client-rust `
    --package porta-windows
if ($LASTEXITCODE -ne 0) { throw "Rust Windows build failed" }

Push-Location app
try {
    flutter pub get
    if ($LASTEXITCODE -ne 0) { throw "Flutter pub get failed" }
    flutter build windows --release
    if ($LASTEXITCODE -ne 0) { throw "Flutter Windows build failed" }
} finally {
    Pop-Location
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
    Copy-Item app\build\windows\x64\runner\Release\* -Destination $stageDir -Recurse -Force
    Copy-Item (Join-Path $cargoTargetDir "x86_64-pc-windows-msvc\release\porta_windows.dll") (Join-Path $stageDir "porta_windows.dll")
    Copy-Item (Join-Path $cargoTargetDir "x86_64-pc-windows-msvc\release\porta-client.exe") (Join-Path $stageDir "porta-cli.exe")

    $wintunZip = Join-Path $stagingRoot "wintun.zip"
    $wintunDir = Join-Path $stagingRoot "wintun"
    Invoke-WebRequest -Uri $wintunUrl -OutFile $wintunZip
    if ((Get-FileHash $wintunZip -Algorithm SHA256).Hash -ne $wintunSha256) {
        throw "Wintun archive checksum mismatch"
    }
    New-Item -ItemType Directory -Path $wintunDir -Force | Out-Null
    Expand-Archive -LiteralPath $wintunZip -DestinationPath $wintunDir
    $wintunDll = Join-Path $wintunDir "wintun\bin\amd64\wintun.dll"
    if ((Get-FileHash $wintunDll -Algorithm SHA256).Hash -ne $wintunDllSha256) {
        throw "Extracted wintun.dll checksum mismatch"
    }
    Copy-Item -LiteralPath $wintunDll -Destination (Join-Path $stageDir "wintun.dll")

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
} finally {
    if ($createdStagingRoot -and (Test-Path -LiteralPath $stagingRoot)) {
        Remove-Item -LiteralPath $stagingRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
