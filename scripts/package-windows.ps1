<#
.SYNOPSIS
Builds the Windows Rust binaries, Flutter desktop UI, downloads and verifies
Wintun, and packages porta-client-windows-amd64.zip.
#>
[CmdletBinding()]
param(
    [string]$OutputZip = "porta-client-windows-amd64.zip",
    [string]$PackageDir = "package"
)

$ErrorActionPreference = "Stop"

$wintunVersion = "0.14.1"
$wintunUrl = "https://www.wintun.net/builds/wintun-$wintunVersion.zip"
$wintunSha256 = "07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51"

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

if (Test-Path -LiteralPath $PackageDir) {
    Remove-Item -LiteralPath $PackageDir -Recurse -Force
}
New-Item -ItemType Directory -Path $PackageDir -Force | Out-Null
$cargoTargetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { "rust\target" }
Copy-Item app\build\windows\x64\runner\Release\* -Destination $PackageDir -Recurse -Force
Copy-Item (Join-Path $cargoTargetDir "x86_64-pc-windows-msvc\release\porta_windows.dll") (Join-Path $PackageDir "porta_windows.dll")
Copy-Item (Join-Path $cargoTargetDir "x86_64-pc-windows-msvc\release\porta-client.exe") (Join-Path $PackageDir "porta-cli.exe")

$wintunZip = "wintun.zip"
$wintunDir = "wintun"
try {
    Invoke-WebRequest -Uri $wintunUrl -OutFile $wintunZip
    if ((Get-FileHash $wintunZip -Algorithm SHA256).Hash -ne $wintunSha256) {
        throw "Wintun archive checksum mismatch"
    }
    if (Test-Path -LiteralPath $wintunDir) {
        Remove-Item -LiteralPath $wintunDir -Recurse -Force
    }
    Expand-Archive $wintunZip -DestinationPath $wintunDir
    Copy-Item (Join-Path $wintunDir "wintun\bin\amd64\wintun.dll") (Join-Path $PackageDir "wintun.dll")
} finally {
    Remove-Item -LiteralPath $wintunZip -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $wintunDir -Recurse -Force -ErrorAction SilentlyContinue
}

foreach ($requiredData in @("data\icudtl.dat", "data\app.so", "data\flutter_assets")) {
    $fullDataPath = Join-Path $PackageDir $requiredData
    if (-not (Test-Path -LiteralPath $fullDataPath)) {
        throw "Flutter Windows release bundle is missing required asset: $requiredData"
    }
}

cargo run --manifest-path rust/Cargo.toml --locked --release `
    --package porta-windows-package -- $OutputZip $PackageDir
if ($LASTEXITCODE -ne 0) { throw "Windows packaging failed" }
