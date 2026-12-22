# Build the standalone executable for GitHub Releases. Does not publish.
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    $metadata = cargo metadata --no-deps --locked --format-version 1 | ConvertFrom-Json
    if ($LASTEXITCODE) { throw 'cargo metadata failed' }
    $version = ($metadata.packages | Where-Object name -eq 'rivet-ui').version
    if ($version -notmatch '^\d+\.\d+\.\d+$') { throw 'Expected a stable version' }
    if (-not (rustc -vV | Select-String '^host: x86_64-pc-windows-msvc$')) {
        throw 'Build with the x86_64-pc-windows-msvc toolchain'
    }
    cargo build --locked --release -p rivet-ui
    if ($LASTEXITCODE) { throw 'Build failed' }
    $binary = Get-Item (Join-Path $metadata.target_directory 'release\rivet-ui.exe')
    if ($binary.VersionInfo.FileVersion -ne "$version.0") { throw 'Wrong executable version' }
    New-Item -ItemType Directory -Force -Path dist | Out-Null
    $out = "dist\Rivetwall-$version-win64.exe"
    Copy-Item -LiteralPath $binary.FullName -Destination $out
    Get-FileHash -LiteralPath $out -Algorithm SHA256
} finally {
    Pop-Location
}
