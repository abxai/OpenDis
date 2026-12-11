$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    if (-not (Get-Command "link.exe" -ErrorAction SilentlyContinue)) {
        $vcvars = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
        if (Test-Path $vcvars) {
            cmd /c "`"$vcvars`" >nul && set" | ForEach-Object {
                if ($_ -match "^([^=]+)=(.*)$") {
                    [System.Environment]::SetEnvironmentVariable($matches[1], $matches[2], "Process")
                }
            }
        }
    }

    cargo test -p drover-core -p drover-win-cli
    if ($LASTEXITCODE -ne 0) { throw "core/cli tests failed" }

    # Build version.dll first so drover-direct-gui embeds the latest release DLL.
    cargo build --release -p drover-win-dll
    if ($LASTEXITCODE -ne 0) { throw "drover-win-dll release build failed" }

    cargo build --release -p drover-win-cli -p drover-win-gui
    if ($LASTEXITCODE -ne 0) { throw "drover-win-cli / drover-win-gui release build failed" }

    cargo test --release -p drover-win-gui
    if ($LASTEXITCODE -ne 0) { throw "drover-win-gui tests failed" }

    Write-Host "Built Windows artifacts:"
    Write-Host "  target\release\version.dll"
    Write-Host "  target\release\opendis-cli.exe"
    Write-Host "  target\release\OpenDis.exe"
} finally {
    Pop-Location
}
