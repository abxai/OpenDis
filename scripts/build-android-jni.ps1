param(
    [string]$NdkPath = ""
)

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
    if (-not $NdkPath) {
        $sdkRoot = if ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT } elseif ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { Join-Path $env:LOCALAPPDATA "Android\Sdk" }
        $ndkParent = Join-Path $sdkRoot "ndk"
        if (-not (Test-Path $ndkParent)) {
            throw "Android NDK not found under $ndkParent. Pass -NdkPath <path>."
        }
        $latestNdk = Get-ChildItem $ndkParent -Directory | Sort-Object Name -Descending | Select-Object -First 1
        if (-not $latestNdk) {
            throw "No NDK versions found in $ndkParent"
        }
        $NdkPath = $latestNdk.FullName
    }

    $llvmBin = Join-Path $NdkPath "toolchains\llvm\prebuilt\windows-x86_64\bin"
    if (-not (Test-Path $llvmBin)) {
        throw "NDK LLVM toolchain not found at $llvmBin"
    }

    $env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = Join-Path $llvmBin "aarch64-linux-android26-clang.cmd"
    $env:CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER = Join-Path $llvmBin "x86_64-linux-android26-clang.cmd"
    $env:CC_aarch64_linux_android = $env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER
    $env:CC_x86_64_linux_android = $env:CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER
    $env:AR_aarch64_linux_android = Join-Path $llvmBin "llvm-ar.exe"
    $env:AR_x86_64_linux_android = Join-Path $llvmBin "llvm-ar.exe"

    Write-Host "Using NDK: $NdkPath"

    cargo build --release -p drover-android-jni --target aarch64-linux-android
    if ($LASTEXITCODE -ne 0) { throw "aarch64-linux-android build failed" }

    cargo build --release -p drover-android-jni --target x86_64-linux-android
    if ($LASTEXITCODE -ne 0) { throw "x86_64-linux-android build failed" }

    $armDst = Join-Path $repoRoot "android\app\src\main\jniLibs\arm64-v8a"
    $x64Dst = Join-Path $repoRoot "android\app\src\main\jniLibs\x86_64"
    New-Item -ItemType Directory -Force -Path $armDst, $x64Dst | Out-Null

    Copy-Item (Join-Path $repoRoot "target\aarch64-linux-android\release\libdrover_direct.so") (Join-Path $armDst "libdrover_direct.so") -Force
    Copy-Item (Join-Path $repoRoot "target\x86_64-linux-android\release\libdrover_direct.so") (Join-Path $x64Dst "libdrover_direct.so") -Force

    Write-Host "Copied libdrover_direct.so to arm64-v8a and x86_64 jniLibs."
} finally {
    Pop-Location
}
