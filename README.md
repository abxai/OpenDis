# OpenDis

A streamlined, **Direct-Mode-only** port of [hdrover/discord-drover](https://github.com/hdrover/discord-drover) for **Windows**, **Linux / CachyOS**, and **Android**, sharing the core UDP IP-Discovery detection and decoy burst logic in Rust.

**Download Prebuilt Binaries:** Grab the latest `OpenDis.exe` (Windows), `OpenDis-debug.apk` (Android), and `opendis-linux-x86_64.tar.gz` (Linux / CachyOS) from [GitHub Releases](https://github.com/abxai/OpenDis/releases).

Unlike full proxy/VPN solutions, Direct Mode never routes your traffic through a remote server. On the first outgoing UDP packet of a voice flow matching Discord's **74-byte UDP IP Discovery** handshake (excluding DNS port 53), it transmits:

1. The 1200-byte QUIC Initial decoy payload (`assets/drover-packet.bin`, embedded directly into the binaries)
2. `[0x00]` (1-byte decoy)
3. `[0x01]` (1-byte decoy)
4. A `50 ms` pause
5. The real 74-byte IP Discovery packet (with all subsequent voice packets forwarded directly at native latency)

---

## Workspace Structure

- `crates/drover-core` — Shared zero-dependency Rust crate containing the embedded decoy asset, IP-Discovery packet detection, IPv4/UDP/TCP header parsing, and IPv4+UDP checksum builder.
- `crates/drover-win-dll` — Windows `version.dll` proxy shim (forwards all 17 system `version.dll` exports to `%SystemRoot%\System32\version.dll`) that hooks `ws2_32.dll` (`socket`, `WSASocketA`, `WSASocketW`, `sendto`, `WSASendTo`) and `kernel32.dll` (`CreateProcessW` for auto-propagating across Discord `app-*` updates).
- `crates/drover-win-cli` — Zero-dependency Windows CLI (`opendis-cli.exe`) and shared installer logic to inspect, install, or uninstall `version.dll`.
- `crates/drover-win-gui` — Standalone dark-mode Windows GUI installer (`OpenDis.exe`) with `version.dll` and the OpenDis icon embedded inside it.
- `crates/drover-android-jni` — Native Rust packet engine (`libdrover_direct.so`) for Android's `VpnService` TUN fd: per-flow UDP NAT with `VpnService.protect()` + Direct-Mode decoy burst, plus a transparent `smoltcp` userspace TCP relay.
- `crates/drover-linux-preload` — Zero-root Linux `LD_PRELOAD` shared library (`libopendis.so`) that intercepts `socket`, `close`, `sendto`, `sendmsg`, `sendmmsg`, and `send` to inject the Direct-Mode UDP decoy burst before Discord's 74-byte IP Discovery packet.
- `crates/drover-linux-cli` — Static Linux installer & launcher CLI (`opendis`) that patches native `.desktop` launchers, Flatpak overrides, and wraps commands with `LD_PRELOAD`.
- `packaging/arch/` & `packaging/linux/` — CachyOS / Arch Linux `PKGBUILD` (`makepkg -si`) and universal `install.sh`.
- `dist/linux-x86_64/` — Prebuilt x86_64 Linux `libopendis.so` and static `opendis` binary.
- `android/` — Android Kotlin app (`OpenDis`, package `com.drover.direct`) that scopes the local `VpnService` **strictly to installed Discord apps** (`com.discord`, `com.discord.beta`, `com.discord.canary`, `com.aliucord`), includes a Quick Settings tile, and displays live packet/desync stats.

---

## Windows Build & Usage

### Build (requires Rust MSVC + Visual Studio Build Tools)

```powershell
.\scripts\build-windows.ps1
```

Outputs:
- `target\release\OpenDis.exe` (standalone single-file dark-mode GUI — embeds `version.dll`)
- `target\release\opendis-cli.exe` (CLI installer)
- `target\release\version.dll` (Direct-Mode DLL)

### Install / Status / Uninstall

**Option A — Single-File GUI:**
Double-click `target\release\OpenDis.exe`, inspect detected Discord installations, and click **Install OpenDis** (or **Uninstall**).

**Option B — CLI:**
1. Close Discord completely (including the system tray icon).
2. Check detected Discord `app-*` folders:
   ```powershell
   .\target\release\opendis-cli.exe status
   ```
3. Install `version.dll` (uses `target\release\version.dll` automatically, or pass `--dll <path>`):
   ```powershell
   .\target\release\opendis-cli.exe install
   ```
   - Optional flags: `--channel stable|canary|ptb|all`, `--clean-legacy` (removes old `drover.ini` / `drover-packet.bin`).
4. To remove:
   ```powershell
   .\target\release\opendis-cli.exe uninstall
   ```

---

## Android Build & Sideloading

### Prerequisites
- Rust targets: `rustup target add aarch64-linux-android x86_64-linux-android`
- Android SDK + Android NDK (tested with NDK `29.0.14206865`)
- JDK 17 or 21 (if your default `JAVA_HOME` is JDK 24+, point `JAVA_HOME` to Android Studio's JBR, e.g. `C:\Program Files\Android\Android Studio\jbr`)

### Build Native `.so` + Debug APK

```powershell
# 1. Cross-compile libdrover_direct.so into android/app/src/main/jniLibs/
.\scripts\build-android-jni.ps1

# 2. Build the debug APK
$env:JAVA_HOME = "C:\Program Files\Android\Android Studio\jbr"
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
cd android
.\gradlew.bat :app:assembleDebug --no-daemon
```

Output APK: `android\app\build\outputs\apk\debug\OpenDis-debug.apk`

### Sideload on Phone

```powershell
adb install -r android\app\build\outputs\apk\debug\OpenDis-debug.apk
```

---

## Linux & CachyOS (Arch Linux)

Zero root required (`LD_PRELOAD` hook on Discord's process — no system-wide VPN or proxy).

### Option A — 1-Command Quick Install (Recommended for Beginners)

No Git or Rust toolchain required. Downloads the latest prebuilt release into `~/.local/bin` and automatically patches your Discord / Vesktop / Flatpak launchers:

```bash
curl -fsSL https://raw.githubusercontent.com/abxai/OpenDis/main/packaging/linux/install.sh | bash
```

Then **fully quit Discord** (right-click the system tray icon -> Quit) and reopen Discord normally.

To uninstall later:

```bash
curl -fsSL https://raw.githubusercontent.com/abxai/OpenDis/main/packaging/linux/install.sh | bash -s -- --uninstall
```

### Option B — CachyOS / Arch Package (`makepkg -si`)

If you prefer a native `pacman` package built from source:

```bash
sudo pacman -S --needed git base-devel rust
git clone https://github.com/abxai/OpenDis.git
cd OpenDis/packaging/arch
makepkg -si
opendis install
```

This installs `/usr/lib/libopendis.so`, `/usr/bin/opendis`, the **OpenDis (Discord)** menu entry, and patches your user Discord/Vesktop/Flatpak launchers cleanly.

### Verify, Debug, or Launch Manually

```bash
opendis status                     # Check detected Discord/Flatpak clients and patch status
opendis run discord                # Launch Discord directly with OpenDis
OPENDIS_DEBUG=1 opendis run discord  # Launch with debug logging enabled
```

### Supported Linux Discord Clients
- Native packages: `discord`, `discord-ptb`, `discord-canary`, `vesktop`, `armcord`
- Flatpak: `com.discordapp.Discord`, `com.discordapp.DiscordCanary`, `dev.vencord.Vesktop`
- Optional custom decoy payload: set `OPENDIS_PACKET_FILE=/path/to/drover-packet.bin` or place `~/.config/opendis/drover-packet.bin`.
- To remove user launcher patches & overrides: `opendis uninstall` (or `sudo pacman -R opendis` if installed via `makepkg`).

