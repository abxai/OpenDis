mod desktop;
mod gateway;
mod nfqueue;

use desktop::{is_managed_desktop_entry, patch_desktop_entry};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const DESKTOP_FILES: [&str; 5] = [
    "discord.desktop",
    "discord-ptb.desktop",
    "discord-canary.desktop",
    "vesktop.desktop",
    "armcord.desktop",
];

const NATIVE_BINS: [&str; 5] = [
    "discord",
    "discord-ptb",
    "discord-canary",
    "vesktop",
    "armcord",
];

const FLATPAK_IDS: [&str; 3] = [
    "com.discordapp.Discord",
    "com.discordapp.DiscordCanary",
    "dev.vencord.Vesktop",
];

const SYSTEM_LIB_PATH: &str = "/usr/lib/libopendis.so";

fn home_dir() -> Result<PathBuf, String> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "HOME environment variable is not set".to_string())
}

fn user_lib_path(home: &Path) -> PathBuf {
    home.join(".local")
        .join("lib")
        .join("opendis")
        .join("libopendis.so")
}

fn user_apps_dir(home: &Path) -> PathBuf {
    home.join(".local").join("share").join("applications")
}

fn user_bin_wrapper(home: &Path) -> PathBuf {
    home.join(".local").join("bin").join("opendis-discord")
}

fn locate_lib(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p);
        }
        return Err(format!("specified library not found: {}", p.display()));
    }

    let mut candidates = Vec::new();
    candidates.push(PathBuf::from(SYSTEM_LIB_PATH));
    if let Ok(home) = home_dir() {
        candidates.push(user_lib_path(&home));
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("libopendis.so"));
        }
    }
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd.join("dist").join("linux-x86_64").join("libopendis.so"));
        candidates.push(
            cwd.join("target")
                .join("x86_64-unknown-linux-gnu")
                .join("release")
                .join("libopendis.so"),
        );
        candidates.push(cwd.join("target").join("release").join("libopendis.so"));
        candidates.push(cwd.join("libopendis.so"));
    }

    for c in &candidates {
        if c.is_file() {
            return Ok(c.clone());
        }
    }

    Err(format!(
        "could not locate libopendis.so (checked: {}). Pass --lib <path>.",
        candidates
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

fn find_system_desktop_files() -> Vec<PathBuf> {
    let search_dirs = [
        Path::new("/usr/share/applications"),
        Path::new("/usr/local/share/applications"),
    ];
    let mut found = Vec::new();
    for name in DESKTOP_FILES {
        for dir in search_dirs {
            let p = dir.join(name);
            if p.is_file() {
                found.push(p);
                break;
            }
        }
    }
    found
}

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let p = dir.join(bin);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn find_installed_flatpaks() -> Vec<&'static str> {
    if find_in_path("flatpak").is_none() {
        return Vec::new();
    }
    FLATPAK_IDS
        .iter()
        .copied()
        .filter(|id| {
            Command::new("flatpak")
                .args(["info", id])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        })
        .collect()
}

fn set_executable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            let _ = fs::set_permissions(path, perms);
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn cmd_status() -> i32 {
    println!("OpenDis Linux Status");
    println!("--------------------");

    match locate_lib(None) {
        Ok(p) => println!("Preload library : {}", p.display()),
        Err(_) => println!("Preload library : NOT FOUND"),
    }

    let bins: Vec<&str> = NATIVE_BINS
        .iter()
        .copied()
        .filter(|b| find_in_path(b).is_some())
        .collect();
    println!(
        "Native binaries : {}",
        if bins.is_empty() {
            "none found in PATH".to_string()
        } else {
            bins.join(", ")
        }
    );

    let sys_desktops = find_system_desktop_files();
    if sys_desktops.is_empty() {
        println!("Desktop entries : none found in /usr/share/applications");
    } else {
        for p in &sys_desktops {
            println!("Desktop entry   : {}", p.display());
        }
    }

    if let Ok(home) = home_dir() {
        let apps = user_apps_dir(&home);
        let mut overrides = Vec::new();
        for name in DESKTOP_FILES {
            let p = apps.join(name);
            if let Ok(c) = fs::read_to_string(&p) {
                if is_managed_desktop_entry(&c) {
                    overrides.push(p.display().to_string());
                }
            }
        }
        println!(
            "User overrides  : {}",
            if overrides.is_empty() {
                "none installed".to_string()
            } else {
                overrides.join(", ")
            }
        );
    }

    let flatpaks = find_installed_flatpaks();
    println!(
        "Flatpak apps    : {}",
        if flatpaks.is_empty() {
            "none detected".to_string()
        } else {
            flatpaks.join(", ")
        }
    );

    gateway::print_status();

    0
}

fn cmd_install(explicit_lib: Option<PathBuf>) -> i32 {
    let src_lib = match locate_lib(explicit_lib) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let home = match home_dir() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };

    // Prefer system /usr/lib/libopendis.so directly if installed by pacman/PKGBUILD,
    // otherwise copy into ~/.local/lib/opendis/libopendis.so.
    let active_lib = if src_lib == Path::new(SYSTEM_LIB_PATH) {
        src_lib.clone()
    } else {
        let dst = user_lib_path(&home);
        if let Some(parent) = dst.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                eprintln!("Failed to create {}: {e}", parent.display());
                return 1;
            }
        }
        if src_lib != dst {
            if let Err(e) = fs::copy(&src_lib, &dst) {
                eprintln!(
                    "Failed to copy {} to {}: {e}",
                    src_lib.display(),
                    dst.display()
                );
                return 1;
            }
            set_executable(&dst);
            println!("Installed {}", dst.display());
        } else {
            println!("Using {}", dst.display());
        }
        dst
    };

    let lib_str = active_lib.to_string_lossy().to_string();
    let apps_dir = user_apps_dir(&home);
    if let Err(e) = fs::create_dir_all(&apps_dir) {
        eprintln!("Failed to create {}: {e}", apps_dir.display());
        return 1;
    }

    let sys_desktops = find_system_desktop_files();
    for src_desktop in &sys_desktops {
        let Some(name) = src_desktop.file_name() else {
            continue;
        };
        let Ok(contents) = fs::read_to_string(src_desktop) else {
            continue;
        };
        let patched = patch_desktop_entry(&contents, &lib_str);
        let dst = apps_dir.join(name);
        match fs::write(&dst, patched) {
            Ok(()) => println!("Patched launcher {}", dst.display()),
            Err(e) => eprintln!("Failed to write {}: {e}", dst.display()),
        }
    }

    // Configure Flatpak Discord overrides if present
    let flatpaks = find_installed_flatpaks();
    if let Some(lib_parent) = active_lib.parent() {
        let fs_arg = format!("--filesystem={}:ro", lib_parent.display());
        let env_arg = format!("--env=LD_PRELOAD={lib_str}");
        for id in &flatpaks {
            match Command::new("flatpak")
                .args(["override", "--user", &fs_arg, &env_arg, id])
                .status()
            {
                Ok(s) if s.success() => println!("Configured Flatpak override for {id}"),
                Ok(s) => eprintln!("flatpak override for {id} exited with {s}"),
                Err(e) => eprintln!("Failed to run flatpak override for {id}: {e}"),
            }
        }
    }

    // Install convenience wrapper ~/.local/bin/opendis-discord
    let target_bin = NATIVE_BINS
        .iter()
        .copied()
        .find(|b| find_in_path(b).is_some())
        .unwrap_or("discord");
    let wrapper = user_bin_wrapper(&home);
    if let Some(parent) = wrapper.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let script = format!("#!/bin/sh\nexec env LD_PRELOAD=\"{lib_str}\" {target_bin} \"$@\"\n");
    if let Err(e) = fs::write(&wrapper, script) {
        eprintln!("Failed to write {}: {e}", wrapper.display());
    } else {
        set_executable(&wrapper);
        println!("Created launcher {}", wrapper.display());
    }

    if find_in_path("update-desktop-database").is_some() {
        let _ = Command::new("update-desktop-database")
            .arg(&apps_dir)
            .status();
    }

    println!("\nOpenDis is ready. Restart Discord completely (including tray) to activate.");
    0
}

fn cmd_uninstall() -> i32 {
    let home = match home_dir() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };

    let apps_dir = user_apps_dir(&home);
    if let Ok(entries) = fs::read_dir(&apps_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            if let Ok(contents) = fs::read_to_string(&p) {
                if is_managed_desktop_entry(&contents) {
                    if fs::remove_file(&p).is_ok() {
                        println!("Removed {}", p.display());
                    }
                }
            }
        }
    }

    for id in find_installed_flatpaks() {
        let _ = Command::new("flatpak")
            .args(["override", "--user", "--unset-env=LD_PRELOAD", id])
            .status();
        println!("Cleared Flatpak LD_PRELOAD override for {id}");
    }

    let ulib = user_lib_path(&home);
    if ulib.is_file() && fs::remove_file(&ulib).is_ok() {
        println!("Removed {}", ulib.display());
        if let Some(parent) = ulib.parent() {
            let _ = fs::remove_dir(parent);
        }
    }

    let wrapper = user_bin_wrapper(&home);
    if wrapper.is_file() && fs::remove_file(&wrapper).is_ok() {
        println!("Removed {}", wrapper.display());
    }

    if find_in_path("update-desktop-database").is_some() {
        let _ = Command::new("update-desktop-database")
            .arg(&apps_dir)
            .status();
    }

    println!("OpenDis user hooks removed.");
    0
}

fn ld_preload_safe_path(lib: &Path) -> String {
    let raw = lib.to_string_lossy().to_string();
    if !raw.chars().any(char::is_whitespace) {
        return raw;
    }

    #[cfg(unix)]
    {
        let abs = fs::canonicalize(lib).unwrap_or_else(|_| lib.to_path_buf());
        let link_dir = PathBuf::from("/tmp/opendis-preload");
        if fs::create_dir_all(&link_dir).is_ok() {
            let link_path = link_dir.join("libopendis.so");
            let _ = fs::remove_file(&link_path);
            if std::os::unix::fs::symlink(&abs, &link_path).is_ok() {
                return link_path.to_string_lossy().to_string();
            }
        }
    }

    raw
}

fn cmd_run(cmd_args: Vec<String>) -> i32 {
    let lib = match locate_lib(None) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };

    let program = cmd_args
        .first()
        .cloned()
        .unwrap_or_else(|| "discord".to_string());
    let rest = if cmd_args.len() > 1 {
        &cmd_args[1..]
    } else {
        &[]
    };

    let lib_str = ld_preload_safe_path(&lib);
    let new_preload = match env::var("LD_PRELOAD") {
        Ok(existing) if !existing.trim().is_empty() => format!("{lib_str}:{existing}"),
        _ => lib_str,
    };

    let mut command = Command::new(&program);
    command.args(rest).env("LD_PRELOAD", new_preload);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = command.exec();
        eprintln!("Failed to exec '{program}': {err}");
        return 127;
    }

    #[cfg(not(unix))]
    {
        match command.status() {
            Ok(s) => s.code().unwrap_or(1),
            Err(e) => {
                eprintln!("Failed to run '{program}': {e}");
                127
            }
        }
    }
}

fn cmd_ps5(args: Vec<String>) -> i32 {
    let mut opts = gateway::Options {
        iface: None,
        queue: gateway::DEFAULT_QUEUE,
        packet_file: None,
        verbose: env::var_os("OPENDIS_DEBUG").is_some(),
    };
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "stop" => return gateway::cmd_ps5_stop(),
            "--iface" | "-i" => match it.next() {
                Some(v) => opts.iface = Some(v),
                None => {
                    eprintln!("--iface requires an interface name (e.g. wlan0)");
                    return 2;
                }
            },
            "--queue" => match it.next().and_then(|v| v.parse().ok()) {
                Some(q) => opts.queue = q,
                None => {
                    eprintln!("--queue requires a number between 0 and 65535");
                    return 2;
                }
            },
            "--packet" => match it.next() {
                Some(v) => opts.packet_file = Some(PathBuf::from(v)),
                None => {
                    eprintln!("--packet requires a file path");
                    return 2;
                }
            },
            "-v" | "--verbose" => opts.verbose = true,
            other => {
                eprintln!("Unknown argument: {other}");
                return 2;
            }
        }
    }
    gateway::cmd_ps5(opts)
}

fn print_usage() {
    println!(
        "opendis — OpenDis Direct-Mode Discord voice bypass for Linux / CachyOS\n\
         \n\
         USAGE:\n\
           opendis status\n\
           opendis install [--lib <path/to/libopendis.so>]\n\
           opendis uninstall\n\
           opendis run [command [args...]]\n\
         \n\
         PS5 / CONSOLE (connected to this PC's Wi-Fi hotspot, needs root):\n\
           sudo opendis ps5 [--iface <wifi-iface>] [--queue <n>] [--packet <file>] [-v]\n\
           sudo opendis ps5 stop      remove leftover firewall rules"
    );
}

fn run() -> i32 {
    let mut args = env::args().skip(1);
    let Some(subcmd) = args.next() else {
        print_usage();
        return 0;
    };

    match subcmd.as_str() {
        "-h" | "--help" | "help" => {
            print_usage();
            0
        }
        "status" => cmd_status(),
        "install" => {
            let mut explicit_lib: Option<PathBuf> = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--lib" => {
                        let Some(v) = args.next() else {
                            eprintln!("--lib requires a path");
                            return 2;
                        };
                        explicit_lib = Some(PathBuf::from(v));
                    }
                    other => {
                        eprintln!("Unknown argument: {other}");
                        return 2;
                    }
                }
            }
            cmd_install(explicit_lib)
        }
        "uninstall" => cmd_uninstall(),
        "run" => cmd_run(args.collect()),
        "ps5" | "console" | "gateway" => cmd_ps5(args.collect()),
        other => {
            eprintln!("Unknown subcommand: {other}");
            print_usage();
            2
        }
    }
}

fn main() -> ExitCode {
    ExitCode::from(run() as u8)
}
