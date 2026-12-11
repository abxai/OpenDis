use drover_win_cli::{
    find_app_dirs, install_bytes, local_app_data_dir, uninstall_dirs, Channel,
};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn locate_dll(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p);
        }
        return Err(format!("specified DLL not found: {}", p.display()));
    }

    let mut candidates = Vec::new();
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("version.dll"));
        }
    }
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd.join("target").join("release").join("version.dll"));
        candidates.push(cwd.join("target").join("debug").join("version.dll"));
        candidates.push(cwd.join("version.dll"));
    }

    for c in &candidates {
        if c.is_file() {
            return Ok(c.clone());
        }
    }

    Err(format!(
        "could not locate version.dll (checked: {}). Pass --dll <path> or build with `cargo build --release -p drover-win-dll`.",
        candidates
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

fn cmd_status(base: &Path, channel: Channel) -> i32 {
    let dirs = find_app_dirs(base, channel, None);
    if dirs.is_empty() {
        println!("No Discord app-* directories found under {}.", base.display());
        return 0;
    }

    for d in dirs {
        let mut tags = Vec::new();
        tags.push(if d.has_version_dll() {
            "version.dll: INSTALLED"
        } else {
            "version.dll: missing"
        });
        if d.has_drover_ini {
            tags.push("legacy drover.ini: present");
        }
        if d.has_drover_packet_bin {
            tags.push("drover-packet.bin: present");
        }
        println!(
            "[{}] {} -> {}",
            d.channel_name,
            d.app_dir.display(),
            tags.join(", ")
        );
    }
    0
}

fn cmd_install(base: &Path, dll_path: &Path, channel: Channel, clean_legacy: bool) -> i32 {
    let bytes = match fs::read(dll_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Failed to read {}: {e}", dll_path.display());
            return 1;
        }
    };
    let report = install_bytes(base, &bytes, channel, clean_legacy);
    for msg in &report.messages {
        println!("{msg}");
    }
    for err in &report.errors {
        eprintln!("{err}");
    }
    if report.dirs_found == 0 || report.failed > 0 {
        1
    } else {
        0
    }
}

fn cmd_uninstall(base: &Path, channel: Channel) -> i32 {
    let report = uninstall_dirs(base, channel, false);
    for msg in &report.messages {
        println!("{msg}");
    }
    for err in &report.errors {
        eprintln!("{err}");
    }
    if report.failed > 0 { 1 } else { 0 }
}

fn print_usage() {
    println!(
        "opendis-cli — OpenDis Direct-Mode installer for Discord (Windows)\n\
         \n\
         USAGE:\n\
           opendis-cli status [--channel stable|canary|ptb|all]\n\
           opendis-cli install [--dll <path>] [--channel stable|canary|ptb|all] [--clean-legacy]\n\
           opendis-cli uninstall [--channel stable|canary|ptb|all]"
    );
}

fn run() -> i32 {
    let mut args = env::args().skip(1);
    let Some(subcmd) = args.next() else {
        print_usage();
        return 0;
    };

    if subcmd == "-h" || subcmd == "--help" || subcmd == "help" {
        print_usage();
        return 0;
    }

    let mut channel = Channel::All;
    let mut dll: Option<PathBuf> = None;
    let mut clean_legacy = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--channel" => {
                let Some(val) = args.next() else {
                    eprintln!("--channel requires a value");
                    return 2;
                };
                match Channel::parse(&val) {
                    Ok(c) => channel = c,
                    Err(e) => {
                        eprintln!("{e}");
                        return 2;
                    }
                }
            }
            "--dll" => {
                let Some(val) = args.next() else {
                    eprintln!("--dll requires a path");
                    return 2;
                };
                dll = Some(PathBuf::from(val));
            }
            "--clean-legacy" => {
                clean_legacy = true;
            }
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                return 2;
            }
        }
    }

    let base = match local_app_data_dir() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };

    match subcmd.as_str() {
        "status" => cmd_status(&base, channel),
        "install" => match locate_dll(dll) {
            Ok(dll_path) => cmd_install(&base, &dll_path, channel, clean_legacy),
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        "uninstall" => cmd_uninstall(&base, channel),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_install_status_uninstall_in_temp_dir() {
        let root = env::temp_dir().join(format!("drover-cli-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        let app_dir = root.join("Discord").join("app-1.0.9999");
        fs::create_dir_all(&app_dir).unwrap();
        fs::write(app_dir.join("Discord.exe"), b"stub").unwrap();
        fs::write(app_dir.join("drover.ini"), b"[drover]\nproxy =\n").unwrap();

        let fake_dll = root.join("version.dll");
        fs::write(&fake_dll, b"dll-bytes").unwrap();

        assert_eq!(cmd_install(&root, &fake_dll, Channel::Stable, false), 0);
        let dirs = find_app_dirs(&root, Channel::All, None);
        assert_eq!(dirs.len(), 1);
        assert!(dirs[0].has_version_dll());
        assert!(dirs[0].has_drover_ini);

        assert_eq!(cmd_uninstall(&root, Channel::Stable), 0);
        let dirs_after = find_app_dirs(&root, Channel::All, None);
        assert!(!dirs_after[0].has_version_dll());

        let _ = fs::remove_dir_all(&root);
    }
}
