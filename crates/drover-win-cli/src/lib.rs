use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    Stable,
    Canary,
    Ptb,
    All,
}

impl Channel {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "stable" | "discord" => Ok(Self::Stable),
            "canary" => Ok(Self::Canary),
            "ptb" => Ok(Self::Ptb),
            "all" => Ok(Self::All),
            other => Err(format!(
                "unknown channel '{other}' (expected: stable, canary, ptb, or all)"
            )),
        }
    }

    pub fn folder_names(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Stable => &[("Discord", "Discord.exe")],
            Self::Canary => &[("DiscordCanary", "DiscordCanary.exe")],
            Self::Ptb => &[("DiscordPTB", "DiscordPTB.exe")],
            Self::All => &[
                ("Discord", "Discord.exe"),
                ("DiscordCanary", "DiscordCanary.exe"),
                ("DiscordPTB", "DiscordPTB.exe"),
            ],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallState {
    NotInstalled,
    InstalledCurrent,
    InstalledOther,
}

#[derive(Debug, Clone)]
pub struct AppDirInfo {
    pub channel_name: String,
    pub app_dir: PathBuf,
    pub install_state: InstallState,
    pub has_drover_ini: bool,
    pub has_drover_packet_bin: bool,
}

impl AppDirInfo {
    pub fn has_version_dll(&self) -> bool {
        self.install_state != InstallState::NotInstalled
    }
}

#[derive(Debug, Default)]
pub struct OperationReport {
    pub dirs_found: usize,
    pub succeeded: usize,
    pub skipped: usize,
    pub failed: usize,
    pub locked_by_discord: bool,
    pub messages: Vec<String>,
    pub errors: Vec<String>,
}

fn is_msix_virtualized_local_appdata(p: &Path) -> bool {
    let lower = p.to_string_lossy().to_ascii_lowercase().replace('/', "\\");
    lower.contains("\\appdata\\local\\packages\\") && lower.contains("\\localcache\\local")
}

fn strip_msix_packages_suffix(p: &Path) -> Option<PathBuf> {
    let raw = p.to_string_lossy();
    let lower = raw.to_ascii_lowercase().replace('/', "\\");
    let needle = "\\appdata\\local\\packages\\";
    let idx = lower.find(needle)?;
    let prefix_len = idx + "\\appdata\\local".len();
    Some(PathBuf::from(&raw[..prefix_len]))
}

pub fn resolve_local_app_data(
    userprofile: Option<&Path>,
    localappdata: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Some(local) = localappdata.filter(|p| !p.as_os_str().is_empty()) {
        if !is_msix_virtualized_local_appdata(local) {
            return Ok(local.to_path_buf());
        }
        if let Some(up) = userprofile.filter(|p| !p.as_os_str().is_empty()) {
            return Ok(up.join("AppData").join("Local"));
        }
        if let Some(unwrapped) = strip_msix_packages_suffix(local) {
            return Ok(unwrapped);
        }
        return Ok(local.to_path_buf());
    }

    if let Some(up) = userprofile.filter(|p| !p.as_os_str().is_empty()) {
        return Ok(up.join("AppData").join("Local"));
    }

    Err("Neither LOCALAPPDATA nor USERPROFILE is set".to_string())
}

pub fn local_app_data_dir() -> Result<PathBuf, String> {
    let up = env::var_os("USERPROFILE").map(PathBuf::from);
    let local = env::var_os("LOCALAPPDATA").map(PathBuf::from);
    resolve_local_app_data(up.as_deref(), local.as_deref())
}

pub fn is_file_locked(err: &std::io::Error) -> bool {
    matches!(err.kind(), ErrorKind::PermissionDenied)
        || matches!(err.raw_os_error(), Some(5) | Some(32) | Some(33))
}

pub fn find_app_dirs(
    local_app_data: &Path,
    channel: Channel,
    expected_dll: Option<&[u8]>,
) -> Vec<AppDirInfo> {
    let mut results = Vec::new();
    for (folder, exe_name) in channel.folder_names() {
        let base = local_app_data.join(folder);
        let Ok(entries) = fs::read_dir(&base) else {
            continue;
        };
        let mut dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_dir()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.len() >= 4 && n[..4].eq_ignore_ascii_case("app-"))
                        .unwrap_or(false)
                    && p.join(exe_name).is_file()
            })
            .collect();
        dirs.sort();

        for app_dir in dirs {
            let dll_path = app_dir.join("version.dll");
            let install_state = if dll_path.is_file() {
                match expected_dll {
                    Some(expected) => match fs::read(&dll_path) {
                        Ok(actual) if actual == expected => InstallState::InstalledCurrent,
                        _ => InstallState::InstalledOther,
                    },
                    None => InstallState::InstalledOther,
                }
            } else {
                InstallState::NotInstalled
            };

            results.push(AppDirInfo {
                channel_name: (*folder).to_string(),
                install_state,
                has_drover_ini: app_dir.join("drover.ini").is_file(),
                has_drover_packet_bin: app_dir.join("drover-packet.bin").is_file(),
                app_dir,
            });
        }
    }
    results
}

pub fn install_bytes(
    base: &Path,
    dll_bytes: &[u8],
    channel: Channel,
    clean_legacy: bool,
) -> OperationReport {
    let dirs = find_app_dirs(base, channel, None);
    let mut report = OperationReport {
        dirs_found: dirs.len(),
        ..Default::default()
    };

    if dirs.is_empty() {
        report
            .errors
            .push(format!("No matching Discord app-* directories found under {}.", base.display()));
        return report;
    }

    for d in dirs {
        let dst = d.app_dir.join("version.dll");
        match fs::write(&dst, dll_bytes) {
            Ok(()) => {
                report.succeeded += 1;
                report.messages.push(format!("Installed {}", dst.display()));
            }
            Err(e) => {
                report.failed += 1;
                if is_file_locked(&e) {
                    report.locked_by_discord = true;
                    report.errors.push(format!(
                        "Failed to write {} (Discord appears to be running and holds a lock on version.dll). Please close Discord completely (including the system tray) and retry.",
                        dst.display()
                    ));
                } else {
                    report
                        .errors
                        .push(format!("Failed to write {}: {e}", dst.display()));
                }
            }
        }

        if clean_legacy {
            remove_legacy_files(&d.app_dir, &mut report);
        }
    }

    report
}

pub fn uninstall_dirs(base: &Path, channel: Channel, clean_legacy: bool) -> OperationReport {
    let dirs = find_app_dirs(base, channel, None);
    let mut report = OperationReport {
        dirs_found: dirs.len(),
        ..Default::default()
    };

    if dirs.is_empty() {
        report
            .messages
            .push(format!("No matching Discord app-* directories found under {}.", base.display()));
        return report;
    }

    for d in dirs {
        let dst = d.app_dir.join("version.dll");
        if dst.is_file() {
            match fs::remove_file(&dst) {
                Ok(()) => {
                    report.succeeded += 1;
                    report.messages.push(format!("Removed {}", dst.display()));
                }
                Err(e) => {
                    report.failed += 1;
                    if is_file_locked(&e) {
                        report.locked_by_discord = true;
                        report.errors.push(format!(
                            "Failed to remove {} (Discord appears to be running). Close Discord completely and retry.",
                            dst.display()
                        ));
                    } else {
                        report
                            .errors
                            .push(format!("Failed to remove {}: {e}", dst.display()));
                    }
                }
            }
        } else {
            report.skipped += 1;
            report
                .messages
                .push(format!("Not installed in {}", d.app_dir.display()));
        }

        if clean_legacy {
            remove_legacy_files(&d.app_dir, &mut report);
        }
    }

    report
}

fn remove_legacy_files(app_dir: &Path, report: &mut OperationReport) {
    for legacy in ["drover.ini", "drover-packet.bin"] {
        let p = app_dir.join(legacy);
        if p.is_file() {
            match fs::remove_file(&p) {
                Ok(()) => report.messages.push(format!("Removed legacy {}", p.display())),
                Err(e) => {
                    report.failed += 1;
                    report
                        .errors
                        .push(format!("Failed to remove {}: {e}", p.display()));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_local_app_data_unwraps_msix_virtualized_paths() {
        let virt = Path::new(
            r"C:\Users\ajkal\AppData\Local\Packages\BlipStudioInc.BlipApp_eydxbjyejh39j\LocalCache\Local",
        );
        let up = Path::new(r"C:\Users\ajkal");

        assert_eq!(
            resolve_local_app_data(Some(up), Some(virt)).unwrap(),
            PathBuf::from(r"C:\Users\ajkal\AppData\Local")
        );
        assert_eq!(
            resolve_local_app_data(None, Some(virt)).unwrap(),
            PathBuf::from(r"C:\Users\ajkal\AppData\Local")
        );

        let normal = Path::new(r"D:\CustomLocalAppData");
        assert_eq!(
            resolve_local_app_data(Some(up), Some(normal)).unwrap(),
            PathBuf::from(r"D:\CustomLocalAppData")
        );
    }

    #[test]
    fn install_state_install_clean_legacy_and_uninstall_in_temp_dir() {
        let root = env::temp_dir().join(format!("drover-lib-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        let app_dir = root.join("Discord").join("app-1.0.9999");
        fs::create_dir_all(&app_dir).unwrap();
        fs::write(app_dir.join("Discord.exe"), b"stub").unwrap();
        fs::write(app_dir.join("drover.ini"), b"[drover]\nproxy =\n").unwrap();
        fs::write(app_dir.join("drover-packet.bin"), b"legacy-bin").unwrap();
        fs::write(app_dir.join("version.dll"), b"old-dll-bytes").unwrap();

        let expected_bytes = b"new-direct-dll-bytes";

        let before = find_app_dirs(&root, Channel::All, Some(expected_bytes));
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].install_state, InstallState::InstalledOther);

        // Install without cleaning legacy files
        let rep = install_bytes(&root, expected_bytes, Channel::Stable, false);
        assert_eq!(rep.succeeded, 1);
        assert_eq!(rep.failed, 0);

        let after_install = find_app_dirs(&root, Channel::All, Some(expected_bytes));
        assert_eq!(after_install[0].install_state, InstallState::InstalledCurrent);
        assert!(after_install[0].has_drover_ini);
        assert!(after_install[0].has_drover_packet_bin);

        // Install with clean_legacy = true
        let rep_clean = install_bytes(&root, expected_bytes, Channel::Stable, true);
        assert_eq!(rep_clean.failed, 0);
        let after_clean = find_app_dirs(&root, Channel::All, Some(expected_bytes));
        assert!(!after_clean[0].has_drover_ini);
        assert!(!after_clean[0].has_drover_packet_bin);

        // Uninstall
        let rep_un = uninstall_dirs(&root, Channel::Stable, false);
        assert_eq!(rep_un.succeeded, 1);
        assert_eq!(rep_un.failed, 0);
        let after_un = find_app_dirs(&root, Channel::All, Some(expected_bytes));
        assert_eq!(after_un[0].install_state, InstallState::NotInstalled);

        let _ = fs::remove_dir_all(&root);
    }
}
