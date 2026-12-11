use std::fs;
use std::path::Path;

const DISCORD_EXES: [&str; 3] = ["Discord.exe", "DiscordCanary.exe", "DiscordPTB.exe"];
const PROPAGATE_TRIGGERS: [&str; 4] = [
    "Discord.exe",
    "DiscordCanary.exe",
    "DiscordPTB.exe",
    "reg.exe",
];

pub fn should_propagate_for_app(app_name: &str) -> bool {
    PROPAGATE_TRIGGERS
        .iter()
        .any(|trigger| trigger.eq_ignore_ascii_case(app_name))
}

fn dir_has_discord_exe(dir: &Path) -> bool {
    DISCORD_EXES.iter().any(|exe| dir.join(exe).is_file())
}

/// Copies `version.dll` (and an optional `drover-packet.bin`) into sibling `app-*`
/// folders under Discord's root directory that do not yet have `version.dll`.
pub fn copy_to_sibling_discord_dirs(dll_path: &Path) {
    let Some(current_dir) = dll_path.parent() else {
        return;
    };
    let Some(base_dir) = current_dir.parent() else {
        return;
    };
    if !dll_path.is_file() {
        return;
    }

    let custom_pkt_src = current_dir.join("drover-packet.bin");
    let has_custom_pkt = custom_pkt_src.is_file();

    let Ok(entries) = fs::read_dir(base_dir) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.len() < 4 || !name[..4].eq_ignore_ascii_case("app-") {
            continue;
        }
        if !dir_has_discord_exe(&path) {
            continue;
        }

        let dst_dll = path.join("version.dll");
        if !dst_dll.exists() {
            let _ = fs::copy(dll_path, &dst_dll);
            if has_custom_pkt {
                let dst_pkt = path.join("drover-packet.bin");
                if !dst_pkt.exists() {
                    let _ = fs::copy(&custom_pkt_src, &dst_pkt);
                }
            }
        }
    }
}
