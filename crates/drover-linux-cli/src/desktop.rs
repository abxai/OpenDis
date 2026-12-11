pub const MANAGED_MARKER: &str = "# Managed by OpenDis";

pub fn is_managed_desktop_entry(contents: &str) -> bool {
    contents.lines().any(|line| line.trim() == MANAGED_MARKER)
}

fn strip_existing_ld_preload(cmd: &str) -> &str {
    let mut s = cmd.trim_start();
    if let Some(after_env) = s.strip_prefix("env ") {
        s = after_env.trim_start();
    }
    if s.starts_with("LD_PRELOAD=") {
        s = skip_assignment_token(s).trim_start();
    }
    s
}

fn skip_assignment_token(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut in_quotes = false;
    let mut quote_char = b'"';
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_quotes {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == quote_char {
                in_quotes = false;
            }
        } else if b == b'"' || b == b'\'' {
            in_quotes = true;
            quote_char = b;
        } else if b.is_ascii_whitespace() {
            return &s[i..];
        }
        i += 1;
    }
    ""
}

pub fn patch_desktop_entry(contents: &str, lib_path: &str) -> String {
    let mut out = Vec::new();
    if !is_managed_desktop_entry(contents) {
        out.push(MANAGED_MARKER.to_string());
    }

    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix("Exec=") {
            let cleaned = strip_existing_ld_preload(rest);
            out.push(format!("Exec=env LD_PRELOAD=\"{lib_path}\" {cleaned}"));
        } else {
            out.push(line.to_string());
        }
    }

    let mut joined = out.join("\n");
    if !joined.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patches_arch_desktop_entry_and_is_idempotent() {
        let orig = "\
[Desktop Entry]
Name=Discord
Exec=/usr/bin/discord
Type=Application

[Desktop Action Update]
Name=Check Updates
Exec=env ELECTRON_OZONE_PLATFORM_HINT=auto /usr/bin/discord --check
";
        let lib = "/usr/lib/libopendis.so";
        let patched = patch_desktop_entry(orig, lib);
        assert!(is_managed_desktop_entry(&patched));
        assert!(patched.contains("Exec=env LD_PRELOAD=\"/usr/lib/libopendis.so\" /usr/bin/discord\n"));
        assert!(patched.contains(
            "Exec=env LD_PRELOAD=\"/usr/lib/libopendis.so\" ELECTRON_OZONE_PLATFORM_HINT=auto /usr/bin/discord --check\n"
        ));

        // Re-patching should not duplicate marker or LD_PRELOAD
        let patched_twice = patch_desktop_entry(&patched, lib);
        assert_eq!(patched_twice, patched);
        assert_eq!(patched_twice.matches(MANAGED_MARKER).count(), 1);
    }

    #[test]
    fn unmanaged_desktop_entry_is_not_matched() {
        let orig = "[Desktop Entry]\nName=Discord\nExec=/usr/bin/discord\n";
        assert!(!is_managed_desktop_entry(orig));
    }
}
