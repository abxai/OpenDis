//! Reads an app's code signature to decide whether macOS will let
//! `DYLD_INSERT_LIBRARIES` load an ad-hoc signed `libopendis.dylib` into it.

/// `CS_RUNTIME`: hardened runtime. dyld then ignores `DYLD_*` variables unless the app has
/// the `allow-dyld-environment-variables` entitlement.
pub const CS_RUNTIME: u32 = 0x0001_0000;
/// `CS_REQUIRE_LV`: library validation, which refuses dylibs signed by another team.
pub const CS_REQUIRE_LV: u32 = 0x0000_2000;

pub const ENT_ALLOW_DYLD: &str = "com.apple.security.cs.allow-dyld-environment-variables";
pub const ENT_DISABLE_LV: &str = "com.apple.security.cs.disable-library-validation";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub flags: u32,
    pub adhoc: bool,
    pub allow_dyld: bool,
    pub disable_lv: bool,
}

impl Signature {
    /// `true` when dyld will honour `DYLD_INSERT_LIBRARIES` with an ad-hoc signed dylib.
    pub fn allows_injection(&self) -> bool {
        let runtime = self.flags & CS_RUNTIME != 0;
        let lv = self.flags & CS_REQUIRE_LV != 0;
        if runtime {
            self.allow_dyld && self.disable_lv
        } else {
            !lv || self.disable_lv
        }
    }
}

/// Parses `flags=0x…` from `codesign -dv` output (it prints to stderr).
pub fn parse_flags(codesign_dv: &str) -> Option<u32> {
    let start = codesign_dv.find("flags=0x")? + "flags=0x".len();
    let hex: String = codesign_dv[start..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    u32::from_str_radix(&hex, 16).ok()
}

/// `true` when entitlements plist XML sets `key` to `<true/>`.
pub fn entitlement_true(xml: &str, key: &str) -> bool {
    let needle = format!("<key>{key}</key>");
    match xml.find(&needle) {
        Some(i) => xml[i + needle.len()..].trim_start().starts_with("<true/>"),
        None => false,
    }
}

pub fn parse(codesign_dv: &str, entitlements_xml: &str) -> Option<Signature> {
    Some(Signature {
        flags: parse_flags(codesign_dv)?,
        adhoc: codesign_dv.contains("Signature=adhoc"),
        allow_dyld: entitlement_true(entitlements_xml, ENT_ALLOW_DYLD),
        disable_lv: entitlement_true(entitlements_xml, ENT_DISABLE_LV),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DV_RUNTIME: &str = "Executable=/Applications/Discord.app/Contents/MacOS/Discord\n\
        Identifier=com.hnc.Discord\nFormat=app bundle with Mach-O universal (x86_64 arm64)\n\
        CodeDirectory v=20500 size=1234 flags=0x10000(runtime) hashes=28+7 location=embedded\n\
        Signature size=8971\nAuthority=Developer ID Application: Discord, Inc. (53Q6R32WPB)\n";
    const DV_ADHOC: &str = "Identifier=com.hnc.Discord\n\
        CodeDirectory v=20400 size=1234 flags=0x2(adhoc) hashes=28+7 location=embedded\n\
        Signature=adhoc\n";

    const ENT_JIT_ONLY: &str = r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
        <key>com.apple.security.cs.allow-jit</key><true/>
        <key>com.apple.security.cs.disable-library-validation</key>
        <true/>
        <key>com.apple.security.device.audio-input</key><true/></dict></plist>"#;

    #[test]
    fn parses_flags() {
        assert_eq!(parse_flags(DV_RUNTIME), Some(0x10000));
        assert_eq!(parse_flags(DV_ADHOC), Some(0x2));
        assert_eq!(parse_flags("no signature"), None);
    }

    #[test]
    fn reads_entitlements() {
        assert!(entitlement_true(ENT_JIT_ONLY, ENT_DISABLE_LV));
        assert!(!entitlement_true(ENT_JIT_ONLY, ENT_ALLOW_DYLD));
        let falsy = "<key>com.apple.security.cs.allow-dyld-environment-variables</key><false/>";
        assert!(!entitlement_true(falsy, ENT_ALLOW_DYLD));
    }

    #[test]
    fn hardened_runtime_without_dyld_entitlement_blocks() {
        let s = parse(DV_RUNTIME, ENT_JIT_ONLY).unwrap();
        assert!(!s.adhoc);
        assert!(!s.allows_injection());

        let with_dyld = format!("{ENT_JIT_ONLY}<key>{ENT_ALLOW_DYLD}</key><true/>");
        assert!(parse(DV_RUNTIME, &with_dyld).unwrap().allows_injection());
    }

    #[test]
    fn adhoc_without_runtime_allows() {
        let s = parse(DV_ADHOC, "").unwrap();
        assert!(s.adhoc);
        assert!(s.allows_injection());
        // Library validation without runtime still blocks unless disabled.
        let lv = Signature { flags: CS_REQUIRE_LV, adhoc: false, allow_dyld: false, disable_lv: false };
        assert!(!lv.allows_injection());
    }
}
