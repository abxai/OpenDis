//! `opendis-macos` — installs and launches OpenDis for Discord on macOS.
//!
//! Discord is started with `DYLD_INSERT_LIBRARIES=libopendis.dylib`. macOS only honours that
//! for apps whose signature allows it, so `install` checks Discord's signature and, when the
//! hardened runtime blocks injection, offers to re-sign Discord locally (ad-hoc) without it.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

mod sign;

use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

const APP_NAMES: [&str; 4] = ["Discord", "Discord PTB", "Discord Canary", "Vesktop"];
const DYLIB_NAME: &str = "libopendis.dylib";
const BUILT_DYLIB_NAME: &str = "libopendis_macos.dylib";
const CLI_NAME: &str = "opendis-macos";
const LAUNCHER_ID_PREFIX: &str = "io.github.abxai.opendis.launcher";
const ICON_PNG: &[u8] = include_bytes!("../../../assets/branding/opendis-mark-512.png");

fn home_dir() -> Result<PathBuf, String> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "HOME environment variable is not set".to_string())
}

fn support_dir(home: &Path) -> PathBuf {
    home.join("Library").join("Application Support").join("OpenDis")
}

fn launcher_path(home: &Path, app_name: &str) -> PathBuf {
    home.join("Applications").join(format!("OpenDis {app_name}.app"))
}

fn find_apps() -> Vec<PathBuf> {
    let mut dirs = vec![PathBuf::from("/Applications")];
    if let Ok(home) = home_dir() {
        dirs.push(home.join("Applications"));
    }
    let mut found = Vec::new();
    for name in APP_NAMES {
        for dir in &dirs {
            let p = dir.join(format!("{name}.app"));
            if p.join("Contents").join("Info.plist").is_file() {
                found.push(p);
                break;
            }
        }
    }
    found
}

fn app_display_name(app: &Path) -> String {
    app.file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "Discord".into())
}

fn plist_value(app: &Path, key: &str) -> Option<String> {
    let out = Command::new("plutil")
        .args(["-extract", key, "raw", "-o", "-"])
        .arg(app.join("Contents").join("Info.plist"))
        .output()
        .ok()?;
    let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !v.is_empty()).then_some(v)
}

fn app_executable(app: &Path) -> Result<(String, PathBuf), String> {
    let exe = plist_value(app, "CFBundleExecutable")
        .ok_or_else(|| format!("cannot read CFBundleExecutable of {}", app.display()))?;
    let path = app.join("Contents").join("MacOS").join(&exe);
    Ok((exe, path))
}

fn inspect_signature(bundle: &Path) -> Option<sign::Signature> {
    let dv = Command::new("codesign")
        .args(["-dv", "--verbose=2"])
        .arg(bundle)
        .output()
        .ok()?;
    let ent = Command::new("codesign")
        .args(["-d", "--entitlements", ":-"])
        .arg(bundle)
        .stderr(Stdio::null())
        .output()
        .ok()?;
    sign::parse(
        &String::from_utf8_lossy(&dv.stderr),
        &String::from_utf8_lossy(&ent.stdout),
    )
}

/// The app plus its nested helper apps (Electron's Renderer/GPU/Plugin helpers).
fn bundles_to_check(app: &Path) -> Vec<PathBuf> {
    let mut v = vec![app.to_path_buf()];
    if let Ok(rd) = fs::read_dir(app.join("Contents").join("Frameworks")) {
        let mut helpers: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "app"))
            .collect();
        helpers.sort();
        v.extend(helpers);
    }
    v
}

#[derive(Debug, PartialEq, Eq)]
enum Readiness {
    Ready,
    NeedsResign(Vec<String>),
    Unknown,
}

fn readiness(app: &Path) -> Readiness {
    let mut blocked = Vec::new();
    for b in bundles_to_check(app) {
        match inspect_signature(&b) {
            Some(s) if s.allows_injection() => {}
            Some(_) => blocked.push(app_display_name(&b)),
            None => return Readiness::Unknown,
        }
    }
    if blocked.is_empty() {
        Readiness::Ready
    } else {
        Readiness::NeedsResign(blocked)
    }
}

fn locate_dylib(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return if p.is_file() {
            Ok(p)
        } else {
            Err(format!("specified dylib not found: {}", p.display()))
        };
    }
    let mut candidates = Vec::new();
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(DYLIB_NAME));
            candidates.push(dir.join(BUILT_DYLIB_NAME));
        }
    }
    if let Ok(home) = home_dir() {
        candidates.push(support_dir(&home).join(DYLIB_NAME));
    }
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd.join("dist").join("macos").join(DYLIB_NAME));
        candidates.push(cwd.join("target").join("release").join(BUILT_DYLIB_NAME));
    }
    candidates
        .iter()
        .find(|c| c.is_file())
        .cloned()
        .ok_or_else(|| {
            format!(
                "could not locate {DYLIB_NAME} (checked: {}). Build it with scripts/build-macos.sh or pass --dylib <path>.",
                candidates.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ")
            )
        })
}

/// Single-quotes a string for /bin/sh.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn launcher_script(cli: &Path, app: &Path) -> String {
    format!(
        "#!/bin/sh\n# Generated by OpenDis: starts Discord with libopendis.dylib.\nexec {} run {}\n",
        sh_quote(&cli.to_string_lossy()),
        sh_quote(&app.to_string_lossy())
    )
}

fn launcher_info_plist(app_name: &str) -> String {
    let id_suffix: String = app_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleName</key><string>OpenDis {name}</string>
	<key>CFBundleDisplayName</key><string>OpenDis {name}</string>
	<key>CFBundleIdentifier</key><string>{LAUNCHER_ID_PREFIX}.{id_suffix}</string>
	<key>CFBundleExecutable</key><string>launcher</string>
	<key>CFBundleIconFile</key><string>opendis</string>
	<key>CFBundlePackageType</key><string>APPL</string>
	<key>CFBundleShortVersionString</key><string>{ver}</string>
	<key>CFBundleVersion</key><string>{ver}</string>
	<key>LSUIElement</key><true/>
</dict>
</plist>
"#,
        name = xml_escape(app_name),
        ver = env!("CARGO_PKG_VERSION"),
    )
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn set_mode(_: &Path, _: u32) {}

fn write_launcher(home: &Path, cli: &Path, app: &Path) -> Result<PathBuf, String> {
    let name = app_display_name(app);
    let bundle = launcher_path(home, &name);
    let contents = bundle.join("Contents");
    let macos = contents.join("MacOS");
    let resources = contents.join("Resources");
    for d in [&macos, &resources] {
        fs::create_dir_all(d).map_err(|e| format!("cannot create {}: {e}", d.display()))?;
    }
    fs::write(contents.join("Info.plist"), launcher_info_plist(&name))
        .map_err(|e| format!("cannot write Info.plist: {e}"))?;
    let script = macos.join("launcher");
    fs::write(&script, launcher_script(cli, app)).map_err(|e| format!("cannot write launcher: {e}"))?;
    set_mode(&script, 0o755);

    // Best-effort icon: sips converts the embedded PNG to .icns.
    let png = resources.join("opendis.png");
    if fs::write(&png, ICON_PNG).is_ok() {
        let _ = Command::new("sips")
            .args(["-s", "format", "icns"])
            .arg(&png)
            .arg("--out")
            .arg(resources.join("opendis.icns"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = fs::remove_file(&png);
    }
    Ok(bundle)
}

fn confirm(question: &str) -> bool {
    print!("{question} [y/N] ");
    let _ = io::stdout().flush();
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn is_running(exe_name: &str) -> bool {
    Command::new("pgrep")
        .args(["-x", exe_name])
        .stdout(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn quit_app(app: &Path, exe_name: &str) -> bool {
    if !is_running(exe_name) {
        return true;
    }
    let script = match plist_value(app, "CFBundleIdentifier") {
        Some(id) => format!("tell application id \"{id}\" to quit"),
        None => format!("tell application \"{}\" to quit", app_display_name(app)),
    };
    let _ = Command::new("osascript").args(["-e", &script]).status();
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if !is_running(exe_name) {
            // Give Discord's helper processes a moment to exit as well.
            std::thread::sleep(Duration::from_millis(500));
            return true;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    false
}

fn resign(app: &Path) -> Result<(), String> {
    println!("Re-signing {} locally (ad-hoc, without hardened runtime)…", app.display());
    let out = Command::new("codesign")
        .args(["--force", "--deep", "--sign", "-"])
        .arg(app)
        .output()
        .map_err(|e| format!("could not run codesign: {e}"))?;
    if out.status.success() {
        // Gatekeeper refuses ad-hoc signed apps that still carry a download quarantine flag.
        let _ = Command::new("xattr")
            .args(["-dr", "com.apple.quarantine"])
            .arg(app)
            .stderr(Stdio::null())
            .status();
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    let mut msg = format!("codesign failed:\n{err}");
    if err.contains("Operation not permitted") || err.contains("Permission denied") {
        msg.push_str(
            "\nmacOS blocked changes to the app. Open System Settings → Privacy & Security →\n\
             App Management, turn it on for Terminal (or your terminal app), then run this again.",
        );
    }
    Err(msg)
}

fn print_readiness(app: &Path) {
    let r = readiness(app);
    let text = match &r {
        Readiness::Ready => "ready".to_string(),
        Readiness::NeedsResign(b) => format!("blocked by hardened runtime ({}) — run 'opendis-macos install'", b.join(", ")),
        Readiness::Unknown => "could not read code signature".to_string(),
    };
    println!("  {:<15} {}  [{}]", app_display_name(app), app.display(), text);
}

fn cmd_status() -> i32 {
    println!("OpenDis macOS Status");
    println!("--------------------");
    match locate_dylib(None) {
        Ok(p) => println!("Dylib           : {}", p.display()),
        Err(_) => println!("Dylib           : NOT FOUND"),
    }
    let apps = find_apps();
    if apps.is_empty() {
        println!("Discord apps    : none found in /Applications or ~/Applications");
    } else {
        println!("Discord apps    :");
        for a in &apps {
            print_readiness(a);
        }
    }
    if let Ok(home) = home_dir() {
        let launchers: Vec<String> = apps
            .iter()
            .map(|a| launcher_path(&home, &app_display_name(a)))
            .filter(|p| p.is_dir())
            .map(|p| p.display().to_string())
            .collect();
        println!(
            "Launchers       : {}",
            if launchers.is_empty() { "none installed".into() } else { launchers.join(", ") }
        );
    }
    0
}

fn cmd_install(explicit: Option<PathBuf>, assume_yes: bool) -> i32 {
    let result = (|| -> Result<(), String> {
        let src = locate_dylib(explicit)?;
        let home = home_dir()?;
        let apps = find_apps();
        if apps.is_empty() {
            return Err("No Discord app found in /Applications or ~/Applications. Install Discord first.".into());
        }

        let dir = support_dir(&home);
        fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        let dylib = dir.join(DYLIB_NAME);
        if src != dylib {
            fs::copy(&src, &dylib).map_err(|e| format!("cannot copy dylib: {e}"))?;
        }
        println!("Installed {}", dylib.display());

        let cli = dir.join(CLI_NAME);
        let me = env::current_exe().map_err(|e| format!("cannot find own path: {e}"))?;
        if me != cli {
            fs::copy(&me, &cli).map_err(|e| format!("cannot copy {CLI_NAME}: {e}"))?;
            set_mode(&cli, 0o755);
        }

        for app in &apps {
            let name = app_display_name(app);
            match readiness(app) {
                Readiness::Ready => println!("{name}: signature allows OpenDis."),
                Readiness::Unknown => println!("{name}: could not read its signature; trying anyway."),
                Readiness::NeedsResign(blocked) => {
                    println!(
                        "\n{name} uses Apple's hardened runtime ({}), which stops OpenDis from loading.\n\
                         OpenDis can re-sign {name} on this Mac without it. Side effects:\n\
                         \x20 • macOS asks again for microphone/camera access the first time.\n\
                         \x20 • Discord may ask for keychain access or log you out once.\n\
                         \x20 • Discord's own app updates stop installing; reinstall from discord.com,\n\
                         \x20   then run 'opendis-macos install' again. (Voice/module updates still work.)",
                        blocked.join(", ")
                    );
                    if !(assume_yes || confirm(&format!("Re-sign {name} now?"))) {
                        println!("Skipped {name}.");
                        continue;
                    }
                    let (exe, _) = app_executable(app)?;
                    if !quit_app(app, &exe) {
                        return Err(format!("{name} is still running. Quit it (⌘Q) and run install again."));
                    }
                    resign(app)?;
                    match readiness(app) {
                        Readiness::NeedsResign(_) => {
                            return Err(format!("{name} is still blocked after re-signing."))
                        }
                        _ => println!("{name}: re-signed."),
                    }
                }
            }
            let bundle = write_launcher(&home, &cli, app)?;
            println!("Created launcher {}", bundle.display());
        }

        println!(
            "\nDone. Open Discord through the \"OpenDis …\" app in ~/Applications (or Spotlight).\n\
             It restarts Discord with OpenDis if Discord is already open. Drag it to the Dock to keep it handy."
        );
        Ok(())
    })();

    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn resolve_app(arg: Option<&str>) -> Result<PathBuf, String> {
    match arg {
        Some(a) if a.ends_with(".app") || a.contains('/') => {
            let p = PathBuf::from(a);
            if p.join("Contents").join("Info.plist").is_file() {
                Ok(p)
            } else {
                Err(format!("not an app bundle: {a}"))
            }
        }
        Some(name) => find_apps()
            .into_iter()
            .find(|p| app_display_name(p).eq_ignore_ascii_case(name))
            .ok_or_else(|| format!("{name}.app not found in /Applications or ~/Applications")),
        None => find_apps()
            .into_iter()
            .next()
            .ok_or_else(|| "No Discord app found in /Applications or ~/Applications".into()),
    }
}

fn notify_error(msg: &str) {
    eprintln!("{msg}");
    // Launched from the Finder launcher there is no terminal, so also show a dialog.
    let script = format!(
        "display dialog \"{}\" with title \"OpenDis\" buttons {{\"OK\"}} with icon caution",
        msg.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let _ = Command::new("osascript")
        .args(["-e", &script])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn cmd_run(app_arg: Option<String>, debug: bool) -> i32 {
    let result = (|| -> Result<i32, String> {
        let app = resolve_app(app_arg.as_deref())?;
        let dylib = locate_dylib(None)?;
        let (exe_name, exe_path) = app_executable(&app)?;
        if let Readiness::NeedsResign(_) = readiness(&app) {
            return Err(format!(
                "{} blocks OpenDis (hardened runtime). Run 'opendis-macos install' in Terminal first.",
                app_display_name(&app)
            ));
        }
        if !quit_app(&app, &exe_name) {
            return Err(format!("{} is still running. Quit it (⌘Q) and try again.", app_display_name(&app)));
        }

        let mut cmd = Command::new(&exe_path);
        cmd.env("DYLD_INSERT_LIBRARIES", &dylib);
        if debug {
            cmd.env("OPENDIS_DEBUG", "1");
            println!("Starting {} with OpenDis (debug, Ctrl+C to quit)…", app_display_name(&app));
            let status = cmd.status().map_err(|e| format!("failed to start {}: {e}", exe_path.display()))?;
            return Ok(status.code().unwrap_or(0));
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        cmd.spawn().map_err(|e| format!("failed to start {}: {e}", exe_path.display()))?;
        println!("Started {} with OpenDis.", app_display_name(&app));
        Ok(0)
    })();
    match result {
        Ok(c) => c,
        Err(e) => {
            notify_error(&e);
            1
        }
    }
}

fn cmd_uninstall() -> i32 {
    let Ok(home) = home_dir() else {
        eprintln!("HOME is not set");
        return 1;
    };
    for name in APP_NAMES {
        let l = launcher_path(&home, name);
        if l.is_dir() {
            match fs::remove_dir_all(&l) {
                Ok(()) => println!("Removed {}", l.display()),
                Err(e) => eprintln!("Failed to remove {}: {e}", l.display()),
            }
        }
    }
    let dir = support_dir(&home);
    if dir.is_dir() {
        match fs::remove_dir_all(&dir) {
            Ok(()) => println!("Removed {}", dir.display()),
            Err(e) => eprintln!("Failed to remove {}: {e}", dir.display()),
        }
    }
    let resigned: Vec<String> = find_apps()
        .iter()
        .filter(|a| {
            bundles_to_check(a)
                .first()
                .and_then(|b| inspect_signature(b))
                .is_some_and(|s| s.adhoc)
        })
        .map(|a| app_display_name(a))
        .collect();
    if !resigned.is_empty() {
        println!(
            "\n{} still carries OpenDis's local signature. To get Discord's original signature\n\
             (and automatic app updates) back, reinstall it from https://discord.com/download.",
            resigned.join(", ")
        );
    }
    0
}

fn print_usage() {
    println!(
        "opendis-macos — OpenDis Direct-Mode Discord voice bypass for macOS\n\
         \n\
         USAGE:\n\
         \x20 opendis-macos status                     Show Discord apps and whether OpenDis can load\n\
         \x20 opendis-macos install [--dylib <path>] [--yes]\n\
         \x20                                          Install OpenDis and \"OpenDis Discord\" launchers\n\
         \x20 opendis-macos run [app] [--debug]        Start Discord (or 'Discord PTB', 'Vesktop', …) with OpenDis\n\
         \x20 opendis-macos uninstall                  Remove launchers and installed files"
    );
}

fn run() -> i32 {
    let mut args = env::args().skip(1);
    let Some(sub) = args.next() else {
        print_usage();
        return 0;
    };
    match sub.as_str() {
        "-h" | "--help" | "help" => {
            print_usage();
            0
        }
        "status" => cmd_status(),
        "install" => {
            let mut dylib = None;
            let mut yes = false;
            while let Some(a) = args.next() {
                match a.as_str() {
                    "--dylib" => match args.next() {
                        Some(v) => dylib = Some(PathBuf::from(v)),
                        None => {
                            eprintln!("--dylib requires a path");
                            return 2;
                        }
                    },
                    "-y" | "--yes" => yes = true,
                    other => {
                        eprintln!("Unknown argument: {other}");
                        return 2;
                    }
                }
            }
            cmd_install(dylib, yes)
        }
        "run" => {
            let mut app = None;
            let mut debug = env::var_os("OPENDIS_DEBUG").is_some();
            for a in args {
                match a.as_str() {
                    "--debug" | "-v" => debug = true,
                    _ if app.is_none() => app = Some(a),
                    other => {
                        eprintln!("Unknown argument: {other}");
                        return 2;
                    }
                }
            }
            cmd_run(app, debug)
        }
        "uninstall" => cmd_uninstall(),
        other => {
            eprintln!("Unknown subcommand: {other}");
            print_usage();
            2
        }
    }
}

fn main() -> ExitCode {
    if !cfg!(target_os = "macos") {
        eprintln!("opendis-macos only runs on macOS.");
        return ExitCode::from(1);
    }
    ExitCode::from(run() as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quoting_survives_spaces_and_quotes() {
        assert_eq!(sh_quote("/Users/a/Library/Application Support/x"), "'/Users/a/Library/Application Support/x'");
        assert_eq!(sh_quote("it's"), "'it'\\''s'");
    }

    #[test]
    fn launcher_script_execs_cli() {
        let s = launcher_script(
            Path::new("/Users/a/Library/Application Support/OpenDis/opendis-macos"),
            Path::new("/Applications/Discord PTB.app"),
        );
        assert!(s.starts_with("#!/bin/sh\n"));
        assert!(s.ends_with(
            "exec '/Users/a/Library/Application Support/OpenDis/opendis-macos' run '/Applications/Discord PTB.app'\n"
        ));
    }

    #[test]
    fn launcher_plist_has_sane_identifier() {
        let p = launcher_info_plist("Discord PTB");
        assert!(p.contains("<string>io.github.abxai.opendis.launcher.discord-ptb</string>"));
        assert!(p.contains("<string>OpenDis Discord PTB</string>"));
        assert!(p.contains("<key>CFBundleExecutable</key><string>launcher</string>"));
    }

    #[test]
    fn display_name_strips_app_suffix() {
        assert_eq!(app_display_name(Path::new("/Applications/Discord Canary.app")), "Discord Canary");
    }
}
