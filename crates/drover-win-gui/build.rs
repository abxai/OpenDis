use std::path::PathBuf;
use std::process::Command;

fn find_rc_exe() -> PathBuf {
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                return candidate;
            }
        }
    }

    let kits_bin = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = std::fs::read_dir(&kits_bin) {
        let mut versions: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        versions.sort();
        versions.reverse();
        for v in versions {
            let candidate = v.join("x64").join("rc.exe");
            if candidate.is_file() {
                return candidate;
            }
        }
    }

    panic!("rc.exe not found; ensure Windows SDK / Visual Studio Build Tools are installed");
}

fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
    let profile = std::env::var("PROFILE").unwrap_or_else(|_| "release".to_string());

    let release_dll = workspace_root.join("target").join("release").join("version.dll");
    let debug_dll = workspace_root.join("target").join("debug").join("version.dll");

    let dll_path = if profile == "release" {
        if release_dll.is_file() {
            release_dll
        } else {
            panic!(
                "Embedded version.dll not found at {}. Build it first with: cargo build --release -p drover-win-dll",
                release_dll.display()
            );
        }
    } else if release_dll.is_file() {
        release_dll
    } else if debug_dll.is_file() {
        debug_dll
    } else {
        panic!(
            "Embedded version.dll not found at {} or {}. Build it first with: cargo build --release -p drover-win-dll",
            release_dll.display(),
            debug_dll.display()
        );
    };

    println!("cargo:rerun-if-changed={}", dll_path.display());
    println!("cargo:rustc-env=EMBEDDED_VERSION_DLL_PATH={}", dll_path.display());

    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "msvc" {
        let rc_path = manifest_dir.join("resources.rc");
        let manifest_path = manifest_dir.join("app.manifest");
        let ico_path = workspace_root.join("assets").join("branding").join("OpenDis.ico");
        let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
        let res_path = out_dir.join("resources.res");

        println!("cargo:rerun-if-changed={}", rc_path.display());
        println!("cargo:rerun-if-changed={}", manifest_path.display());
        println!("cargo:rerun-if-changed={}", ico_path.display());

        let rc_exe = find_rc_exe();
        let status = Command::new(&rc_exe)
            .arg("/nologo")
            .arg("/fo")
            .arg(&res_path)
            .arg(&rc_path)
            .current_dir(&manifest_dir)
            .status()
            .expect("failed to invoke rc.exe");
        assert!(status.success(), "rc.exe failed to compile resources.rc");

        println!("cargo:rustc-link-arg-bins={}", res_path.display());
    }
}
