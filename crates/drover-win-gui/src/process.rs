use std::thread;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

const DISCORD_EXES: [&str; 3] = ["Discord.exe", "DiscordCanary.exe", "DiscordPTB.exe"];

fn is_discord_process_name(name: &str) -> bool {
    DISCORD_EXES.iter().any(|exe| exe.eq_ignore_ascii_case(name))
}

fn find_discord_pids() -> Vec<u32> {
    let mut pids = Vec::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return pids;
    }

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let exe_name = String::from_utf16_lossy(&entry.szExeFile[..len]);
            if is_discord_process_name(&exe_name) {
                pids.push(entry.th32ProcessID);
            }
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }

    unsafe {
        CloseHandle(snap);
    }
    pids
}

pub fn is_discord_running() -> bool {
    !find_discord_pids().is_empty()
}

pub fn close_discord_processes() -> usize {
    let pids = find_discord_pids();
    if pids.is_empty() {
        return 0;
    }

    let mut terminated = 0usize;
    for pid in pids {
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if !handle.is_null() {
            if unsafe { TerminateProcess(handle, 0) } != 0 {
                terminated += 1;
            }
            unsafe {
                CloseHandle(handle);
            }
        }
    }

    // Wait briefly so OS releases file locks on version.dll before copying/deleting.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && is_discord_running() {
        thread::sleep(Duration::from_millis(80));
    }

    terminated
}
