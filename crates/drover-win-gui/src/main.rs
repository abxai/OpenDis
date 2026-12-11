#![cfg_attr(windows, windows_subsystem = "windows")]
#![cfg(windows)]

mod process;

use core::ffi::c_void;
use drover_win_cli::{
    find_app_dirs, install_bytes, local_app_data_dir, uninstall_dirs, Channel, InstallState,
    OperationReport,
};
use std::cell::RefCell;
use windows_sys::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontW, CreatePen, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint,
    FillRect, GetDC, GetDeviceCaps, ReleaseDC, RoundRect, SelectObject, SetBkColor, SetBkMode,
    SetTextColor, UpdateWindow, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET,
    DEFAULT_PITCH, DT_CENTER, DT_SINGLELINE, DT_VCENTER, FF_DONTCARE, FW_BOLD, FW_NORMAL,
    HBRUSH, HDC, HFONT, LOGPIXELSX, OUT_DEFAULT_PRECIS, PAINTSTRUCT, PS_SOLID, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{
    InitCommonControlsEx, SetWindowTheme, DRAWITEMSTRUCT, ICC_STANDARD_CLASSES,
    INITCOMMONCONTROLSEX, ODS_FOCUS, ODS_SELECTED,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, DrawIconEx, GetMessageW, GetSystemMetrics,
    IsDialogMessageW, LoadCursorW, LoadImageW, MessageBoxW, PostQuitMessage, RegisterClassExW,
    SendMessageW, SetWindowTextW, ShowWindow, TranslateMessage, BM_GETCHECK, BM_SETCHECK,
    BS_AUTOCHECKBOX, BS_OWNERDRAW, DI_NORMAL, ES_AUTOVSCROLL, ES_MULTILINE, ES_READONLY, HICON,
    IDC_ARROW, IMAGE_ICON, LR_DEFAULTSIZE, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK,
    MSG, SM_CXSCREEN, SM_CYSCREEN, SW_SHOW, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_CTLCOLOREDIT,
    WM_CTLCOLORSTATIC, WM_DESTROY, WM_DRAWITEM, WM_ERASEBKGND, WM_PAINT, WM_SETFONT, WNDCLASSEXW,
    WS_BORDER, WS_CAPTION, WS_CHILD, WS_MINIMIZEBOX, WS_OVERLAPPED, WS_SYSMENU, WS_TABSTOP,
    WS_VISIBLE, WS_VSCROLL,
};

pub const EMBEDDED_VERSION_DLL: &[u8] = include_bytes!(env!("EMBEDDED_VERSION_DLL_PATH"));

// COLORREF format is 0x00BBGGRR
const COL_BG_DARK: COLORREF = 0x0011120D; // #0D1211
const COL_SURFACE_DARK: COLORREF = 0x001B1D16; // #161D1B
const COL_BORDER_DARK: COLORREF = 0x002C3023; // #23302C
const COL_TEXT_PRIMARY: COLORREF = 0x00F3F5F1; // #F1F5F3
const COL_TEXT_SECONDARY: COLORREF = 0x009DA394; // #94A39D
const COL_ACCENT_GREEN: COLORREF = 0x005EC522; // #22C55E
const COL_ACCENT_GREEN_PRESSED: COLORREF = 0x004AA316; // #16A34A
const COL_GREEN_TEXT: COLORREF = 0x000B1207; // #07120B
const COL_DANGER_BG: COLORREF = 0x00171528; // #281517
const COL_DANGER_BG_PRESSED: COLORREF = 0x00211D3B; // #3B1D21
const COL_DANGER_BORDER: COLORREF = 0x004444EF; // #EF4444
const COL_DANGER_TEXT: COLORREF = 0x00A5A5FC; // #FCA5A5
const COL_SECONDARY_BTN: COLORREF = 0x0022261E; // #1E2622
const COL_SECONDARY_BTN_PRESSED: COLORREF = 0x002D3329; // #29332D

const BST_CHECKED_VAL: usize = 1;
const SS_LEFT_VAL: u32 = 0;

const ID_SUBTITLE_TEXT: isize = 100;
const ID_STATUS_BOX: isize = 101;
const ID_CHK_CLOSE_DISCORD: isize = 102;
const ID_CHK_CLEAN_LEGACY: isize = 103;
const ID_BTN_INSTALL: isize = 104;
const ID_BTN_UNINSTALL: isize = 105;
const ID_BTN_REFRESH: isize = 106;
const ID_FOOTER_TEXT: isize = 107;

struct UiHandles {
    hwnd: HWND,
    status_box: HWND,
    subtitle_lbl: HWND,
    chk_close_discord: HWND,
    chk_clean_legacy: HWND,
    footer_text: HWND,
    font_title: HFONT,
    font_btn: HFONT,
    font_body: HFONT,
    font_mono: HFONT,
    brush_bg: HBRUSH,
    brush_surface: HBRUSH,
    header_icon: HICON,
    dpi: i32,
}

thread_local! {
    static UI: RefCell<Option<UiHandles>> = const { RefCell::new(None) };
}

fn wide(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

fn scale(px: i32, dpi: i32) -> i32 {
    (px * dpi + 48) / 96
}

fn system_dpi() -> i32 {
    unsafe {
        let hdc = GetDC(std::ptr::null_mut());
        if hdc.is_null() {
            return 96;
        }
        let dpi = GetDeviceCaps(hdc, LOGPIXELSX as i32);
        ReleaseDC(std::ptr::null_mut(), hdc);
        if dpi > 0 { dpi } else { 96 }
    }
}

unsafe fn make_font(name: &str, height_pt: i32, weight: i32, dpi: i32) -> HFONT {
    let height = -((height_pt * dpi) / 72);
    let face = wide(name);
    CreateFontW(
        height,
        0,
        0,
        0,
        weight,
        0,
        0,
        0,
        DEFAULT_CHARSET as u32,
        OUT_DEFAULT_PRECIS as u32,
        CLIP_DEFAULT_PRECIS as u32,
        CLEARTYPE_QUALITY as u32,
        (DEFAULT_PITCH | FF_DONTCARE) as u32,
        face.as_ptr(),
    )
}

unsafe fn set_font(hwnd: HWND, font: HFONT) {
    if !hwnd.is_null() && !font.is_null() {
        SendMessageW(hwnd, WM_SETFONT, font as WPARAM, 1);
    }
}

unsafe fn is_checked(hwnd: HWND) -> bool {
    SendMessageW(hwnd, BM_GETCHECK, 0, 0) == BST_CHECKED_VAL as LRESULT
}

unsafe fn set_text(hwnd: HWND, text: &str) {
    let w = wide(text);
    SetWindowTextW(hwnd, w.as_ptr());
}

unsafe fn show_msg(parent: HWND, title: &str, body: &str, flags: u32) {
    let wt = wide(title);
    let wb = wide(body);
    MessageBoxW(parent, wb.as_ptr(), wt.as_ptr(), flags);
}

unsafe fn enable_dark_title_bar(hwnd: HWND) {
    let dark: i32 = 1;
    let hr = DwmSetWindowAttribute(
        hwnd,
        DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
        (&dark as *const i32).cast(),
        std::mem::size_of::<i32>() as u32,
    );
    if hr != 0 {
        // Older Windows 10 builds use attribute 19.
        let _ = DwmSetWindowAttribute(
            hwnd,
            19,
            (&dark as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
    }
}

fn build_status_summary() -> (String, String) {
    let running = process::is_discord_running();
    let Ok(local_app_data) = local_app_data_dir() else {
        return (
            "Error: LOCALAPPDATA environment variable is not set.".to_string(),
            "Could not locate %LOCALAPPDATA%.".to_string(),
        );
    };

    let dirs = find_app_dirs(&local_app_data, Channel::All, Some(EMBEDDED_VERSION_DLL));
    let mut lines = Vec::new();
    lines.push(format!(
        "Discord process status: {}",
        if running {
            "RUNNING (auto-close enabled or close manually)"
        } else {
            "Not running"
        }
    ));
    lines.push(format!(
        "Embedded OpenDis Direct DLL: {} KB",
        EMBEDDED_VERSION_DLL.len() / 1024
    ));
    lines.push(String::new());

    if dirs.is_empty() {
        lines.push("No Discord app-* folders detected under %LOCALAPPDATA%.".to_string());
        return (
            lines.join("\r\n"),
            "No Discord installation found.".to_string(),
        );
    }

    let mut current_count = 0usize;
    let mut other_count = 0usize;
    for d in &dirs {
        let state_label = match d.install_state {
            InstallState::NotInstalled => "Not installed",
            InstallState::InstalledCurrent => {
                current_count += 1;
                "Installed (OpenDis Direct Mode)"
            }
            InstallState::InstalledOther => {
                other_count += 1;
                "Installed (Other / Legacy version.dll)"
            }
        };
        let mut extras = Vec::new();
        if d.has_drover_ini {
            extras.push("drover.ini");
        }
        if d.has_drover_packet_bin {
            extras.push("drover-packet.bin");
        }
        let extra_str = if extras.is_empty() {
            String::new()
        } else {
            format!("  [legacy: {}]", extras.join(", "))
        };
        lines.push(format!(
            "[{}] {} -> {}{}",
            d.channel_name,
            d.app_dir.display(),
            state_label,
            extra_str
        ));
    }

    let footer = if current_count == dirs.len() {
        format!("Ready: OpenDis is active in all {} folder(s).", dirs.len())
    } else if other_count > 0 {
        format!(
            "Found {} folder(s) with another version.dll — click Install OpenDis to update.",
            other_count
        )
    } else {
        format!(
            "Found {} Discord folder(s) — click Install OpenDis to enable.",
            dirs.len()
        )
    };

    (lines.join("\r\n"), footer)
}

unsafe fn refresh_ui() {
    let (summary, footer) = build_status_summary();
    UI.with(|slot| {
        if let Some(ui) = slot.borrow().as_ref() {
            set_text(ui.status_box, &summary);
            set_text(ui.footer_text, &footer);
        }
    });
}

unsafe fn format_report(action: &str, report: &OperationReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "{action}: {} succeeded, {} skipped, {} failed.",
        report.succeeded, report.skipped, report.failed
    ));
    for m in &report.messages {
        lines.push(m.clone());
    }
    for e in &report.errors {
        lines.push(format!("ERROR: {e}"));
    }
    lines.join("\r\n")
}

unsafe fn handle_install() {
    let Some((hwnd, close_discord, clean_legacy)) = UI.with(|slot| {
        slot.borrow().as_ref().map(|ui| {
            (
                ui.hwnd,
                is_checked(ui.chk_close_discord),
                is_checked(ui.chk_clean_legacy),
            )
        })
    }) else {
        return;
    };

    if close_discord && process::is_discord_running() {
        let _ = process::close_discord_processes();
    }

    let Ok(base) = local_app_data_dir() else {
        show_msg(
            hwnd,
            "OpenDis",
            "LOCALAPPDATA environment variable is not set.",
            MB_OK | MB_ICONERROR,
        );
        return;
    };

    let report = install_bytes(&base, EMBEDDED_VERSION_DLL, Channel::All, clean_legacy);
    refresh_ui();

    let summary = format_report("Install", &report);
    if report.failed > 0 || report.dirs_found == 0 {
        let icon = if report.locked_by_discord {
            MB_ICONWARNING
        } else {
            MB_ICONERROR
        };
        show_msg(hwnd, "OpenDis — Install Issue", &summary, MB_OK | icon);
    } else {
        show_msg(
            hwnd,
            "OpenDis — Installed",
            &format!("{summary}\r\n\r\nYou can launch Discord now."),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

unsafe fn handle_uninstall() {
    let Some((hwnd, close_discord, clean_legacy)) = UI.with(|slot| {
        slot.borrow().as_ref().map(|ui| {
            (
                ui.hwnd,
                is_checked(ui.chk_close_discord),
                is_checked(ui.chk_clean_legacy),
            )
        })
    }) else {
        return;
    };

    if close_discord && process::is_discord_running() {
        let _ = process::close_discord_processes();
    }

    let Ok(base) = local_app_data_dir() else {
        show_msg(
            hwnd,
            "OpenDis",
            "LOCALAPPDATA environment variable is not set.",
            MB_OK | MB_ICONERROR,
        );
        return;
    };

    let report = uninstall_dirs(&base, Channel::All, clean_legacy);
    refresh_ui();

    let summary = format_report("Uninstall", &report);
    if report.failed > 0 {
        show_msg(hwnd, "OpenDis — Uninstall Issue", &summary, MB_OK | MB_ICONERROR);
    } else {
        show_msg(hwnd, "OpenDis — Uninstalled", &summary, MB_OK | MB_ICONINFORMATION);
    }
}

unsafe fn draw_owner_button(dis: &DRAWITEMSTRUCT) {
    let hdc = dis.hDC;
    let rc = dis.rcItem;
    let pressed = (dis.itemState & ODS_SELECTED) != 0;
    let focused = (dis.itemState & ODS_FOCUS) != 0;

    let (fill, border, text_col, label) = match dis.CtlID as isize {
        ID_BTN_INSTALL => (
            if pressed { COL_ACCENT_GREEN_PRESSED } else { COL_ACCENT_GREEN },
            if focused { COL_TEXT_PRIMARY } else { COL_ACCENT_GREEN },
            COL_GREEN_TEXT,
            "Install OpenDis",
        ),
        ID_BTN_UNINSTALL => (
            if pressed { COL_DANGER_BG_PRESSED } else { COL_DANGER_BG },
            if focused { COL_TEXT_PRIMARY } else { COL_DANGER_BORDER },
            COL_DANGER_TEXT,
            "Uninstall",
        ),
        _ => (
            if pressed { COL_SECONDARY_BTN_PRESSED } else { COL_SECONDARY_BTN },
            if focused { COL_ACCENT_GREEN } else { COL_BORDER_DARK },
            COL_TEXT_PRIMARY,
            "Refresh",
        ),
    };

    let bg_brush = CreateSolidBrush(COL_BG_DARK);
    FillRect(hdc, &rc, bg_brush);
    DeleteObject(bg_brush as *mut c_void);

    let pen = CreatePen(PS_SOLID as i32, 1, border);
    let brush = CreateSolidBrush(fill);
    let old_pen = SelectObject(hdc, pen as *mut c_void);
    let old_brush = SelectObject(hdc, brush as *mut c_void);

    let radius = 12;
    RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, radius, radius);

    SelectObject(hdc, old_pen);
    SelectObject(hdc, old_brush);
    DeleteObject(pen as *mut c_void);
    DeleteObject(brush as *mut c_void);

    UI.with(|slot| {
        if let Some(ui) = slot.borrow().as_ref() {
            SelectObject(hdc, ui.font_btn as *mut c_void);
        }
    });
    SetBkMode(hdc, TRANSPARENT as i32);
    SetTextColor(hdc, text_col);
    let mut text_rc = rc;
    let mut w = wide(label);
    DrawTextW(
        hdc,
        w.as_mut_ptr(),
        (w.len() - 1) as i32,
        &mut text_rc,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CREATE => {
            enable_dark_title_bar(hwnd);

            let hinst = GetModuleHandleW(std::ptr::null());
            let dpi = system_dpi();
            let font_title = make_font("Segoe UI", 16, FW_BOLD as i32, dpi);
            let font_btn = make_font("Segoe UI", 9, FW_BOLD as i32, dpi);
            let font_body = make_font("Segoe UI", 9, FW_NORMAL as i32, dpi);
            let font_mono = make_font("Consolas", 9, FW_NORMAL as i32, dpi);
            let brush_bg = CreateSolidBrush(COL_BG_DARK);
            let brush_surface = CreateSolidBrush(COL_SURFACE_DARK);

            let icon_size = scale(38, dpi);
            let header_icon = LoadImageW(
                hinst,
                1usize as *const u16,
                IMAGE_ICON,
                icon_size,
                icon_size,
                0,
            ) as HICON;

            let pad = scale(20, dpi);
            let client_w = scale(576, dpi);
            let inner_w = client_w - pad * 2;
            let text_x = pad + icon_size + scale(12, dpi);
            let header_text_w = client_w - text_x - pad;

            let title_lbl = CreateWindowExW(
                0,
                wide("STATIC").as_ptr(),
                wide("OpenDis").as_ptr(),
                WS_CHILD | WS_VISIBLE | SS_LEFT_VAL,
                text_x,
                scale(15, dpi),
                header_text_w,
                scale(28, dpi),
                hwnd,
                std::ptr::null_mut(),
                hinst,
                std::ptr::null(),
            );
            set_font(title_lbl, font_title);

            let subtitle_lbl = CreateWindowExW(
                0,
                wide("STATIC").as_ptr(),
                wide("Direct-Mode Discord voice bypass — zero proxy, zero config.").as_ptr(),
                WS_CHILD | WS_VISIBLE | SS_LEFT_VAL,
                text_x,
                scale(43, dpi),
                header_text_w,
                scale(20, dpi),
                hwnd,
                ID_SUBTITLE_TEXT as _,
                hinst,
                std::ptr::null(),
            );
            set_font(subtitle_lbl, font_body);

            let status_box = CreateWindowExW(
                0,
                wide("EDIT").as_ptr(),
                wide("").as_ptr(),
                WS_CHILD
                    | WS_VISIBLE
                    | WS_BORDER
                    | WS_VSCROLL
                    | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32,
                pad,
                scale(78, dpi),
                inner_w,
                scale(185, dpi),
                hwnd,
                ID_STATUS_BOX as _,
                hinst,
                std::ptr::null(),
            );
            set_font(status_box, font_mono);

            let empty_theme = wide("");
            let chk_close = CreateWindowExW(
                0,
                wide("BUTTON").as_ptr(),
                wide("Close running Discord automatically before install/uninstall").as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
                pad,
                scale(276, dpi),
                inner_w,
                scale(22, dpi),
                hwnd,
                ID_CHK_CLOSE_DISCORD as _,
                hinst,
                std::ptr::null(),
            );
            set_font(chk_close, font_body);
            SetWindowTheme(chk_close, empty_theme.as_ptr(), empty_theme.as_ptr());
            SendMessageW(chk_close, BM_SETCHECK, BST_CHECKED_VAL as WPARAM, 0);

            let chk_clean = CreateWindowExW(
                0,
                wide("BUTTON").as_ptr(),
                wide("Remove legacy drover.ini and drover-packet.bin files").as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
                pad,
                scale(302, dpi),
                inner_w,
                scale(22, dpi),
                hwnd,
                ID_CHK_CLEAN_LEGACY as _,
                hinst,
                std::ptr::null(),
            );
            set_font(chk_clean, font_body);
            SetWindowTheme(chk_clean, empty_theme.as_ptr(), empty_theme.as_ptr());

            let btn_y = scale(338, dpi);
            let btn_h = scale(36, dpi);
            let btn_gap = scale(10, dpi);
            let btn_install_w = scale(196, dpi);
            let btn_uninstall_w = scale(132, dpi);
            let btn_refresh_w = inner_w - btn_install_w - btn_uninstall_w - btn_gap * 2;

            let btn_install = CreateWindowExW(
                0,
                wide("BUTTON").as_ptr(),
                wide("Install OpenDis").as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                pad,
                btn_y,
                btn_install_w,
                btn_h,
                hwnd,
                ID_BTN_INSTALL as _,
                hinst,
                std::ptr::null(),
            );
            set_font(btn_install, font_btn);

            let btn_uninstall = CreateWindowExW(
                0,
                wide("BUTTON").as_ptr(),
                wide("Uninstall").as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                pad + btn_install_w + btn_gap,
                btn_y,
                btn_uninstall_w,
                btn_h,
                hwnd,
                ID_BTN_UNINSTALL as _,
                hinst,
                std::ptr::null(),
            );
            set_font(btn_uninstall, font_btn);

            let btn_refresh = CreateWindowExW(
                0,
                wide("BUTTON").as_ptr(),
                wide("Refresh").as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                pad + btn_install_w + btn_uninstall_w + btn_gap * 2,
                btn_y,
                btn_refresh_w,
                btn_h,
                hwnd,
                ID_BTN_REFRESH as _,
                hinst,
                std::ptr::null(),
            );
            set_font(btn_refresh, font_btn);

            let footer_text = CreateWindowExW(
                0,
                wide("STATIC").as_ptr(),
                wide("").as_ptr(),
                WS_CHILD | WS_VISIBLE | SS_LEFT_VAL,
                pad,
                scale(388, dpi),
                inner_w,
                scale(22, dpi),
                hwnd,
                ID_FOOTER_TEXT as _,
                hinst,
                std::ptr::null(),
            );
            set_font(footer_text, font_body);

            UI.with(|slot| {
                *slot.borrow_mut() = Some(UiHandles {
                    hwnd,
                    status_box,
                    subtitle_lbl,
                    chk_close_discord: chk_close,
                    chk_clean_legacy: chk_clean,
                    footer_text,
                    font_title,
                    font_btn,
                    font_body,
                    font_mono,
                    brush_bg,
                    brush_surface,
                    header_icon,
                    dpi,
                });
            });

            refresh_ui();
            0
        }
        WM_ERASEBKGND => {
            let hdc = wparam as HDC;
            let mut rc: RECT = std::mem::zeroed();
            windows_sys::Win32::UI::WindowsAndMessaging::GetClientRect(hwnd, &mut rc);
            UI.with(|slot| {
                if let Some(ui) = slot.borrow().as_ref() {
                    FillRect(hdc, &rc, ui.brush_bg);
                }
            });
            1
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            UI.with(|slot| {
                if let Some(ui) = slot.borrow().as_ref() {
                    if !ui.header_icon.is_null() {
                        let size = scale(38, ui.dpi);
                        DrawIconEx(
                            hdc,
                            scale(20, ui.dpi),
                            scale(20, ui.dpi),
                            ui.header_icon,
                            size,
                            size,
                            0,
                            std::ptr::null_mut(),
                            DI_NORMAL,
                        );
                    }
                }
            });
            EndPaint(hwnd, &ps);
            0
        }
        WM_CTLCOLORSTATIC => {
            let hdc = wparam as HDC;
            let ctrl = lparam as HWND;
            SetBkMode(hdc, TRANSPARENT as i32);
            let mut result: LRESULT = 0;
            UI.with(|slot| {
                if let Some(ui) = slot.borrow().as_ref() {
                    if ctrl == ui.status_box {
                        SetTextColor(hdc, COL_TEXT_PRIMARY);
                        SetBkColor(hdc, COL_SURFACE_DARK);
                        result = ui.brush_surface as LRESULT;
                    } else if ctrl == ui.subtitle_lbl || ctrl == ui.footer_text {
                        SetTextColor(hdc, COL_TEXT_SECONDARY);
                        SetBkColor(hdc, COL_BG_DARK);
                        result = ui.brush_bg as LRESULT;
                    } else {
                        SetTextColor(hdc, COL_TEXT_PRIMARY);
                        SetBkColor(hdc, COL_BG_DARK);
                        result = ui.brush_bg as LRESULT;
                    }
                }
            });
            result
        }
        WM_CTLCOLOREDIT => {
            let hdc = wparam as HDC;
            SetTextColor(hdc, COL_TEXT_PRIMARY);
            SetBkColor(hdc, COL_SURFACE_DARK);
            let mut result: LRESULT = 0;
            UI.with(|slot| {
                if let Some(ui) = slot.borrow().as_ref() {
                    result = ui.brush_surface as LRESULT;
                }
            });
            result
        }
        WM_DRAWITEM => {
            let dis = &*(lparam as *const DRAWITEMSTRUCT);
            draw_owner_button(dis);
            1
        }
        WM_COMMAND => {
            let cmd_id = (wparam & 0xffff) as isize;
            match cmd_id {
                ID_BTN_INSTALL => handle_install(),
                ID_BTN_UNINSTALL => handle_uninstall(),
                ID_BTN_REFRESH => refresh_ui(),
                _ => {}
            }
            0
        }
        WM_CLOSE => {
            PostQuitMessage(0);
            0
        }
        WM_DESTROY => {
            UI.with(|slot| {
                if let Some(ui) = slot.borrow_mut().take() {
                    for obj in [
                        ui.font_title as *mut c_void,
                        ui.font_btn as *mut c_void,
                        ui.font_body as *mut c_void,
                        ui.font_mono as *mut c_void,
                        ui.brush_bg as *mut c_void,
                        ui.brush_surface as *mut c_void,
                    ] {
                        if !obj.is_null() {
                            DeleteObject(obj);
                        }
                    }
                }
            });
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn main() {
    unsafe {
        let icc = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_STANDARD_CLASSES,
        };
        InitCommonControlsEx(&icc);

        let hinst = GetModuleHandleW(std::ptr::null());
        let class_name = wide("OpenDisInstallerWnd");

        let app_icon = LoadImageW(
            hinst,
            1usize as *const u16,
            IMAGE_ICON,
            0,
            0,
            LR_DEFAULTSIZE,
        ) as HICON;
        let sm_icon = LoadImageW(
            hinst,
            1usize as *const u16,
            IMAGE_ICON,
            GetSystemMetrics(49), // SM_CXSMICON
            GetSystemMetrics(50), // SM_CYSMICON
            0,
        ) as HICON;
        let bg_brush = CreateSolidBrush(COL_BG_DARK);

        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: app_icon,
            hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
            hbrBackground: bg_brush,
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
            hIconSm: if !sm_icon.is_null() { sm_icon } else { app_icon },
        };

        if RegisterClassExW(&wc) == 0 {
            DeleteObject(bg_brush as *mut c_void);
            return;
        }

        let dpi = system_dpi();
        let win_w = scale(592, dpi);
        let win_h = scale(458, dpi);
        let screen_w = GetSystemMetrics(SM_CXSCREEN);
        let screen_h = GetSystemMetrics(SM_CYSCREEN);
        let pos_x = ((screen_w - win_w) / 2).max(0);
        let pos_y = ((screen_h - win_h) / 2).max(0);

        let title = wide("OpenDis");
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
            pos_x,
            pos_y,
            win_w,
            win_h,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );

        if hwnd.is_null() {
            DeleteObject(bg_brush as *mut c_void);
            return;
        }

        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            if IsDialogMessageW(hwnd, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        DeleteObject(bg_brush as *mut c_void);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_dll_is_valid_pe_and_process_check_works() {
        assert!(EMBEDDED_VERSION_DLL.len() > 100_000);
        assert_eq!(&EMBEDDED_VERSION_DLL[0..2], b"MZ");
        let _running = process::is_discord_running();
    }
}
