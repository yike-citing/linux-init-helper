#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

/// 启动前便携宿主零残留配置与离线 WebView2 运行时检测：
/// 1. 若 exe 同级存在 `data/` 目录，强制把 `WEBVIEW2_USER_DATA_FOLDER` 重定向至 `data/webview2_cache`，确保借用宿主机 C 盘 `%LOCALAPPDATA%` 零写入；
/// 2. 若 exe 同级存在 `webview2/msedgewebview2.exe`，自动启用离线 Fixed Version WebView2；
/// 3. Windows 下若既无本地离线 `webview2/`，注册表亦未检测到系统 WebView2 Runtime，弹窗清晰指引离线部署方案并退出。
fn configure_portable_and_check_webview2() {
    let exe_dir: Option<PathBuf> = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));

    let mut has_local_webview2 = false;

    if let Some(ref dir) = exe_dir {
        let portable_data = dir.join("data");
        if portable_data.is_dir() {
            let wv2_cache = portable_data.join("webview2_cache");
            let _ = std::fs::create_dir_all(&wv2_cache);
            // 便携模式无条件强制覆盖 WEBVIEW2_USER_DATA_FOLDER，防止宿主全局环境变量导致缓存泄露至 C 盘
            std::env::set_var("WEBVIEW2_USER_DATA_FOLDER", &wv2_cache);
        }
    }

    // 放行外部显式配置的离线 Fixed Version WebView2 路径
    if let Some(ext_wv2) = std::env::var_os("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER") {
        let ext_dir = PathBuf::from(ext_wv2);
        if ext_dir.join("msedgewebview2.exe").is_file() {
            has_local_webview2 = true;
        }
    }

    if !has_local_webview2 {
        if let Some(ref dir) = exe_dir {
            let local_wv2_dir = dir.join("webview2");
            let local_wv2_exe = local_wv2_dir.join("msedgewebview2.exe");
            if local_wv2_exe.is_file() {
                std::env::set_var("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", &local_wv2_dir);
                has_local_webview2 = true;
            }
        }
    }

    #[cfg(target_os = "windows")]
    if !has_local_webview2 && !win_webview2::detect_system_webview2_installed() {
        let exe_hint = exe_dir
            .as_ref()
            .map(|d| d.join("webview2").display().to_string())
            .unwrap_or_else(|| "<程序目录>\\webview2".to_string());
        let title = "缺少 Microsoft Edge WebView2 运行库 — linux初始化助手 v0.5.0";
        let body = format!(
            "当前 Windows 系统未安装 Microsoft Edge WebView2 Runtime，且程序同级未发现离线运行库。\r\n\r\n\
【推荐：U 盘免安装离线便携部署】\r\n\
1. 在有网电脑下载 Microsoft Edge WebView2 Fixed Version (x64) 离线包；\r\n\
2. 解压至程序同级目录：\r\n   {}\r\n\
   （确保该目录内直接包含 msedgewebview2.exe）；\r\n\
3. 重新启动本程序即可免安装离线运行，且不向宿主 C 盘写入缓存。\r\n\r\n\
【或：系统安装运行库】\r\n\
运行微软官方离线安装包 MicrosoftEdgeWebView2RuntimeInstallerX64.exe 后重试。",
            exe_hint
        );
        win_webview2::show_error_dialog(title, &body);
        std::process::exit(1);
    }

    #[cfg(not(target_os = "windows"))]
    let _ = has_local_webview2;
}

#[cfg(target_os = "windows")]
mod win_webview2 {
    use std::ffi::c_void;

    type HKEY = *mut c_void;

    // Win64 ABI 规范：预定义 HKEY 常量须经由 32 位有符号整数符号扩展至 64 位（0xFFFFFFFF80000001 / 0xFFFFFFFF80000002）
    const HKEY_CURRENT_USER: HKEY = (0x8000_0001u32 as i32) as isize as HKEY;
    const HKEY_LOCAL_MACHINE: HKEY = (0x8000_0002u32 as i32) as isize as HKEY;
    const KEY_READ: u32 = 0x0002_0019;
    const REG_SZ: u32 = 1;
    const MB_OK: u32 = 0x0000_0000;
    const MB_ICONERROR: u32 = 0x0000_0010;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: HKEY,
            sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut HKEY,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: HKEY,
            value_name: *const u16,
            reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: HKEY) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            hwnd: *mut c_void,
            lp_text: *const u16,
            lp_caption: *const u16,
            u_type: u32,
        ) -> i32;
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn query_reg_pv(root: HKEY, subkey: &str) -> Option<String> {
        let sub_w = to_wide_nul(subkey);
        let val_w = to_wide_nul("pv");
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc != 0 || hkey.is_null() {
            return None;
        }
        let mut val_type: u32 = 0;
        let mut buf = [0u16; 128];
        let mut cb: u32 = (buf.len() * 2) as u32;
        let qrc = unsafe {
            RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                buf.as_mut_ptr() as *mut u8,
                &mut cb,
            )
        };
        unsafe {
            RegCloseKey(hkey);
        }
        if qrc != 0 || val_type != REG_SZ || cb < 2 {
            return None;
        }
        let words = (cb as usize / 2).min(buf.len());
        let trimmed_len = buf[..words]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(words);
        let s = String::from_utf16_lossy(&buf[..trimmed_len])
            .trim()
            .to_string();
        if s.is_empty() || s == "0.0.0.0" {
            None
        } else {
            Some(s)
        }
    }

    pub fn detect_system_webview2_installed() -> bool {
        const SUBKEYS: [(HKEY, &str); 4] = [
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
            ),
            (
                HKEY_CURRENT_USER,
                r"Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
            ),
            (
                HKEY_CURRENT_USER,
                r"Software\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
            ),
        ];
        SUBKEYS
            .iter()
            .any(|(root, key)| query_reg_pv(*root, key).is_some())
    }

    pub fn show_error_dialog(title: &str, body: &str) {
        let t = to_wide_nul(title);
        let b = to_wide_nul(body);
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                b.as_ptr(),
                t.as_ptr(),
                MB_OK | MB_ICONERROR,
            );
        }
    }
}

fn main() {
    configure_portable_and_check_webview2();
    linux_init_tool_lib::run()
}
