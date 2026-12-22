//! Read per-user Windows personalization, window helpers, and UAC relaunch.
use std::net::IpAddr;
use windows::{
    Win32::{
        Foundation::{FILETIME, HWND, SYSTEMTIME},
        Networking::WinSock::{
            AF_INET, AF_INET6, GetNameInfoW, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, NI_NAMEREQD,
            SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_IN6_0, WSADATA, WSAStartup, socklen_t,
        },
        System::{
            Registry::*,
            Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime},
        },
        UI::{
            Shell::{IsUserAnAdmin, ShellExecuteW},
            WindowsAndMessaging::{
                HWND_TOPMOST, SW_SHOWNORMAL, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SetWindowPos,
            },
        },
    },
    core::{HSTRING, PCWSTR, w},
};
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Personalization {
    pub dark: Option<bool>,
    pub accent: Option<u32>,
}
fn dword(key: PCWSTR, name: PCWSTR) -> Option<u32> {
    let mut data = 0u32;
    let mut size = 4;
    let result = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key,
            name,
            RRF_RT_REG_DWORD,
            None,
            Some(std::ptr::from_mut(&mut data).cast()),
            Some(&mut size),
        )
    };
    (result.is_ok() && size == 4).then_some(data)
}
fn rgb_from_abgr(color: u32) -> u32 {
    color.swap_bytes() >> 8
}
pub fn personalization() -> Personalization {
    let dark = dword(
        w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"),
        w!("AppsUseLightTheme"),
    )
    .map(|light| light == 0);
    let accent = dword(w!(r"Software\Microsoft\Windows\DWM"), w!("AccentColor")).map(rgb_from_abgr);
    Personalization { dark, accent }
}

/// Returns `true` if the current user's Windows UI language is Russian (`ru-*`).
pub fn system_is_russian() -> bool {
    let mut buf = [0u16; 64];
    let mut size = (buf.len() * 2) as u32;
    let ok = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!(r"Control Panel\Desktop"),
            w!("PreferredUILanguages"),
            RRF_RT_REG_MULTI_SZ | RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut size),
        )
        .is_ok()
    };
    if ok && size >= 4 {
        let s = String::from_utf16_lossy(&buf[..(size as usize / 2)]);
        let first = s.split('\0').next().unwrap_or("");
        if !first.is_empty() {
            return first.to_ascii_lowercase().starts_with("ru");
        }
    }
    let mut size = (buf.len() * 2) as u32;
    let ok = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!(r"Control Panel\International"),
            w!("LocaleName"),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut size),
        )
        .is_ok()
    };
    if ok && size >= 4 {
        let s = String::from_utf16_lossy(&buf[..(size as usize / 2)]);
        return s
            .trim_end_matches('\0')
            .to_ascii_lowercase()
            .starts_with("ru");
    }
    false
}
pub fn elevated() -> bool {
    unsafe { IsUserAnAdmin().as_bool() }
}
pub fn relaunch(source: Option<&std::path::Path>, restarting: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let arg = match source {
        Some(p) if p.as_os_str().is_empty() => HSTRING::from("\"\""),
        Some(p) => {
            let path = std::path::absolute(p).map_err(|e| e.to_string())?;
            if !path.is_file() {
                return Err("Исходный профиль недоступен".into());
            }
            let mut quoted = std::ffi::OsString::from("\"");
            quoted.push(path);
            quoted.push("\"");
            HSTRING::from(quoted.as_os_str())
        }
        None => HSTRING::new(),
    };
    let arg = if restarting {
        let mut args = std::ffi::OsString::from("--restart-elevated ");
        args.push(arg.to_os_string());
        HSTRING::from(args.as_os_str())
    } else {
        arg
    };
    let result = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            &HSTRING::from(exe.as_os_str()),
            &arg,
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if result.0 as isize <= 32 {
        Err("Перезапуск отменён или отклонён Windows".into())
    } else {
        Ok(())
    }
}

/// Pins a popup window above normal windows without stealing input focus.
pub fn set_window_topmost(hwnd: std::num::NonZeroIsize) {
    unsafe {
        let _ = SetWindowPos(
            HWND(hwnd.get() as *mut core::ffi::c_void),
            Some(HWND_TOPMOST),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
    }
}

/// Checks whether the Windows Task Scheduler logon task for Rivetwall exists.
pub fn autostart_enabled() -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::process::Command::new("schtasks.exe")
        .args(["/Query", "/TN", "Rivetwall"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Enables or disables elevated logon autostart via Windows Task Scheduler (no UAC prompt on login).
pub fn set_autostart(enable: bool) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = if enable {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let tr = format!("\"{}\"", exe.display());
        std::process::Command::new("schtasks.exe")
            .args([
                "/Create",
                "/F",
                "/TN",
                "Rivetwall",
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
                "/TR",
                &tr,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| e.to_string())?
    } else {
        std::process::Command::new("schtasks.exe")
            .args(["/Delete", "/F", "/TN", "Rivetwall"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| e.to_string())?
    };
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        if msg.is_empty() {
            Err("Не удалось изменить задачу автозапуска (нужны права администратора)".into())
        } else {
            Err(msg)
        }
    }
}

/// Formats a Unix timestamp in milliseconds as local `DD.MM.YYYY HH:MM:SS` using Windows timezone.
pub fn format_local_datetime(unix_ms: u64) -> String {
    // Windows FILETIME epoch is 1601-01-01 (11644473600 seconds before 1970-01-01), in 100ns ticks.
    const EPOCH_DIFF_MS: u64 = 11_644_473_600_000;
    let ticks = unix_ms.saturating_add(EPOCH_DIFF_MS).saturating_mul(10_000);
    let utc = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut utc_st = SYSTEMTIME::default();
    let mut local_st = SYSTEMTIME::default();
    unsafe {
        if FileTimeToSystemTime(&utc, &mut utc_st).is_ok()
            && SystemTimeToTzSpecificLocalTime(None, &utc_st, &mut local_st).is_ok()
        {
            return format!(
                "{:02}.{:02}.{:04} {:02}:{:02}:{:02}",
                local_st.wDay,
                local_st.wMonth,
                local_st.wYear,
                local_st.wHour,
                local_st.wMinute,
                local_st.wSecond
            );
        }
    }
    let sec = unix_ms / 1000;
    format!(
        "{:02}:{:02}:{:02}",
        sec / 3600 % 24,
        sec / 60 % 60,
        sec % 60
    )
}

/// Best-effort reverse DNS lookup (PTR record) for an IP address. Run on a background thread.
pub fn reverse_dns(ip: IpAddr) -> Option<String> {
    if ip.is_unspecified() || ip.is_loopback() {
        return None;
    }
    unsafe {
        let mut wsa = WSADATA::default();
        if WSAStartup(0x0202, &mut wsa) != 0 {
            return None;
        }
        let mut host = [0u16; 256];
        let rc = match ip {
            IpAddr::V4(v4) => {
                let sa = SOCKADDR_IN {
                    sin_family: AF_INET,
                    sin_port: 0,
                    sin_addr: IN_ADDR {
                        S_un: IN_ADDR_0 {
                            S_addr: u32::from_ne_bytes(v4.octets()),
                        },
                    },
                    sin_zero: [0; 8],
                };
                GetNameInfoW(
                    (&sa as *const SOCKADDR_IN).cast::<SOCKADDR>(),
                    socklen_t(size_of::<SOCKADDR_IN>() as i32),
                    Some(&mut host),
                    None,
                    NI_NAMEREQD as i32,
                )
            }
            IpAddr::V6(v6) => {
                let sa = SOCKADDR_IN6 {
                    sin6_family: AF_INET6,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: IN6_ADDR {
                        u: IN6_ADDR_0 { Byte: v6.octets() },
                    },
                    Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
                };
                GetNameInfoW(
                    (&sa as *const SOCKADDR_IN6).cast::<SOCKADDR>(),
                    socklen_t(size_of::<SOCKADDR_IN6>() as i32),
                    Some(&mut host),
                    None,
                    NI_NAMEREQD as i32,
                )
            }
        };
        if rc != 0 {
            return None;
        }
        let len = host.iter().position(|&c| c == 0).unwrap_or(host.len());
        let name = String::from_utf16_lossy(&host[..len]).trim().to_owned();
        (!name.is_empty() && name != ip.to_string()).then_some(name)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn converts_accent_channels() {
        assert_eq!(super::rgb_from_abgr(0xff563412), 0x123456);
    }

    #[test]
    fn formats_local_datetime() {
        let formatted = super::format_local_datetime(1_700_000_000_000);
        assert_eq!(formatted.len(), 19);
        assert_eq!(&formatted[2..3], ".");
        assert_eq!(&formatted[5..6], ".");
        assert_eq!(&formatted[10..11], " ");
        assert_eq!(&formatted[13..14], ":");
        assert_eq!(&formatted[16..17], ":");
    }
}

/// Auto-reset event scoped to the interactive Windows session. The first
/// process owns it until exit, subsequent launches request activation.
pub struct Instance(windows::Win32::Foundation::HANDLE);
impl Instance {
    pub fn acquire() -> Result<Option<Self>, String> {
        Self::named(w!("Local\\Rivetwall.Desktop.Activate.v1"))
    }
    pub fn acquire_isolated() -> Result<Self, String> {
        use windows::Win32::System::Threading::CreateEventW;
        unsafe {
            Ok(Self(
                CreateEventW(None, false, false, PCWSTR::null()).map_err(|e| e.to_string())?,
            ))
        }
    }
    fn named(name: PCWSTR) -> Result<Option<Self>, String> {
        use windows::Win32::{
            Foundation::{ERROR_ALREADY_EXISTS, GetLastError},
            System::Threading::{CreateEventW, SetEvent},
        };
        unsafe {
            let event = Self(CreateEventW(None, false, false, name).map_err(|e| e.to_string())?);
            if GetLastError() == ERROR_ALREADY_EXISTS {
                SetEvent(event.0).map_err(|e| e.to_string())?;
                return Ok(None);
            }
            Ok(Some(event))
        }
    }
    pub fn poll(&self, hwnd: std::num::NonZeroIsize, minimize_to_tray: bool) {
        use windows::Win32::{
            Foundation::WAIT_OBJECT_0, System::Threading::WaitForSingleObject,
            UI::WindowsAndMessaging::*,
        };
        let hwnd = HWND(hwnd.get() as *mut _);
        unsafe {
            if WaitForSingleObject(self.0, 0) == WAIT_OBJECT_0 {
                let _ = ShowWindow(
                    hwnd,
                    if IsIconic(hwnd).as_bool() {
                        SW_RESTORE
                    } else {
                        SW_SHOW
                    },
                );
                let _ = SetForegroundWindow(hwnd);
            } else if minimize_to_tray
                && IsWindowVisible(hwnd).as_bool()
                && IsIconic(hwnd).as_bool()
            {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
        }
    }
}
impl Drop for Instance {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.0);
        }
    }
}
#[test]
fn second_instance_signals_owner_and_releases_on_exit() {
    use windows::Win32::{
        Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::Threading::WaitForSingleObject,
    };
    let name = HSTRING::from(format!("Local\\Rivetwall.Test.{}", std::process::id()));
    let first = Instance::named(PCWSTR(name.as_ptr())).unwrap().unwrap();
    assert!(Instance::named(PCWSTR(name.as_ptr())).unwrap().is_none());
    unsafe {
        assert_eq!(WaitForSingleObject(first.0, 0), WAIT_OBJECT_0);
        assert_eq!(WaitForSingleObject(first.0, 0), WAIT_TIMEOUT);
    }
    drop(first);
    assert!(Instance::named(PCWSTR(name.as_ptr())).unwrap().is_some());
}
