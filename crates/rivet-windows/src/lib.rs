//! Read-only local inventory. No policy changes, drivers or elevation.
use std::collections::BTreeMap;
use windows::{
    Management::Deployment::PackageManager,
    Win32::{
        Foundation::*,
        NetworkManagement::WindowsFilteringPlatform::*,
        System::{
            Diagnostics::ToolHelp::*, Rpc::RPC_C_AUTHN_WINNT, Services::*, Threading::*, WinRT::*,
        },
    },
    core::{HSTRING, PCWSTR, PWSTR, Result as WinResult},
};
pub mod blocklists;
pub mod desktop;
mod http;
pub mod icons;
pub mod identity;
pub mod ipcheck;
pub mod netif;
pub mod pipe;
pub mod scm;
pub mod sid;
pub mod sound;
pub mod tcp;
pub mod tray;
pub mod updates;
pub mod watcher;
pub mod wfp_events;
pub mod wfp_live;

#[derive(Default, Debug)]
pub struct Item {
    pub name: String,
    pub identity: String,
    pub state: String,
    pub icon: Option<Vec<u8>>,
}
pub type Items = Result<Vec<Item>, String>;

pub struct Inventory {
    pub programs: Items,
    pub connections: Result<Vec<tcp::Connection>, String>,
    pub services: Items,
    pub packages: Items,
    pub interfaces: Result<Vec<netif::NetworkInterface>, String>,
    pub wfp: Result<(), u32>,
}

pub fn inspect(with_icons: bool) -> Inventory {
    Inventory {
        wfp: probe(),
        connections: tcp::established(),
        programs: programs(with_icons).map_err(|e| e.to_string()),
        services: services().map_err(|e| e.to_string()),
        packages: packages().map_err(|e| e.to_string()),
        interfaces: netif::list(),
    }
}

pub fn probe() -> Result<(), u32> {
    let mut engine = HANDLE::default();
    // Null server means local BFE, default credentials. No transaction or filters.
    unsafe {
        let code = FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut engine);
        if code != 0 {
            return Err(code);
        }
        match FwpmEngineClose0(engine) {
            0 => Ok(()),
            e => Err(e),
        }
    }
}

struct Owned(HANDLE);
impl Drop for Owned {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}
fn path(pid: u32, buf: &mut [u16]) -> WinResult<String> {
    // Query only. Inaccessible and terminated processes are skipped.
    unsafe {
        let h = Owned(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)?);
        let mut len = buf.len() as u32;
        QueryFullProcessImageNameW(
            h.0,
            PROCESS_NAME_FORMAT(0),
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )?;
        Ok(String::from_utf16_lossy(&buf[..len as usize]))
    }
}
/// Information about the parent process that spawned a running executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentProcess {
    pub pid: u32,
    pub parent_pid: u32,
    pub parent_name: String,
    pub parent_path: Option<String>,
}

/// Finds a running instance of `exe` and resolves its parent process name/PID/path.
pub fn parent_process_for_exe(exe: &str) -> Option<ParentProcess> {
    let mut entries: std::collections::HashMap<u32, (u32, String)> =
        std::collections::HashMap::new();
    let mut buf = vec![0u16; 32768];
    let mut matched: Option<(u32, u32)> = None;
    let target_name = exe.rsplit('\\').next().unwrap_or(exe);

    unsafe {
        let snap = Owned(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?);
        let mut info = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap.0, &mut info).is_err() {
            return None;
        }
        loop {
            let end = info
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(info.szExeFile.len());
            let proc_name = String::from_utf16_lossy(&info.szExeFile[..end]);
            let pid = info.th32ProcessID;
            let ppid = info.th32ParentProcessID;
            if matched.is_none()
                && proc_name.eq_ignore_ascii_case(target_name)
                && path(pid, &mut buf)
                    .ok()
                    .is_some_and(|p| p.eq_ignore_ascii_case(exe))
            {
                matched = Some((pid, ppid));
            }
            entries.insert(pid, (ppid, proc_name));
            if Process32NextW(snap.0, &mut info).is_err() {
                break;
            }
        }
    }

    let (pid, parent_pid) = matched?;
    let parent_path = path(parent_pid, &mut buf).ok();
    let parent_name = parent_path
        .as_deref()
        .and_then(|p| p.rsplit('\\').next())
        .map(str::to_owned)
        .or_else(|| entries.get(&parent_pid).map(|(_, n)| n.clone()))
        .unwrap_or_else(|| format!("PID {parent_pid}"));
    Some(ParentProcess {
        pid,
        parent_pid,
        parent_name,
        parent_path,
    })
}

/// Keep OS process handles to avoid mistaking PID reuse for a still-running app.
pub struct RunningApp(Vec<Owned>);
impl RunningApp {
    pub fn capture(exe: &str) -> Result<Self, String> {
        let mut handles = vec![];
        let mut buf = vec![0u16; 32768];
        unsafe {
            let snap =
                Owned(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).map_err(|e| e.to_string())?);
            let mut entry = PROCESSENTRY32W {
                dwSize: size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            Process32FirstW(snap.0, &mut entry).map_err(|e| e.to_string())?;
            loop {
                if let Ok(h) = OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                    false,
                    entry.th32ProcessID,
                ) {
                    let h = Owned(h);
                    let mut len = buf.len() as u32;
                    if QueryFullProcessImageNameW(
                        h.0,
                        PROCESS_NAME_FORMAT(0),
                        PWSTR(buf.as_mut_ptr()),
                        &mut len,
                    )
                    .is_ok()
                        && String::from_utf16_lossy(&buf[..len as usize]).eq_ignore_ascii_case(exe)
                    {
                        handles.push(h)
                    }
                }
                if Process32NextW(snap.0, &mut entry).is_err() {
                    break;
                }
            }
        }
        if handles.is_empty() {
            return Err("Нет запущенных процессов этого EXE".into());
        }
        Ok(Self(handles))
    }
    pub fn running(&self) -> bool {
        self.0
            .iter()
            .any(|h| unsafe { WaitForSingleObject(h.0, 0) == WAIT_TIMEOUT })
    }
}
fn programs(with_icons: bool) -> WinResult<Vec<Item>> {
    let mut found = BTreeMap::new();
    let mut buf = vec![0u16; 32768];
    // The snapshot and PROCESSENTRY32W are valid for the entire walk.
    unsafe {
        let h = Owned(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)?);
        let mut info = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        Process32FirstW(h.0, &mut info)?;
        loop {
            if let Ok(p) = path(info.th32ProcessID, &mut buf)
                && p.as_bytes().get(1..3) == Some(b":\\")
                && p.to_ascii_lowercase().ends_with(".exe")
            {
                let entry = found.entry(p.to_ascii_lowercase()).or_insert((p, 0usize));
                entry.1 += 1;
            }
            if let Err(e) = Process32NextW(h.0, &mut info) {
                if e.code() != ERROR_NO_MORE_FILES.to_hresult() {
                    return Err(e);
                }
                break;
            }
        }
    }
    let mut rows: Vec<_> = found
        .into_values()
        .map(|(identity, n)| Item {
            name: identity.rsplit('\\').next().unwrap_or(&identity).into(),
            identity,
            state: format!("× {n}"),
            icon: None,
        })
        .collect();
    rows.sort_by_cached_key(|i| i.name.to_lowercase());
    if with_icons {
        for item in rows.iter_mut().take(256) {
            item.icon = icons::extract(&item.identity)
        }
    }
    Ok(rows)
}

struct Manager(SC_HANDLE);
impl Drop for Manager {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}
fn services() -> WinResult<Vec<Item>> {
    let mut out = vec![];
    // Aligned storage for the returned array and the strings trailing it.
    let mut data = vec![0usize; 262144 / size_of::<usize>()];
    let mut resume = 0;
    unsafe {
        let scm = Manager(OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE)?);
        loop {
            let (mut need, mut count) = (0, 0);
            let buf = std::slice::from_raw_parts_mut(
                data.as_mut_ptr().cast::<u8>(),
                size_of_val(data.as_slice()),
            );
            let status = EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                Some(buf),
                &mut need,
                &mut count,
                Some(&mut resume),
                None,
            );
            if let Err(ref err) = status
                && (err.code() != ERROR_MORE_DATA.to_hresult() || count == 0)
            {
                return Err(err.clone());
            }
            // SCM owns no pointers after the next call. Copy both names now.
            let rows = std::slice::from_raw_parts(
                data.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
                count as usize,
            );
            for row in rows {
                let s = row.ServiceStatusProcess;
                out.push(Item {
                    name: row.lpDisplayName.to_string().unwrap_or_default(),
                    identity: row.lpServiceName.to_string().unwrap_or_default(),
                    state: match s.dwCurrentState {
                        SERVICE_RUNNING => format!("PID {}", s.dwProcessId),
                        SERVICE_STOPPED => "Остановлена".into(),
                        SERVICE_PAUSED => "Пауза".into(),
                        _ => "Переход".into(),
                    },
                    icon: None,
                });
            }
            if status.is_ok() {
                break;
            }
        }
    }
    out.sort_by_cached_key(|i| i.name.to_lowercase());
    Ok(out)
}

struct Apartment;
impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { RoUninitialize() }
    }
}
fn packages() -> WinResult<Vec<Item>> {
    // Called on a worker thread. Release WinRT objects before the apartment.
    unsafe { RoInitialize(RO_INIT_MULTITHREADED)? };
    let _apt = Apartment;
    let manager = PackageManager::new()?;
    let list = manager.FindPackagesByUserSecurityId(&HSTRING::new())?;
    let mut rows = vec![];
    for package in list {
        let id = package.Id()?;
        let v = id.Version()?;
        rows.push(Item {
            name: id.Name()?.to_string(),
            identity: id.FamilyName()?.to_string(),
            state: format!("{}.{}.{}.{}", v.Major, v.Minor, v.Build, v.Revision),
            icon: None,
        });
    }
    rows.sort_by_cached_key(|i| i.name.to_lowercase());
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn timer_tracks_real_handles_and_rejects_unknown_paths() {
        let path = std::env::current_exe().unwrap();
        assert!(
            RunningApp::capture(path.to_str().unwrap())
                .unwrap()
                .running()
        );
        assert!(RunningApp::capture(r"C:\no-such-process-104cff.exe").is_err());
    }
    #[test]
    fn current_executable_is_enumerated_once() {
        let paths = programs(false).unwrap();
        let exe = std::env::current_exe().unwrap();
        let matches = paths
            .iter()
            .filter(|row| row.identity.eq_ignore_ascii_case(&exe.to_string_lossy()))
            .count();
        assert_eq!(matches, 1);
    }
    #[test]
    fn resolves_parent_process_of_current_exe() {
        let exe = std::env::current_exe().unwrap();
        let parent = parent_process_for_exe(&exe.to_string_lossy()).unwrap();
        assert_eq!(parent.pid, std::process::id());
        assert!(parent.parent_pid > 0);
        assert!(!parent.parent_name.is_empty());
    }
    #[test]
    fn windows_service_names_available() {
        let entries = services().unwrap();
        assert!(
            entries
                .iter()
                .any(|entry| entry.identity.eq_ignore_ascii_case("RpcSs"))
        );
        assert!(entries.iter().all(|entry| !entry.identity.is_empty()));
    }
}
