//! RAII Windows Service Control Manager (SCM) registration with hard dependency on `BFE`.
use std::path::Path;
use windows::{
    Win32::System::Services::*,
    core::{HSTRING, PCWSTR},
};

pub const SERVICE_NAME: &str = "RivetwallService";
pub const SERVICE_DISPLAY: &str = "Rivetwall Firewall Service";

struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

use windows::Win32::{
    Foundation::{HLOCAL, LocalFree},
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    },
};

pub(crate) struct PrivateAccess(PSECURITY_DESCRIPTOR);
impl PrivateAccess {
    pub(crate) fn new() -> Result<Self, String> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // Protected, inheritable full control for LocalSystem and elevated admins only.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                windows::core::w!("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)"),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .map_err(|e| format!("SDDL: {e}"))?;
        Ok(Self(sd))
    }
    pub(crate) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            ..Default::default()
        }
    }
}
impl Drop for PrivateAccess {
    fn drop(&mut self) {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0.0)));
        }
    }
}

fn stage(exe: &Path, profile: &[u8]) -> Result<std::path::PathBuf, String> {
    use windows::Win32::{
        Storage::FileSystem::CreateDirectoryW,
        System::Com::CoTaskMemFree,
        UI::Shell::{FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, SHGetKnownFolderPath},
    };
    let root = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, None) }
        .map_err(|e| e.to_string())?;
    let path = unsafe { root.to_string() };
    unsafe { CoTaskMemFree(Some(root.0.cast())) };
    let dir = std::path::PathBuf::from(path.map_err(|e| e.to_string())?).join(format!(
        "RivetwallService-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_nanos()
    ));
    let acl = PrivateAccess::new()?;
    // Refuse existing directories, including junctions. Create files with the inherited ACL.
    unsafe { CreateDirectoryW(&HSTRING::from(dir.as_path()), Some(&acl.attributes())) }
        .map_err(|e| format!("CreateDirectoryW: {e}"))?;
    let binary = dir.join("rivet-service.exe");
    let result = (|| -> std::io::Result<()> {
        std::fs::write(&binary, std::fs::read(exe)?)?;
        std::fs::write(dir.join("profile.json"), profile)
    })();
    if let Err(e) = result {
        discard_staging(&dir);
        return Err(e.to_string());
    }
    Ok(binary)
}

fn discard_staging(dir: &Path) {
    for file in ["rivet-service.exe", "profile.json"] {
        let _ = std::fs::remove_file(dir.join(file));
    }
    let _ = std::fs::remove_dir(dir);
}

pub fn install_service(exe_path: &Path, profile: &[u8]) -> Result<(), String> {
    let mgr = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CREATE_SERVICE) }
        .map_err(|e| format!("OpenSCManagerW (требуются права администратора): {e}"))?;
    let mgr = ScHandle(mgr);

    let name = HSTRING::from(SERVICE_NAME);
    let display = HSTRING::from(SERVICE_DISPLAY);
    let binary = stage(exe_path, profile)?;
    let bin_cmd = HSTRING::from(format!("\"{}\" --service", binary.display()));
    // Double-null-terminated dependency list: BFE (Base Filtering Engine).
    let deps: Vec<u16> = "BFE\0\0".encode_utf16().collect();

    let svc = unsafe {
        CreateServiceW(
            mgr.0,
            PCWSTR(name.as_ptr()),
            PCWSTR(display.as_ptr()),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            PCWSTR(bin_cmd.as_ptr()),
            PCWSTR::null(),
            None,
            PCWSTR(deps.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .map_err(|e| {
        if let Some(dir) = binary.parent() {
            discard_staging(dir);
        }
        format!("CreateServiceW: {e}")
    })?;
    let _svc = ScHandle(svc);
    Ok(())
}

pub fn uninstall_service() -> Result<(), String> {
    let mgr = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .map_err(|e| format!("OpenSCManagerW (требуются права администратора): {e}"))?;
    let mgr = ScHandle(mgr);

    let name = HSTRING::from(SERVICE_NAME);
    let svc = unsafe {
        OpenServiceW(
            mgr.0,
            PCWSTR(name.as_ptr()),
            SERVICE_QUERY_STATUS | 0x0001_0000,
        )
    }
    .map_err(|e| format!("OpenServiceW: {e}"))?;
    let svc = ScHandle(svc);

    if !matches!(query(&svc)?, State::Stopped(_)) {
        return Err("Сначала остановите службу".into());
    }
    unsafe { DeleteService(svc.0) }.map_err(|e| format!("DeleteService: {e}"))
}
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, Ordering},
};
use windows::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_SPECIFIC_ERROR,
};
use windows::core::PWSTR;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Missing,
    Stopped(u32),
    Starting,
    Running,
    Stopping,
    Other,
}

impl State {
    pub fn label(self) -> String {
        match self {
            Self::Missing => "Не установлена".into(),
            Self::Stopped(0) => "Остановлена".into(),
            Self::Stopped(1077) => "Не запускалась".into(),
            Self::Stopped(code) => format!("Остановлена · ошибка {code}"),
            Self::Starting => "Запускается".into(),
            Self::Stopping => "Останавливается".into(),
            Self::Running => "Работает".into(),
            Self::Other => "Переходное состояние".into(),
        }
    }

    pub fn owns_policy(self) -> bool {
        !matches!(self, Self::Missing | Self::Stopped(_))
    }
}

fn open_service(access: u32) -> windows::core::Result<ScHandle> {
    unsafe {
        let mgr = ScHandle(OpenSCManagerW(
            PCWSTR::null(),
            PCWSTR::null(),
            SC_MANAGER_CONNECT,
        )?);
        OpenServiceW(mgr.0, &HSTRING::from(SERVICE_NAME), access).map(ScHandle)
    }
}

fn query(svc: &ScHandle) -> Result<State, String> {
    let mut status = SERVICE_STATUS::default();
    unsafe { QueryServiceStatus(svc.0, &mut status) }
        .map_err(|e| format!("QueryServiceStatus: {e}"))?;
    Ok(match status.dwCurrentState {
        SERVICE_RUNNING => State::Running,
        SERVICE_STOPPED => State::Stopped(
            if status.dwWin32ExitCode == ERROR_SERVICE_SPECIFIC_ERROR.0 {
                status.dwServiceSpecificExitCode
            } else {
                status.dwWin32ExitCode
            },
        ),
        SERVICE_START_PENDING => State::Starting,
        SERVICE_STOP_PENDING => State::Stopping,
        _ => State::Other,
    })
}

pub fn running_pid() -> Result<u32, String> {
    let s = open_service(SERVICE_QUERY_STATUS).map_err(|e| e.to_string())?;
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0;
    unsafe {
        let bytes = std::slice::from_raw_parts_mut(
            (&raw mut status).cast::<u8>(),
            size_of::<SERVICE_STATUS_PROCESS>(),
        );
        QueryServiceStatusEx(s.0, SC_STATUS_PROCESS_INFO, Some(bytes), &mut needed)
    }
    .map_err(|e| e.to_string())?;
    if status.dwCurrentState != SERVICE_RUNNING || status.dwProcessId == 0 {
        return Err("Служба не запущена".into());
    }
    Ok(status.dwProcessId)
}

pub fn state() -> Result<State, String> {
    match open_service(SERVICE_QUERY_STATUS) {
        Ok(s) => query(&s),
        Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => Ok(State::Missing),
        Err(e) => Err(format!("SCM: {e}")),
    }
}

pub fn request_running(start: bool) -> Result<(), String> {
    let svc = open_service(SERVICE_QUERY_STATUS | if start { SERVICE_START } else { SERVICE_STOP })
        .map_err(|e| format!("SCM: {e}"))?;
    match (start, query(&svc)?) {
        (true, State::Stopped(_)) => {
            unsafe { StartServiceW(svc.0, None) }.map_err(|e| format!("StartServiceW: {e}"))
        }
        (false, State::Running) => {
            unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut SERVICE_STATUS::default()) }
                .map_err(|e| format!("ControlService: {e}"))
        }
        (true, State::Running) | (false, State::Stopped(_)) => Ok(()),
        _ => Err("Дождитесь завершения операции SCM".into()),
    }
}

type Entry = fn(&Runtime) -> Result<(), String>;
static ENTRY: OnceLock<Entry> = OnceLock::new();
static STOP: AtomicBool = AtomicBool::new(false);
static FAILURE: OnceLock<String> = OnceLock::new();

pub struct Runtime(SERVICE_STATUS_HANDLE);
impl Runtime {
    fn report(&self, state: SERVICE_STATUS_CURRENT_STATE, failed: bool) -> Result<(), String> {
        let status = status_for(state, failed);
        unsafe { SetServiceStatus(self.0, &status) }.map_err(|e| format!("SetServiceStatus: {e}"))
    }
    pub fn ready(&self) -> Result<(), String> {
        self.report(SERVICE_RUNNING, false)
    }
    pub fn stopping(&self) -> bool {
        STOP.load(Ordering::Acquire)
    }
    pub fn stop_pending(&self) -> Result<(), String> {
        self.report(SERVICE_STOP_PENDING, false)
    }
}

fn status_for(state: SERVICE_STATUS_CURRENT_STATE, failed: bool) -> SERVICE_STATUS {
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwCheckPoint: u32::from(pending),
        dwWaitHint: if pending { 30000 } else { 0 },
        dwWin32ExitCode: if failed {
            ERROR_SERVICE_SPECIFIC_ERROR.0
        } else {
            0
        },
        dwServiceSpecificExitCode: u32::from(failed),
    }
}

unsafe extern "system" fn control(
    code: u32,
    _: u32,
    _: *mut std::ffi::c_void,
    _: *mut std::ffi::c_void,
) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => STOP.store(true, Ordering::Release),
        SERVICE_CONTROL_INTERROGATE => {}
        _ => return ERROR_CALL_NOT_IMPLEMENTED.0,
    }
    0
}

unsafe extern "system" fn service_main(_: u32, _: *mut PWSTR) {
    let handle =
        unsafe { RegisterServiceCtrlHandlerExW(&HSTRING::from(SERVICE_NAME), Some(control), None) };
    let runtime = match handle {
        Ok(h) => Runtime(h),
        Err(e) => {
            let _ = FAILURE.set(e.to_string());
            return;
        }
    };
    let result = std::panic::catch_unwind(|| {
        runtime.report(SERVICE_START_PENDING, false)?;
        let run = ENTRY.get().ok_or("Нет обработчика службы")?;
        run(&runtime)
    })
    .unwrap_or_else(|_| Err("Сбой обработчика службы".into()));
    let failed = result.is_err();
    if let Err(e) = result {
        let _ = FAILURE.set(e);
    }
    let _ = runtime.report(SERVICE_STOPPED, failed);
}

/// Windows calls the entry point on the SCM-owned service thread.
pub fn dispatch(run: Entry) -> Result<(), String> {
    ENTRY.set(run).map_err(|_| "Диспетчер уже запущен")?;
    let mut name = SERVICE_NAME.encode_utf16().chain([0]).collect::<Vec<_>>();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }
        .map_err(|e| format!("StartServiceCtrlDispatcherW: {e}"))?;
    FAILURE.get().cloned().map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scm_controls_only_accepted_after_startup() {
        for s in [SERVICE_START_PENDING, SERVICE_STOP_PENDING] {
            let pending = status_for(s, false);
            assert_eq!(pending.dwControlsAccepted, 0);
            assert!(pending.dwWaitHint > 0 && pending.dwCheckPoint > 0);
        }
        let ready = status_for(SERVICE_RUNNING, false);
        assert_eq!(
            ready.dwControlsAccepted,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        );
        assert_eq!(ready.dwCheckPoint, 0);
        let failed = status_for(SERVICE_STOPPED, true);
        assert_ne!(failed.dwWin32ExitCode, 0);
        assert_eq!(failed.dwControlsAccepted, 0);
    }
    #[test]
    fn local_writer_excluded_during_transitions() {
        assert!(!State::Missing.owns_policy());
        assert!(!State::Stopped(1).owns_policy());
        for s in [
            State::Starting,
            State::Running,
            State::Stopping,
            State::Other,
        ] {
            assert!(s.owns_policy());
        }
    }
    #[test]
    fn status_query_is_read_only() {
        let _ = state().expect("query local SCM");
    }
}
