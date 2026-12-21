//! RAII local-only Windows Named Pipe server and client (`PIPE_REJECT_REMOTE_CLIENTS`).
use std::io::{self, Read, Write};
use windows::{
    Win32::{Foundation::*, Storage::FileSystem::*, System::Pipes::*},
    core::{HSTRING, PCWSTR},
};

const PIPE_BUFFER_BYTES: u32 = 64 * 1024;

fn validate_local_pipe_name(name: &str) -> Result<HSTRING, String> {
    if !name.starts_with(r"\\.\pipe\") || name.len() <= r"\\.\pipe\".len() {
        return Err(format!(
            "допустимы только локальные каналы \\\\.\\pipe\\<name>: {name}"
        ));
    }
    Ok(HSTRING::from(name))
}

pub struct PipeServer {
    handle: HANDLE,
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        if !self.handle.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

impl PipeServer {
    pub fn create(name: &str) -> Result<Self, String> {
        let wide = validate_local_pipe_name(name)?;
        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide.as_ptr()),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFFER_BYTES,
                PIPE_BUFFER_BYTES,
                0,
                None,
            )
        };
        if handle.is_invalid() {
            return Err(format!(
                "CreateNamedPipeW({name}): {}",
                io::Error::last_os_error()
            ));
        }
        Ok(Self { handle })
    }

    pub fn accept(mut self) -> Result<PipeStream, String> {
        let connected = unsafe { ConnectNamedPipe(self.handle, None) };
        if let Err(err) = connected
            && err.code() != ERROR_PIPE_CONNECTED.to_hresult()
        {
            return Err(format!("ConnectNamedPipe: {err}"));
        }
        let handle = self.handle;
        self.handle = INVALID_HANDLE_VALUE;
        Ok(PipeStream {
            handle,
            is_server: true,
        })
    }
}

pub struct PipeStream {
    handle: HANDLE,
    is_server: bool,
}

impl PipeStream {
    pub fn connect_service(name: &str, expected_pid: u32) -> Result<Self, String> {
        let stream = Self::connect(name).or_else(|error| {
            // A previous response may have been read just before the server resets its pipe.
            let wide = validate_local_pipe_name(name)?;
            if unsafe { WaitNamedPipeW(&wide, 600) }.as_bool() {
                Self::connect(name)
            } else {
                Err(error)
            }
        })?;
        let mut server = 0;
        unsafe { GetNamedPipeServerProcessId(stream.handle, &mut server) }
            .map_err(|e| e.to_string())?;
        if server != expected_pid || server != crate::scm::running_pid()? {
            return Err("Служба перезапущена или канал принадлежит другому процессу".into());
        }
        Ok(stream)
    }
    pub fn connect(name: &str) -> Result<Self, String> {
        let wide = validate_local_pipe_name(name)?;
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                (GENERIC_READ | GENERIC_WRITE).0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                None,
            )
        }
        .map_err(|e| format!("CreateFileW({name}): {e}"))?;
        if handle.is_invalid() {
            return Err(format!(
                "CreateFileW({name}): {}",
                io::Error::last_os_error()
            ));
        }
        Ok(Self {
            handle,
            is_server: false,
        })
    }
}

pub struct PipeIdentity {
    pub sid: String,
    pub session_id: u32,
    pub admin: bool,
}

impl PipeStream {
    /// Query the token associated with the last message read by this server.
    pub fn client_identity(&self) -> Result<PipeIdentity, String> {
        if !self.is_server {
            return Err("Ожидался серверный канал".into());
        }
        client_identity(self.handle)
    }
}
fn client_identity(handle: HANDLE) -> Result<PipeIdentity, String> {
    use windows::Win32::{Security::*, System::Threading::*};
    struct Impersonation;
    impl Drop for Impersonation {
        fn drop(&mut self) {
            // Continuing on an impersonated thread could affect later requests.
            if unsafe { RevertToSelf() }.is_err() {
                std::process::abort();
            }
        }
    }
    let mut token = HANDLE::default();
    unsafe {
        ImpersonateNamedPipeClient(handle)
            .map_err(|e| format!("ImpersonateNamedPipeClient: {e}"))?;
        let _guard = Impersonation;
        OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token)
            .map_err(|e| format!("OpenThreadToken: {e}"))?;
    }
    let identity = read_identity(token);
    unsafe {
        let _ = CloseHandle(token);
    }
    identity.map_err(|e| format!("Проверка токена клиента: {e}"))
}

fn read_identity(token: HANDLE) -> windows::core::Result<PipeIdentity> {
    use windows::Win32::Security::{Authorization::ConvertSidToStringSidW, *};
    // TOKEN_USER includes a pointer into this aligned buffer.
    let mut user = [0usize; 64];
    let mut len = 0;
    let mut session_id = 0u32;
    let mut admins = [0u32; 32];
    let mut size = size_of_val(&admins) as u32;
    let mut member = windows::core::BOOL::default();
    let mut text = windows::core::PWSTR::null();
    unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(user.as_mut_ptr().cast()),
            size_of_val(&user) as u32,
            &mut len,
        )?;
        GetTokenInformation(
            token,
            TokenSessionId,
            Some((&raw mut session_id).cast()),
            4,
            &mut len,
        )?;
        let group = PSID(admins.as_mut_ptr().cast());
        CreateWellKnownSid(WinBuiltinAdministratorsSid, None, Some(group), &mut size)?;
        CheckTokenMembership(Some(token), group, &mut member)?;
        let sid = (*(user.as_ptr().cast::<TOKEN_USER>())).User.Sid;
        ConvertSidToStringSidW(sid, &mut text)?;
        let sid = text.to_string();
        let _ = LocalFree(Some(HLOCAL(text.0.cast())));
        Ok(PipeIdentity {
            sid: sid?,
            session_id,
            admin: member.as_bool(),
        })
    }
}

impl Drop for PipeStream {
    fn drop(&mut self) {
        if !self.handle.is_invalid() {
            unsafe {
                let _ = FlushFileBuffers(self.handle);
                if self.is_server {
                    let _ = DisconnectNamedPipe(self.handle);
                }
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

impl Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut read_bytes = 0u32;
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        unsafe {
            ReadFile(
                self.handle,
                Some(&mut buf[..len as usize]),
                Some(&mut read_bytes),
                None,
            )
        }
        .map_err(|_| io::Error::last_os_error())?;
        Ok(read_bytes as usize)
    }
}

impl Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut written = 0u32;
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        unsafe {
            WriteFile(
                self.handle,
                Some(&buf[..len as usize]),
                Some(&mut written),
                None,
            )
        }
        .map_err(|_| io::Error::last_os_error())?;
        Ok(written as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        unsafe { FlushFileBuffers(self.handle) }.map_err(|_| io::Error::last_os_error())
    }
}

/// Single reusable instance. No blocking accept, read, flush or reconnect gap on the SCM thread.
pub struct ServicePipe {
    server: PipeServer,
    connected: bool,
}

impl ServicePipe {
    pub fn bind(name: &str) -> Result<Self, String> {
        let acl = crate::scm::PrivateAccess::new()?;
        Self::with_security(name, Some(&acl.attributes()))
    }

    fn with_security(
        name: &str,
        security: Option<*const windows::Win32::Security::SECURITY_ATTRIBUTES>,
    ) -> Result<Self, String> {
        let wide = validate_local_pipe_name(name)?;
        let handle = unsafe {
            CreateNamedPipeW(
                &wide,
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                PIPE_BUFFER_BYTES,
                PIPE_BUFFER_BYTES,
                0,
                security,
            )
        };
        if handle.is_invalid() {
            return Err(format!("CreateNamedPipeW: {}", io::Error::last_os_error()));
        }
        Ok(Self {
            server: PipeServer { handle },
            connected: false,
        })
    }

    pub fn connected(&mut self) -> Result<bool, String> {
        if self.connected {
            return Ok(true);
        }
        match unsafe { ConnectNamedPipe(self.server.handle, None) } {
            Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => self.connected = true,
            Err(e) if e.code() == ERROR_NO_DATA.to_hresult() => self.reset(),
            Err(e) if e.code() != ERROR_PIPE_LISTENING.to_hresult() => return Err(e.to_string()),
            _ => {}
        }
        Ok(self.connected)
    }
    pub fn identity(&self) -> Result<PipeIdentity, String> {
        client_identity(self.server.handle)
    }

    pub fn receive(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut available = 0;
        unsafe {
            PeekNamedPipe(
                self.server.handle,
                None,
                0,
                None,
                Some(&mut available),
                None,
            )
        }?;
        let len = buf.len().min(available as usize);
        if len == 0 {
            return Ok(0);
        }
        let mut n = 0;
        unsafe {
            ReadFile(
                self.server.handle,
                Some(&mut buf[..len]),
                Some(&mut n),
                None,
            )
        }?;
        Ok(n as usize)
    }
    pub fn send(&self, buf: &[u8]) -> io::Result<usize> {
        let mut n = 0;
        unsafe { WriteFile(self.server.handle, Some(buf), Some(&mut n), None) }?;
        Ok(n as usize)
    }
    pub fn reset(&mut self) {
        unsafe {
            let _ = DisconnectNamedPipe(self.server.handle);
        }
        self.connected = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scm_pipe_is_exclusive_and_restricts_clients() {
        let name = format!(r"\\.\pipe\rivet-access-{}", std::process::id());
        let mut server = ServicePipe::bind(&name).unwrap();
        assert!(!server.connected().unwrap());
        assert!(ServicePipe::bind(&name).is_err());
        assert_eq!(
            PipeStream::connect(&name).is_ok(),
            crate::desktop::elevated()
        );
    }

    #[test]
    fn polling_pipe_reuses_handle_after_disconnect() {
        let name = format!(r"\\.\pipe\rivet-poll-{}", std::process::id());
        let mut server = ServicePipe::with_security(&name, None).unwrap();
        for n in 1..=2 {
            assert!(!server.connected().unwrap());
            let mut client = PipeStream::connect(&name).unwrap();
            assert!(server.connected().unwrap());
            let mut data = [0u8; 8];
            assert_eq!(server.receive(&mut data).unwrap(), 0);
            client.write_all(&[n; 4]).unwrap();
            assert_eq!(server.receive(&mut data).unwrap(), 4);
            assert_eq!(data[..4], [n; 4]);
            assert_eq!(server.identity().unwrap().admin, crate::desktop::elevated());
            assert_eq!(server.send(&[n; 2]).unwrap(), 2);
            client.read_exact(&mut data[..2]).unwrap();
            drop(client);
            assert!(server.receive(&mut data).is_err());
            server.reset();
        }
    }

    #[test]
    fn remote_pipe_paths_are_rejected() {
        assert!(validate_local_pipe_name(r"\\192.168.1.5\pipe\rivetwall").is_err());
        assert!(validate_local_pipe_name(r"\\.\pipe\").is_err());
        assert!(validate_local_pipe_name(r"\\.\pipe\rivetwall-v1").is_ok());
    }
}
