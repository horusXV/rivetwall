use windows::{
    Win32::Networking::WinHttp::*,
    core::{HSTRING, PCWSTR},
};

struct WinHttpHandle(*mut core::ffi::c_void);
impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

pub(crate) fn get(
    host: &str,
    path: &str,
    https: bool,
    limit: usize,
    timeout: i32,
) -> Result<Vec<u8>, String> {
    let agent = HSTRING::from(concat!("Rivetwall/", env!("CARGO_PKG_VERSION")));
    let host_w = HSTRING::from(host);
    let path_w = HSTRING::from(path);
    let method = HSTRING::from("GET");

    unsafe {
        let session = WinHttpHandle(WinHttpOpen(
            &agent,
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        ));
        if session.0.is_null() {
            return Err("WinHttpOpen failed".into());
        }
        WinHttpSetTimeouts(
            session.0,
            5000.min(timeout),
            5000.min(timeout),
            timeout,
            timeout,
        )
        .map_err(|e| e.to_string())?;

        let port = if https { 443 } else { 80 };
        let connect = WinHttpHandle(WinHttpConnect(session.0, &host_w, port, 0));
        if connect.0.is_null() {
            return Err("WinHttpConnect failed".into());
        }

        let flags = if https {
            WINHTTP_FLAG_SECURE
        } else {
            WINHTTP_OPEN_REQUEST_FLAGS(0)
        };
        let request = WinHttpHandle(WinHttpOpenRequest(
            connect.0,
            &method,
            &path_w,
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            flags,
        ));
        if request.0.is_null() {
            return Err("WinHttpOpenRequest failed".into());
        }

        WinHttpSendRequest(request.0, None, None, 0, 0, 0).map_err(|e| e.to_string())?;
        WinHttpReceiveResponse(request.0, std::ptr::null_mut()).map_err(|e| e.to_string())?;

        let mut status_code = 0u32;
        let mut status_len = size_of::<u32>() as u32;
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some((&mut status_code as *mut u32).cast()),
            &mut status_len,
            std::ptr::null_mut(),
        )
        .map_err(|e| e.to_string())?;
        if status_code != 200 {
            return Err(format!("HTTP {status_code}"));
        }

        let mut out = Vec::with_capacity(1024);
        let mut chunk = vec![0u8; 32768];
        loop {
            let mut read = 0u32;
            WinHttpReadData(
                request.0,
                chunk.as_mut_ptr().cast(),
                chunk.len() as u32,
                &mut read,
            )
            .map_err(|e| e.to_string())?;
            if read == 0 {
                break;
            }
            if read as usize > limit.saturating_sub(out.len()) {
                return Err("Ответ сервера превышает допустимый размер".into());
            }
            out.extend_from_slice(&chunk[..read as usize]);
        }
        if out.is_empty() {
            Err("пустое тело ответа".into())
        } else {
            Ok(out)
        }
    }
}
