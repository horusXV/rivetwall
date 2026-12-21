//! Read-only executable identity helper (existence, size, SHA-256 hash, Authenticode verification).
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use windows::{
    Win32::{
        Foundation::*,
        Security::{Cryptography::*, WinTrust::*},
    },
    core::{GUID, HSTRING, PCWSTR},
};

const MAX_HASH_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileIdentity {
    pub exists: bool,
    pub size_bytes: u64,
    pub sha256: Option<String>,
    pub signed: bool,
}

pub fn inspect_file(path: &Path) -> FileIdentity {
    let Ok(meta) = std::fs::metadata(path) else {
        return FileIdentity {
            exists: false,
            size_bytes: 0,
            sha256: None,
            signed: false,
        };
    };
    if !meta.is_file() {
        return FileIdentity {
            exists: false,
            size_bytes: 0,
            sha256: None,
            signed: false,
        };
    }
    let size_bytes = meta.len();
    let sha256 = if size_bytes <= MAX_HASH_BYTES {
        hash_file(path).ok()
    } else {
        None
    };
    let signed = verify_authenticode(path);
    FileIdentity {
        exists: true,
        size_bytes,
        sha256,
        signed,
    }
}

/// Verifies Windows Authenticode digital signature using `WinVerifyTrust` (offline, no UI).
pub fn verify_authenticode(path: &Path) -> bool {
    let Some(s) = path.to_str() else {
        return false;
    };
    let wide = HSTRING::from(s);
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        ..Default::default()
    };
    let mut trust_data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let hwnd = HWND(INVALID_HANDLE_VALUE.0);
    let status = unsafe {
        WinVerifyTrust(
            hwnd,
            &mut action,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        )
    };
    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            hwnd,
            &mut action,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        );
    }
    status == 0
}

/// Returns the Authenticode signer display name (e.g., "Microsoft Windows") when validly signed.
pub fn signer_name(path: &Path) -> Option<String> {
    if !verify_authenticode(path) {
        return None;
    }
    if let Some(name) = extract_cert_subject(path) {
        return Some(name);
    }
    Some("Подписано".into())
}

fn extract_cert_subject(path: &Path) -> Option<String> {
    let s = path.to_str()?;
    let wide = HSTRING::from(s);
    unsafe {
        let mut store = HCERTSTORE::default();
        let mut msg: *mut core::ffi::c_void = std::ptr::null_mut();
        let ok = CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide.as_ptr().cast(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            None,
            None,
            None,
            Some(&mut store),
            Some(&mut msg),
            None,
        );
        if ok.is_err() {
            return None;
        }
        struct Guard(HCERTSTORE, *mut core::ffi::c_void);
        impl Drop for Guard {
            fn drop(&mut self) {
                unsafe {
                    if !self.1.is_null() {
                        let _ = CryptMsgClose(Some(self.1));
                    }
                    if !self.0.is_invalid() {
                        let _ = CertCloseStore(Some(self.0), 0);
                    }
                }
            }
        }
        let _guard = Guard(store, msg);

        let mut signer_len = 0u32;
        if CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, None, &mut signer_len).is_err()
            || signer_len == 0
        {
            return None;
        }
        let mut buf = vec![0u8; signer_len as usize];
        if CryptMsgGetParam(
            msg,
            CMSG_SIGNER_INFO_PARAM,
            0,
            Some(buf.as_mut_ptr().cast()),
            &mut signer_len,
        )
        .is_err()
        {
            return None;
        }
        let signer = &*(buf.as_ptr().cast::<CMSG_SIGNER_INFO>());
        let cert_info = CERT_INFO {
            Issuer: signer.Issuer,
            SerialNumber: signer.SerialNumber,
            ..Default::default()
        };
        let cert = CertFindCertificateInStore(
            store,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_FIND_SUBJECT_CERT,
            Some((&cert_info as *const CERT_INFO).cast()),
            None,
        );
        if cert.is_null() {
            return None;
        }
        let mut name_buf = [0u16; 256];
        let chars = CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            None,
            Some(&mut name_buf),
        );
        let _ = CertFreeCertificateContext(Some(cert));
        if chars <= 1 {
            return None;
        }
        let name = String::from_utf16_lossy(&name_buf[..(chars as usize - 1)])
            .trim()
            .to_owned();
        (!name.is_empty()).then_some(name)
    }
}

fn hash_file(path: &Path) -> Result<String, std::io::Error> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_current_exe_and_checks_system_signature() {
        let missing = inspect_file(Path::new(r"C:\definitely-missing-rivetwall.exe"));
        assert!(!missing.exists);
        assert!(missing.sha256.is_none());
        assert!(!missing.signed);

        let me = std::env::current_exe().unwrap();
        let info = inspect_file(&me);
        assert!(info.exists);
        assert!(info.size_bytes > 0);
        assert_eq!(info.sha256.as_deref().map(str::len), Some(64));

        // System notepad.exe / cmd.exe should be readable without panicking.
        let cmd = Path::new(r"C:\Windows\System32\cmd.exe");
        if cmd.is_file() {
            let _ = verify_authenticode(cmd);
        }
    }
}
