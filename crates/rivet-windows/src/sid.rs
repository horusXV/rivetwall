//! Service SID resolution (`NT SERVICE\<name>`), self-relative SD builder for WFP, and fullscreen check.
use std::ptr;
use windows::{
    Win32::{
        Foundation::*,
        Security::{Authorization::*, *},
        UI::Shell::*,
    },
    core::{HSTRING, PCWSTR, PWSTR},
};

/// Resolves `NT SERVICE\<name>` to its canonical S-1-5-80-... string SID.
pub fn service_sid_string(service_name: &str) -> Result<String, String> {
    let account = HSTRING::from(format!(r"NT SERVICE\{service_name}"));
    let mut sid_size = 0u32;
    let mut domain_size = 0u32;
    let mut use_kind = SID_NAME_USE::default();
    let _ = unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(account.as_ptr()),
            None,
            &mut sid_size,
            None,
            &mut domain_size,
            &mut use_kind,
        )
    };
    if sid_size == 0 {
        return Err(format!("Не найден SID службы {service_name}"));
    }
    let mut sid_buf = vec![0u8; sid_size as usize];
    let mut domain_buf = vec![0u16; domain_size.max(1) as usize];
    unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(account.as_ptr()),
            Some(PSID(sid_buf.as_mut_ptr().cast())),
            &mut sid_size,
            Some(PWSTR(domain_buf.as_mut_ptr())),
            &mut domain_size,
            &mut use_kind,
        )
    }
    .map_err(|e| format!("LookupAccountNameW({service_name}): {e}"))?;

    let mut str_sid = PWSTR::null();
    unsafe { ConvertSidToStringSidW(PSID(sid_buf.as_mut_ptr().cast()), &mut str_sid) }
        .map_err(|e| format!("ConvertSidToStringSidW: {e}"))?;
    let result = unsafe { str_sid.to_string() }.map_err(|e| e.to_string())?;
    unsafe {
        let _ = LocalFree(Some(HLOCAL(str_sid.0.cast())));
    }
    Ok(result)
}

/// Builds a self-relative Security Descriptor blob (`FWP_SECURITY_DESCRIPTOR_TYPE`) for `ALE_USER_ID`.
pub fn service_security_descriptor(service_name: &str) -> Result<Vec<u8>, String> {
    let sid_str = service_sid_string(service_name)?;
    let sddl = HSTRING::from(format!("D:(A;;CCRC;;;{sid_str})"));
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let mut sd_len = 0u32;
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            Some(&mut sd_len),
        )
    }
    .map_err(|e| format!("ConvertStringSecurityDescriptorToSecurityDescriptorW: {e}"))?;
    if sd.0.is_null() || sd_len == 0 {
        return Err("Пустой Security Descriptor".into());
    }
    let bytes = unsafe { std::slice::from_raw_parts(sd.0.cast::<u8>(), sd_len as usize) }.to_vec();
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    Ok(bytes)
}

/// Returns true when a fullscreen game, D3D app, or presentation is active (silent notification mode).
pub fn is_fullscreen_active() -> bool {
    unsafe {
        match SHQueryUserNotificationState() {
            Ok(state) => matches!(
                state,
                QUNS_BUSY | QUNS_RUNNING_D3D_FULL_SCREEN | QUNS_PRESENTATION_MODE
            ),
            Err(_) => false,
        }
    }
}

/// Helper to keep unused ptr import from warning if needed.
#[allow(dead_code)]
fn _null() -> *const u8 {
    ptr::null()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_dnscache_service_sid_and_builds_sd() {
        let sid = service_sid_string("Dnscache").unwrap();
        assert!(sid.starts_with("S-1-5-80-"), "unexpected sid: {sid}");
        let sd = service_security_descriptor("Dnscache").unwrap();
        assert!(!sd.is_empty());
    }
}
