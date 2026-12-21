//! Real Win32 Windows Filtering Platform (WFP) backend implementing `rivet_wfp::WfpBackend`.
//! Strictly isolated to Rivetwall's own Provider & SubLayer GUIDs with RAII handles and atomic transactions.
use rivet_policy::Action;
use windows::Win32::Security::{
    FreeSid, Isolation::DeriveAppContainerSidFromAppContainerName, PSID,
};
struct PackageSid(PSID, bool);
impl Drop for PackageSid {
    fn drop(&mut self) {
        unsafe {
            if self.1 {
                let _ = LocalFree(Some(HLOCAL(self.0.0)));
            } else {
                FreeSid(self.0);
            }
        }
    }
}
fn is_kernel_system(app: &str) -> bool {
    app.eq_ignore_ascii_case("System")
}

fn system_app_id_bytes() -> Vec<u8> {
    "System\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect()
}

// FwpmGetAppIdFromFileName0 can leave non-ASCII letters in their on-disk
// case. ALE matches the NT-lowercased UTF-16 byte string, including the NUL.
fn file_app_id(app: &str) -> Result<WfpAllocation<FWP_BYTE_BLOB>, String> {
    let wide = HSTRING::from(app);
    let mut raw = ptr::null_mut();
    let code = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide.as_ptr()), &mut raw) };
    if code != 0 || raw.is_null() {
        return Err(format_wfp_error("FwpmGetAppIdFromFileName0", code));
    }
    let owned = WfpAllocation(raw);
    // The allocation is owned by us until FwpmFreeMemory0; avoid assuming alignment.
    let blob = unsafe { &mut *owned.0 };
    if blob.data.is_null() || blob.size < 4 || !blob.size.is_multiple_of(2) {
        return Err("Некорректный идентификатор приложения WFP".into());
    }
    let bytes = unsafe { std::slice::from_raw_parts_mut(blob.data, blob.size as usize) };
    normalize_app_id(bytes)?;
    Ok(owned)
}
fn normalize_app_id(bytes: &mut [u8]) -> Result<(), String> {
    if bytes.len() < 4 || !bytes.len().is_multiple_of(2) || !bytes.ends_with(&[0, 0]) {
        return Err("Некорректная строка пути WFP".into());
    }
    for pair in bytes.as_chunks_mut::<2>().0 {
        let ch = u16::from_le_bytes([pair[0], pair[1]]);
        let lower = unsafe { windows::Wdk::System::SystemServices::RtlDowncaseUnicodeChar(ch) };
        pair.copy_from_slice(&lower.to_le_bytes());
    }
    Ok(())
}

fn validate_app(app: &str) -> Result<(), String> {
    if is_kernel_system(app) {
        return Ok(());
    }
    let path = std::path::Path::new(app);
    if app.contains(['*', '?', '\0']) || !path.is_absolute() || !path.is_file() {
        return Err(format!("Не удалось привязать фильтр к файлу {app}"));
    }
    Ok(())
}
use rivet_wfp::{
    CompiledFilter, FilterKey, FilterSource, IpRange, PROVIDER_GUID, SUBLAYER_GUID,
    SUBLAYER_WEIGHT, WfpBackend, WfpLayer,
};
use std::ffi::c_void;
use std::ptr;
use windows::{
    Win32::{
        Foundation::*, NetworkManagement::WindowsFilteringPlatform::*,
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::{GUID, HSTRING, PCWSTR, PWSTR},
};

const FWP_E_ALREADY_EXISTS_U32: u32 = 0x8032_0009;
const FWP_E_FILTER_NOT_FOUND_U32: u32 = 0x8032_0003;
const FWP_E_PROVIDER_NOT_FOUND_U32: u32 = 0x8032_0005;
const FWP_E_SUBLAYER_NOT_FOUND_U32: u32 = 0x8032_0007;
const E_ACCESS_DENIED_U32: u32 = 0x8007_0005;
const ERROR_ACCESS_DENIED_U32: u32 = 5;

fn parse_guid(s: &str) -> GUID {
    GUID::try_from(s).expect("valid static Rivetwall GUID")
}

fn key_to_guid(key: FilterKey) -> GUID {
    let b = key.0;
    GUID {
        data1: u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        data2: u16::from_be_bytes([b[4], b[5]]),
        data3: u16::from_be_bytes([b[6], b[7]]),
        data4: [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
    }
}

fn guid_to_key(g: GUID) -> FilterKey {
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&g.data1.to_be_bytes());
    b[4..6].copy_from_slice(&g.data2.to_be_bytes());
    b[6..8].copy_from_slice(&g.data3.to_be_bytes());
    b[8..16].copy_from_slice(&g.data4);
    FilterKey(b)
}

fn layer_guid(layer: WfpLayer) -> GUID {
    match layer {
        WfpLayer::AleAuthConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        WfpLayer::AleAuthConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        WfpLayer::AleAuthRecvAcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        WfpLayer::AleAuthRecvAcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    }
}

fn guid_to_layer(g: GUID) -> Option<WfpLayer> {
    if g == FWPM_LAYER_ALE_AUTH_CONNECT_V4 {
        Some(WfpLayer::AleAuthConnectV4)
    } else if g == FWPM_LAYER_ALE_AUTH_CONNECT_V6 {
        Some(WfpLayer::AleAuthConnectV6)
    } else if g == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 {
        Some(WfpLayer::AleAuthRecvAcceptV4)
    } else if g == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 {
        Some(WfpLayer::AleAuthRecvAcceptV6)
    } else {
        None
    }
}

fn format_wfp_error(op: &str, code: u32) -> String {
    if code == ERROR_ACCESS_DENIED_U32 || code == E_ACCESS_DENIED_U32 {
        return format!("{op}: требуются права администратора (0x{code:08X})");
    }
    format!("{op}: ошибка WFP 0x{code:08X}")
}

struct WfpAllocation<T>(*mut T);

impl<T> Drop for WfpAllocation<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let mut ptr = self.0.cast::<c_void>();
                FwpmFreeMemory0(&mut ptr);
            }
        }
    }
}

/// Live Windows Filtering Platform engine handle (RAII).
pub struct LiveWfpBackend {
    engine: HANDLE,
    persistent: std::cell::Cell<bool>,
    dynamic: bool,
    provider_key: GUID,
    sublayer_key: GUID,
    in_tx: bool,
}

impl Drop for LiveWfpBackend {
    fn drop(&mut self) {
        unsafe {
            if self.in_tx {
                let _ = FwpmTransactionAbort0(self.engine);
            }
            if !self.engine.is_invalid() && !self.engine.0.is_null() {
                let _ = FwpmEngineClose0(self.engine);
            }
        }
    }
}

impl LiveWfpBackend {
    pub(crate) fn filter_label(&self, id: u64) -> Option<String> {
        // WFP owns all nested strings until the enclosing allocation is freed.
        unsafe {
            let mut filter = WfpAllocation(ptr::null_mut());
            if FwpmFilterGetById0(self.engine, id, &mut filter.0) != 0 {
                return None;
            }
            let f = filter.0.as_ref()?;
            let text = |s: PWSTR| {
                (!s.is_null())
                    .then(|| s.to_string().ok())
                    .flatten()
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.replace(['\r', '\n', '\t'], " "))
            };
            let name = text(f.displayData.name).or_else(|| text(f.displayData.description));
            if f.providerKey.as_ref() == Some(&self.provider_key) {
                return Some(name.unwrap_or_else(|| "Rivetwall".into()));
            }
            let mut provider = WfpAllocation(ptr::null_mut());
            let owner = if !f.providerKey.is_null()
                && FwpmProviderGetByKey0(self.engine, f.providerKey, &mut provider.0) == 0
            {
                provider.0.as_ref().and_then(|p| text(p.displayData.name))
            } else {
                None
            };
            match (owner, name) {
                (Some(a), Some(b)) if a != b => Some(format!("{a} · {b}")),
                (a, b) => a.or(b),
            }
        }
    }

    pub fn open() -> Result<Self, String> {
        Self::session(false)
    }
    fn session(dynamic: bool) -> Result<Self, String> {
        let session = FWPM_SESSION0 {
            flags: if dynamic {
                FWPM_SESSION_FLAG_DYNAMIC
            } else {
                0
            },
            ..Default::default()
        };
        let mut engine = HANDLE::default();
        let code = unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut engine,
            )
        };
        if code != 0 {
            return Err(format_wfp_error("FwpmEngineOpen0", code));
        }
        Ok(Self {
            engine,
            persistent: Default::default(),
            dynamic,
            provider_key: parse_guid(PROVIDER_GUID),
            sublayer_key: parse_guid(SUBLAYER_GUID),
            in_tx: false,
        })
    }

    fn enum_template(&self, layer: WfpLayer) -> FWPM_FILTER_ENUM_TEMPLATE0 {
        FWPM_FILTER_ENUM_TEMPLATE0 {
            layerKey: layer_guid(layer),
            providerKey: ptr::from_ref(&self.provider_key).cast_mut(),
            enumType: FWP_FILTER_ENUM_OVERLAPPING,
            // A zero action mask is FWP_E_NEVER_MATCH even with a provider key.
            actionMask: u32::MAX,
            ..Default::default()
        }
    }
    pub fn matches_plan(plan: &rivet_wfp::FilterPlan) -> bool {
        Self::open()
            .and_then(|b| b.list_filters())
            .is_ok_and(|filters| rivet_wfp::diff(&filters, plan).is_empty())
    }
    pub fn enable(
        plan: &rivet_wfp::FilterPlan,
        persistent: bool,
    ) -> Result<rivet_wfp::ApplyReport, String> {
        let mut b = Self::open()?;
        if !b.list_filters()?.is_empty() {
            return Err("Защита уже включена в другом окне".into());
        }
        b.persistent.set(persistent);
        rivet_wfp::apply_plan(&mut b, plan).map_err(|e| e.to_string())
    }
    pub fn active_mode() -> Result<Option<bool>, String> {
        let b = Self::open()?;
        Ok((!b.list_filters()?.is_empty()).then(|| b.persistent.get()))
    }
    /// A separate dynamic BFE session owns only the temporary app permits.
    /// No provider key: normal profile reconciliation must never adopt these filters.
    pub fn temporary(path: &str) -> Result<Self, String> {
        let mut b = Self::session(true)?;
        let permits = temporary_filters(path)?;
        b.begin()?;
        for f in &permits {
            b.add_filter(f)?;
        }
        b.commit()?;
        Ok(b)
    }
    /// Returns true if Rivetwall currently has any active filters registered in BFE.
    pub fn is_filtering_active() -> Result<bool, String> {
        let backend = Self::open()?;
        Ok(!backend.list_filters()?.is_empty())
    }

    fn ensure_provider_and_sublayer(&self) -> Result<(), String> {
        let mut prov_name: Vec<u16> = "Rivetwall Firewall\0".encode_utf16().collect();
        let mut prov_desc: Vec<u16> = "Rivetwall Windows Firewall Provider\0"
            .encode_utf16()
            .collect();
        let provider = FWPM_PROVIDER0 {
            flags: if self.persistent.get() {
                FWPM_PROVIDER_FLAG_PERSISTENT
            } else {
                0
            },
            providerKey: self.provider_key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(prov_name.as_mut_ptr()),
                description: PWSTR(prov_desc.as_mut_ptr()),
            },
            ..Default::default()
        };
        let code = unsafe { FwpmProviderAdd0(self.engine, &provider, None) };
        if code != 0 && code != FWP_E_ALREADY_EXISTS_U32 {
            return Err(format_wfp_error("FwpmProviderAdd0", code));
        }

        let mut sub_name: Vec<u16> = "Rivetwall Filters\0".encode_utf16().collect();
        let mut sub_desc: Vec<u16> = "Rivetwall Policy SubLayer\0".encode_utf16().collect();
        let sublayer = FWPM_SUBLAYER0 {
            flags: if self.persistent.get() {
                FWPM_SUBLAYER_FLAG_PERSISTENT
            } else {
                0
            },
            subLayerKey: self.sublayer_key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(sub_name.as_mut_ptr()),
                description: PWSTR(sub_desc.as_mut_ptr()),
            },
            providerKey: &self.provider_key as *const GUID as *mut GUID,
            weight: SUBLAYER_WEIGHT,
            ..Default::default()
        };
        let code = unsafe { FwpmSubLayerAdd0(self.engine, &sublayer, None) };
        if code != 0 && code != FWP_E_ALREADY_EXISTS_U32 {
            return Err(format_wfp_error("FwpmSubLayerAdd0", code));
        }
        Ok(())
    }

    /// Emergency / clean disable: removes all Rivetwall filters, sublayer, and provider in one transaction.
    pub fn clean_all(&mut self) -> Result<usize, String> {
        let existing = self.list_filters()?;
        let count = existing.len();
        self.begin()?;
        for f in &existing {
            if let Err(e) = self.delete_filter(f.key) {
                self.abort();
                return Err(e);
            }
        }
        unsafe {
            let c1 = FwpmSubLayerDeleteByKey0(self.engine, &self.sublayer_key);
            if c1 != 0 && c1 != FWP_E_SUBLAYER_NOT_FOUND_U32 {
                self.abort();
                return Err(format_wfp_error("FwpmSubLayerDeleteByKey0", c1));
            }
            let c2 = FwpmProviderDeleteByKey0(self.engine, &self.provider_key);
            if c2 != 0 && c2 != FWP_E_PROVIDER_NOT_FOUND_U32 {
                self.abort();
                return Err(format_wfp_error("FwpmProviderDeleteByKey0", c2));
            }
        }
        self.commit()?;
        Ok(count)
    }
}

impl WfpBackend for LiveWfpBackend {
    fn list_filters(&self) -> Result<Vec<CompiledFilter>, String> {
        let mut out = Vec::new();
        // GUID_NULL is not a wildcard: BFE rejects it with FWP_E_LAYER_NOT_FOUND.
        for layer in [
            WfpLayer::AleAuthConnectV4,
            WfpLayer::AleAuthConnectV6,
            WfpLayer::AleAuthRecvAcceptV4,
            WfpLayer::AleAuthRecvAcceptV6,
        ] {
            let template = self.enum_template(layer);
            let mut enum_handle = HANDLE::default();
            let code = unsafe {
                FwpmFilterCreateEnumHandle0(self.engine, Some(&template), &mut enum_handle)
            };
            if code != 0 {
                return Err(format_wfp_error("FwpmFilterCreateEnumHandle0", code));
            }

            loop {
                let mut entries: *mut *mut FWPM_FILTER0 = ptr::null_mut();
                let mut returned = 0u32;
                let code = unsafe {
                    FwpmFilterEnum0(self.engine, enum_handle, 256, &mut entries, &mut returned)
                };
                if code != 0 {
                    unsafe {
                        let _ = FwpmFilterDestroyEnumHandle0(self.engine, enum_handle);
                    }
                    return Err(format_wfp_error("FwpmFilterEnum0", code));
                }
                if returned == 0 || entries.is_null() {
                    if !entries.is_null() {
                        unsafe {
                            let mut ptr = entries.cast::<c_void>();
                            FwpmFreeMemory0(&mut ptr);
                        }
                    }
                    break;
                }
                unsafe {
                    let slice = std::slice::from_raw_parts(entries, returned as usize);
                    for &f_ptr in slice {
                        if f_ptr.is_null() {
                            continue;
                        }
                        let f = &*f_ptr;
                        // Strictly include only filters owned by Rivetwall's provider.
                        if f.providerKey.is_null() || *f.providerKey != self.provider_key {
                            continue;
                        }
                        let Some(layer) = guid_to_layer(f.layerKey) else {
                            continue;
                        };
                        self.persistent
                            .set(f.flags.contains(FWPM_FILTER_FLAG_PERSISTENT));
                        let action = if f.action.r#type == FWP_ACTION_PERMIT {
                            Action::Allow
                        } else {
                            Action::Block
                        };
                        let weight = if f.weight.r#type == FWP_UINT8 {
                            f.weight.Anonymous.uint8
                        } else {
                            0
                        };
                        out.push(CompiledFilter {
                            key: guid_to_key(f.filterKey),
                            layer,
                            weight,
                            action,
                            app: None,
                            service: None,
                            package: None,
                            protocol: None,
                            remote_range: None,
                            remote_port: None,
                            local_range: None,
                            local_port: None,
                            zone: None,
                            interface_luid: None,
                            source: FilterSource::DefaultBlock,
                        });
                    }
                    let mut ptr = entries.cast::<c_void>();
                    FwpmFreeMemory0(&mut ptr);
                }
            }
            unsafe {
                let _ = FwpmFilterDestroyEnumHandle0(self.engine, enum_handle);
            }
        }
        Ok(out)
    }

    fn begin(&mut self) -> Result<(), String> {
        let code = unsafe { FwpmTransactionBegin0(self.engine, 0) };
        if code != 0 {
            return Err(format_wfp_error("FwpmTransactionBegin0", code));
        }
        self.in_tx = true;
        if !self.dynamic
            && let Err(e) = self.ensure_provider_and_sublayer()
        {
            self.abort();
            return Err(e);
        }
        Ok(())
    }

    fn add_filter(&mut self, filter: &CompiledFilter) -> Result<(), String> {
        // Keep owned backing buffers alive until FwpmFilterAdd0 returns.
        let mut _app_blob: Option<WfpAllocation<FWP_BYTE_BLOB>> = None;
        let mut _sys_app_bytes: Option<Vec<u8>> = None;
        let mut _sys_app_blob: Option<Box<FWP_BYTE_BLOB>> = None;
        let mut _sd_bytes: Option<Vec<u8>> = None;
        let mut _sd_blob: Option<Box<FWP_BYTE_BLOB>> = None;
        let mut _port_range: Option<Box<FWP_RANGE0>> = None;
        let mut _local_port_range: Option<Box<FWP_RANGE0>> = None;
        let mut _ip_range: Option<Box<FWP_RANGE0>> = None;
        let mut _local_ip_range: Option<Box<FWP_RANGE0>> = None;
        let mut _v6_start: Option<Box<FWP_BYTE_ARRAY16>> = None;
        let mut _v6_end: Option<Box<FWP_BYTE_ARRAY16>> = None;
        let mut _local_v6_start: Option<Box<FWP_BYTE_ARRAY16>> = None;
        let mut _local_v6_end: Option<Box<FWP_BYTE_ARRAY16>> = None;
        let mut _iface_luid: Option<Box<u64>> = None;

        // A zone with no concrete range would otherwise apply to the entire network.
        if filter.zone.is_some() && filter.remote_range.is_none() {
            return Err("Зона без точного диапазона не поддерживается WFP".into());
        }
        let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(7);

        if let Some(luid) = filter.interface_luid {
            let boxed = Box::new(luid);
            let luid_ptr = &*boxed as *const u64 as *mut u64;
            _iface_luid = Some(boxed);
            conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT64,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint64: luid_ptr },
                },
            });
        }

        if let Some(app) = &filter.app {
            validate_app(app)?;
            if is_kernel_system(app) {
                let mut bytes = system_app_id_bytes();
                let blob = Box::new(FWP_BYTE_BLOB {
                    size: bytes.len() as u32,
                    data: bytes.as_mut_ptr(),
                });
                let blob_ptr = &*blob as *const FWP_BYTE_BLOB as *mut FWP_BYTE_BLOB;
                _sys_app_bytes = Some(bytes);
                _sys_app_blob = Some(blob);
                conds.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: blob_ptr },
                    },
                });
            } else {
                let app_id = file_app_id(app)?;
                let blob_ptr = app_id.0;
                _app_blob = Some(app_id);
                conds.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: blob_ptr },
                    },
                });
            }
        }

        if let Some(svc) = &filter.service {
            let mut sd = crate::sid::service_security_descriptor(svc)?;
            let blob = Box::new(FWP_BYTE_BLOB {
                size: sd.len() as u32,
                data: sd.as_mut_ptr(),
            });
            let blob_ptr = &*blob as *const FWP_BYTE_BLOB as *mut FWP_BYTE_BLOB;
            _sd_bytes = Some(sd);
            _sd_blob = Some(blob);
            conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_USER_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { sd: blob_ptr },
                },
            });
        }

        let _package;
        if let Some(family) = &filter.package {
            if family.is_empty() || family.contains('\0') {
                return Err("Пустое или повреждённое имя пакета".into());
            }
            let wide = HSTRING::from(family.as_str());
            _package = if family.starts_with("S-1-15-2-") {
                let mut sid = PSID::default();
                unsafe {
                    windows::Win32::Security::Authorization::ConvertStringSidToSidW(&wide, &mut sid)
                }
                .map_err(|e| e.to_string())?;
                PackageSid(sid, true)
            } else {
                PackageSid(
                    unsafe { DeriveAppContainerSidFromAppContainerName(&wide) }
                        .map_err(|e| e.to_string())?,
                    false,
                )
            };
            conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_PACKAGE_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_SID,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        sid: _package.0.0.cast(),
                    },
                },
            });
        }
        if let Some(proto) = filter.protocol {
            conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: proto },
                },
            });
        }

        if let Some((start, end)) = filter.remote_port {
            if start == end {
                conds.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: start },
                    },
                });
            } else {
                let range = Box::new(FWP_RANGE0 {
                    valueLow: FWP_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_VALUE0_0 { uint16: start },
                    },
                    valueHigh: FWP_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_VALUE0_0 { uint16: end },
                    },
                });
                let range_ptr = &*range as *const FWP_RANGE0 as *mut FWP_RANGE0;
                _port_range = Some(range);
                conds.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_RANGE,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_RANGE_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            rangeValue: range_ptr,
                        },
                    },
                });
            }
        }

        if let Some(ip_range) = filter.remote_range {
            match ip_range {
                IpRange::V4 { start, end } => {
                    let range = Box::new(FWP_RANGE0 {
                        valueLow: FWP_VALUE0 {
                            r#type: FWP_UINT32,
                            Anonymous: FWP_VALUE0_0 {
                                uint32: u32::from(start),
                            },
                        },
                        valueHigh: FWP_VALUE0 {
                            r#type: FWP_UINT32,
                            Anonymous: FWP_VALUE0_0 {
                                uint32: u32::from(end),
                            },
                        },
                    });
                    let range_ptr = &*range as *const FWP_RANGE0 as *mut FWP_RANGE0;
                    _ip_range = Some(range);
                    conds.push(FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_RANGE,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_RANGE_TYPE,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                rangeValue: range_ptr,
                            },
                        },
                    });
                }
                IpRange::V6 { start, end } => {
                    let lo = Box::new(FWP_BYTE_ARRAY16 {
                        byteArray16: start.octets(),
                    });
                    let hi = Box::new(FWP_BYTE_ARRAY16 {
                        byteArray16: end.octets(),
                    });
                    let lo_ptr = &*lo as *const FWP_BYTE_ARRAY16 as *mut FWP_BYTE_ARRAY16;
                    let hi_ptr = &*hi as *const FWP_BYTE_ARRAY16 as *mut FWP_BYTE_ARRAY16;
                    _v6_start = Some(lo);
                    _v6_end = Some(hi);
                    let range = Box::new(FWP_RANGE0 {
                        valueLow: FWP_VALUE0 {
                            r#type: FWP_BYTE_ARRAY16_TYPE,
                            Anonymous: FWP_VALUE0_0 {
                                byteArray16: lo_ptr,
                            },
                        },
                        valueHigh: FWP_VALUE0 {
                            r#type: FWP_BYTE_ARRAY16_TYPE,
                            Anonymous: FWP_VALUE0_0 {
                                byteArray16: hi_ptr,
                            },
                        },
                    });
                    let range_ptr = &*range as *const FWP_RANGE0 as *mut FWP_RANGE0;
                    _ip_range = Some(range);
                    conds.push(FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_RANGE,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_RANGE_TYPE,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                rangeValue: range_ptr,
                            },
                        },
                    });
                }
            }
        }

        if let Some((start, end)) = filter.local_port {
            if start == end {
                conds.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: start },
                    },
                });
            } else {
                let range = Box::new(FWP_RANGE0 {
                    valueLow: FWP_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_VALUE0_0 { uint16: start },
                    },
                    valueHigh: FWP_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_VALUE0_0 { uint16: end },
                    },
                });
                let range_ptr = &*range as *const FWP_RANGE0 as *mut FWP_RANGE0;
                _local_port_range = Some(range);
                conds.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_PORT,
                    matchType: FWP_MATCH_RANGE,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_RANGE_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            rangeValue: range_ptr,
                        },
                    },
                });
            }
        }

        if let Some(ip_range) = filter.local_range {
            match ip_range {
                IpRange::V4 { start, end } => {
                    let range = Box::new(FWP_RANGE0 {
                        valueLow: FWP_VALUE0 {
                            r#type: FWP_UINT32,
                            Anonymous: FWP_VALUE0_0 {
                                uint32: u32::from(start),
                            },
                        },
                        valueHigh: FWP_VALUE0 {
                            r#type: FWP_UINT32,
                            Anonymous: FWP_VALUE0_0 {
                                uint32: u32::from(end),
                            },
                        },
                    });
                    let range_ptr = &*range as *const FWP_RANGE0 as *mut FWP_RANGE0;
                    _local_ip_range = Some(range);
                    conds.push(FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_LOCAL_ADDRESS,
                        matchType: FWP_MATCH_RANGE,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_RANGE_TYPE,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                rangeValue: range_ptr,
                            },
                        },
                    });
                }
                IpRange::V6 { start, end } => {
                    let lo = Box::new(FWP_BYTE_ARRAY16 {
                        byteArray16: start.octets(),
                    });
                    let hi = Box::new(FWP_BYTE_ARRAY16 {
                        byteArray16: end.octets(),
                    });
                    let lo_ptr = &*lo as *const FWP_BYTE_ARRAY16 as *mut FWP_BYTE_ARRAY16;
                    let hi_ptr = &*hi as *const FWP_BYTE_ARRAY16 as *mut FWP_BYTE_ARRAY16;
                    _local_v6_start = Some(lo);
                    _local_v6_end = Some(hi);
                    let range = Box::new(FWP_RANGE0 {
                        valueLow: FWP_VALUE0 {
                            r#type: FWP_BYTE_ARRAY16_TYPE,
                            Anonymous: FWP_VALUE0_0 {
                                byteArray16: lo_ptr,
                            },
                        },
                        valueHigh: FWP_VALUE0 {
                            r#type: FWP_BYTE_ARRAY16_TYPE,
                            Anonymous: FWP_VALUE0_0 {
                                byteArray16: hi_ptr,
                            },
                        },
                    });
                    let range_ptr = &*range as *const FWP_RANGE0 as *mut FWP_RANGE0;
                    _local_ip_range = Some(range);
                    conds.push(FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_LOCAL_ADDRESS,
                        matchType: FWP_MATCH_RANGE,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_RANGE_TYPE,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                rangeValue: range_ptr,
                            },
                        },
                    });
                }
            }
        }

        let mut name_utf16: Vec<u16> = format!("Rivetwall · {}\0", filter.source)
            .encode_utf16()
            .collect();
        let mut desc_utf16: Vec<u16> = format!("{}\0", filter.summary()).encode_utf16().collect();

        let wfp_filter = FWPM_FILTER0 {
            filterKey: key_to_guid(filter.key),
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name_utf16.as_mut_ptr()),
                description: PWSTR(desc_utf16.as_mut_ptr()),
            },
            providerKey: if self.dynamic {
                ptr::null_mut()
            } else {
                ptr::from_ref(&self.provider_key).cast_mut()
            },
            flags: if self.persistent.get() {
                FWPM_FILTER_FLAG_PERSISTENT
            } else {
                Default::default()
            },
            layerKey: layer_guid(filter.layer),
            subLayerKey: self.sublayer_key,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 {
                    uint8: filter.weight,
                },
            },
            numFilterConditions: conds.len() as u32,
            filterCondition: if conds.is_empty() {
                ptr::null_mut()
            } else {
                conds.as_mut_ptr()
            },
            action: FWPM_ACTION0 {
                r#type: match filter.action {
                    Action::Allow => FWP_ACTION_PERMIT,
                    Action::Block => FWP_ACTION_BLOCK,
                },
                ..Default::default()
            },
            ..Default::default()
        };

        let mut filter_id = 0u64;
        let code = unsafe { FwpmFilterAdd0(self.engine, &wfp_filter, None, Some(&mut filter_id)) };
        if code != 0 {
            return Err(format_wfp_error("FwpmFilterAdd0", code));
        }
        Ok(())
    }

    fn delete_filter(&mut self, key: FilterKey) -> Result<(), String> {
        let guid = key_to_guid(key);
        let code = unsafe { FwpmFilterDeleteByKey0(self.engine, &guid) };
        if code != 0 && code != FWP_E_FILTER_NOT_FOUND_U32 {
            return Err(format_wfp_error("FwpmFilterDeleteByKey0", code));
        }
        Ok(())
    }

    fn commit(&mut self) -> Result<(), String> {
        let code = unsafe { FwpmTransactionCommit0(self.engine) };
        self.in_tx = false;
        if code != 0 {
            return Err(format_wfp_error("FwpmTransactionCommit0", code));
        }
        Ok(())
    }

    fn abort(&mut self) {
        if self.in_tx {
            unsafe {
                let _ = FwpmTransactionAbort0(self.engine);
            }
            self.in_tx = false;
        }
    }
}

fn temporary_filters(path: &str) -> Result<Vec<CompiledFilter>, String> {
    if !std::path::Path::new(path).is_absolute()
        || path.contains(['*', '?'])
        || !path.to_ascii_lowercase().ends_with(".exe")
    {
        return Err("Таймер доступен только для EXE".into());
    }
    let plan = rivet_wfp::compile(&rivet_policy::Policy {
        allowed_apps: vec![path.into()],
        ..Default::default()
    });
    let permits: Vec<_> = plan
        .filters
        .into_iter()
        .filter(|f| {
            f.action == Action::Allow
                && f.app
                    .as_deref()
                    .is_some_and(|app| app.eq_ignore_ascii_case(path))
        })
        .map(|mut f| {
            // Use another key namespace so a permanent grant can coexist with the timer.
            f.key.0[0] ^= 0x80;
            f
        })
        .collect();
    if permits.is_empty() {
        return Err("Не удалось создать временное разрешение".into());
    }
    Ok(permits)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nt_path_case_preserves_utf16_and_terminator() {
        let path = r"\device\harddiskvolume1\Users\Пользователь\Яндекс Музыка.exe";
        let encode = |s: &str| {
            s.encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        };
        let mut bytes = encode(path);
        normalize_app_id(&mut bytes).unwrap();
        assert_eq!(bytes, encode(&path.to_lowercase()));
        assert!(normalize_app_id(&mut [0xff, 0xff]).is_err());
    }
    #[test]
    fn native_app_id_with_cyrillic_matches_ale_casing() {
        let dir = std::env::temp_dir().join(format!("Rivetwall-Яндекс-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("Яндекс Музыка.exe");
        std::fs::write(&path, b"test").unwrap();
        let id = file_app_id(path.to_str().unwrap()).unwrap();
        let blob = unsafe { &*id.0 };
        let bytes = unsafe { std::slice::from_raw_parts(blob.data, blob.size as usize) };
        let name = String::from_utf16(
            &bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_le_bytes([p[0], p[1]]))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
        assert!(name.ends_with("\\яндекс музыка.exe\0"));
        assert!(name.contains("яндекс-"));
    }
    #[test]
    #[ignore = "Set RIVET_APP_PATH to a real executable and RIVET_EVENT_PATH to the path reported by ALE"]
    fn native_app_id_matches_event_path() {
        let disk = std::env::var("RIVET_APP_PATH").unwrap();
        let event = std::env::var("RIVET_EVENT_PATH").unwrap();
        let id = file_app_id(&disk).unwrap();
        let blob = unsafe { &*id.0 };
        let bytes = unsafe { std::slice::from_raw_parts(blob.data, blob.size as usize) };
        let name = String::from_utf16(
            &bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_le_bytes(*p))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert!(
            name.trim_end_matches('\0')
                .ends_with(event.get(2..).unwrap())
        );
        assert!(rivet_policy::same_app(&event, &disk));
    }
    #[test]
    fn enumeration_selects_both_actions() {
        let backend = LiveWfpBackend {
            engine: HANDLE::default(),
            persistent: Default::default(),
            dynamic: false,
            provider_key: parse_guid(PROVIDER_GUID),
            sublayer_key: parse_guid(SUBLAYER_GUID),
            in_tx: false,
        };
        let template = backend.enum_template(WfpLayer::AleAuthConnectV4);
        assert_eq!(template.layerKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4);
        assert_eq!(template.actionMask & FWP_ACTION_BLOCK.0, FWP_ACTION_BLOCK.0);
        assert_eq!(
            template.actionMask & FWP_ACTION_PERMIT.0,
            FWP_ACTION_PERMIT.0
        );
        assert_eq!(
            template.providerKey,
            ptr::from_ref(&backend.provider_key).cast_mut()
        );
    }
    #[test]
    fn unresolved_app_never_becomes_global() {
        for app in ["*", r"C:\*.exe", r"C:\Rivetwall-no-such-file-9182.exe"] {
            assert!(validate_app(app).is_err())
        }
        assert!(validate_app("System").is_ok());
        assert!(validate_app("system").is_ok());
        assert_eq!(
            system_app_id_bytes(),
            [b'S', 0, b'y', 0, b's', 0, b't', 0, b'e', 0, b'm', 0, 0, 0]
        );
        assert!(validate_app(std::env::current_exe().unwrap().to_str().unwrap()).is_ok());
    }
    #[test]
    fn scoped_temporary_permits() {
        let permits = temporary_filters(r"C:\Test\test.exe").unwrap();
        assert_eq!(permits.len(), 4);
        assert!(permits.iter().all(|f| f.app.is_some()
            && f.action == Action::Allow
            && f.weight < rivet_wfp::WEIGHT_EXPLICIT_BLOCK));
        assert!(temporary_filters("*").is_err());
        assert!(temporary_filters("System").is_err());
    }
    #[test]
    fn filter_key_guid_roundtrip_is_exact() {
        let key = FilterKey([
            0x7f, 0x4a, 0x2e, 0x10, 0x9c, 0x83, 0x4d, 0x2b, 0xa5, 0xf1, 0x3e, 0x8b, 0x6c, 0x19,
            0xd4, 0x01,
        ]);
        let guid = key_to_guid(key);
        assert_eq!(guid_to_key(guid), key);
    }
}
