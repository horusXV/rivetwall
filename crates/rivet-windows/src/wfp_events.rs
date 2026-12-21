//! RAII Windows Filtering Platform live net-event subscription (`FwpmNetEventSubscribe0`).
//! Copies minimal raw fields inside the kernel callback into a bounded non-blocking queue.
use rivet_events::{BoundedEventQueue, RawNetEvent};
use rivet_policy::{Action, Direction};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use windows::{
    Win32::{
        Foundation::*, NetworkManagement::WindowsFilteringPlatform::*,
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::PCWSTR,
};

struct CallbackState {
    queue: Mutex<BoundedEventQueue>,
    contention: AtomicU64,
}

pub struct NetEventSubscription {
    id: u64,
    engine: HANDLE,
    sub_handle: HANDLE,
    state: Arc<CallbackState>,
    raw_ctx: *const CallbackState,
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

impl Drop for NetEventSubscription {
    fn drop(&mut self) {
        unsafe {
            if !self.sub_handle.is_invalid() && !self.sub_handle.0.is_null() {
                let _ = FwpmNetEventUnsubscribe0(self.engine, self.sub_handle);
            }
            if !self.engine.is_invalid() && !self.engine.0.is_null() {
                let _ = FwpmEngineClose0(self.engine);
            }
            if !self.raw_ctx.is_null() {
                let _ = Arc::from_raw(self.raw_ctx);
            }
        }
    }
}

impl NetEventSubscription {
    pub fn start(queue_capacity: usize) -> Result<Self, String> {
        let mut engine = HANDLE::default();
        let code =
            unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut engine) };
        if code != 0 {
            return Err(format!("FwpmEngineOpen0: 0x{code:08X}"));
        }

        let state = Arc::new(CallbackState {
            contention: AtomicU64::new(0),
            queue: Mutex::new(BoundedEventQueue::new(queue_capacity)),
        });
        let raw_ctx = Arc::into_raw(state.clone());

        let subscription = FWPM_NET_EVENT_SUBSCRIPTION0::default();
        let mut sub_handle = HANDLE::default();
        let code = unsafe {
            FwpmNetEventSubscribe0(
                engine,
                &subscription,
                Some(wfp_event_callback),
                Some(raw_ctx as *mut c_void),
                &mut sub_handle,
            )
        };
        if code != 0 {
            unsafe {
                let _ = Arc::from_raw(raw_ctx);
                let _ = FwpmEngineClose0(engine);
            }
            return Err(format!("FwpmNetEventSubscribe0: 0x{code:08X}"));
        }

        Ok(Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            engine,
            sub_handle,
            state,
            raw_ctx,
        })
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn drain(&self) -> Vec<RawNetEvent> {
        self.state
            .queue
            .lock()
            .map(|mut q| q.drain_all())
            .unwrap_or_default()
    }

    pub fn dropped_total(&self) -> u64 {
        self.state
            .queue
            .lock()
            .map(|q| q.dropped_total())
            .unwrap_or(0)
            + self.state.contention.load(Ordering::Relaxed)
    }
}

unsafe extern "system" fn wfp_event_callback(context: *mut c_void, event: *const FWPM_NET_EVENT1) {
    if context.is_null() || event.is_null() {
        return;
    }
    let state = unsafe { &*(context as *const CallbackState) };
    let ev = unsafe { &*event };
    let h = &ev.header;
    if ev.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP
        || h.flags & FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET == 0
    {
        return;
    }
    let Some(drop) = (unsafe { ev.Anonymous.classifyDrop.as_ref() }) else {
        return;
    };
    let Some(direction) = decode_direction(drop.msFwpDirection) else {
        return;
    };
    let filter_id = drop.filterId;

    let remote_ip: IpAddr = if h.ipVersion == FWP_IP_VERSION_V4 {
        IpAddr::V4(Ipv4Addr::from(unsafe { h.Anonymous2.remoteAddrV4 }))
    } else if h.ipVersion == FWP_IP_VERSION_V6 {
        IpAddr::V6(Ipv6Addr::from(unsafe {
            h.Anonymous2.remoteAddrV6.byteArray16
        }))
    } else {
        return;
    };

    let remote = SocketAddr::new(
        remote_ip,
        if h.flags & FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET != 0 {
            h.remotePort
        } else {
            0
        },
    );
    let app = if h.flags & FWPM_NET_EVENT_FLAG_APP_ID_SET != 0
        && h.appId.size > 0
        && !h.appId.data.is_null()
    {
        let slice = unsafe { std::slice::from_raw_parts(h.appId.data, h.appId.size as usize) };
        let u16s: Vec<u16> = slice
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&w| w != 0)
            .collect();
        let text = String::from_utf16_lossy(&u16s);
        (!text.is_empty()).then_some(text)
    } else {
        None
    };

    let local_port = if h.flags & FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET != 0 {
        h.localPort
    } else {
        0
    };
    let local_addr = if h.flags & FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET != 0 {
        let local_ip = if h.ipVersion == FWP_IP_VERSION_V4 {
            Some(IpAddr::V4(Ipv4Addr::from(unsafe {
                h.Anonymous1.localAddrV4
            })))
        } else if h.ipVersion == FWP_IP_VERSION_V6 {
            Some(IpAddr::V6(Ipv6Addr::from(unsafe {
                h.Anonymous1.localAddrV6.byteArray16
            })))
        } else {
            None
        };
        local_ip.map(|ip| SocketAddr::new(ip, local_port))
    } else {
        None
    };

    let ticks =
        (u64::from(h.timeStamp.dwHighDateTime) << 32) | u64::from(h.timeStamp.dwLowDateTime);
    let timestamp_ms = (ticks / 10_000)
        .checked_sub(11_644_473_600_000)
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64)
        });

    // Non-blocking try_lock so the WFP kernel callback never stalls.
    if let Ok(mut q) = state.queue.try_lock() {
        let _ = q.try_push(RawNetEvent {
            timestamp_ms,
            app,
            direction,
            protocol: if h.flags & FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET != 0 {
                h.ipProtocol
            } else {
                0
            },
            local_port,
            local_addr,
            remote,
            action: Action::Block,
            filter_id,
            layer_id: drop.layerId,
            source_label: None,
        });
    } else {
        state.contention.fetch_add(1, Ordering::Relaxed);
    }
}

// Older WFP classification events also use the MS_FWP_DIRECTION values.
fn decode_direction(value: u32) -> Option<Direction> {
    match value {
        0x3900 => Some(Direction::In),
        0x3901 => Some(Direction::Out),
        n if n == FWP_DIRECTION_INBOUND.0 as u32 => Some(Direction::In),
        n if n == FWP_DIRECTION_OUTBOUND.0 as u32 => Some(Direction::Out),
        _ => None,
    }
}

fn drive_map() -> Vec<(String, String)> {
    use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
    ('A'..='Z')
        .filter_map(|letter| {
            let drive = format!("{letter}:");
            let mut buf = [0u16; 1024];
            let n =
                unsafe { QueryDosDeviceW(&windows::core::HSTRING::from(&drive), Some(&mut buf)) };
            if n == 0 {
                return None;
            }
            let end = buf.iter().position(|v| *v == 0)?;
            Some((String::from_utf16_lossy(&buf[..end]), drive))
        })
        .collect()
}

fn dos_path(path: &str, map: &[(String, String)]) -> Option<String> {
    map.iter().find_map(|(device, drive)| {
        let (prefix, tail) = path.split_at_checked(device.len())?;
        (prefix.eq_ignore_ascii_case(device) && tail.starts_with('\\'))
            .then(|| format!("{drive}{tail}"))
    })
}

/// Resolve only drained, owned values on a worker. Never reuse IDs across batches.
pub fn enrich(events: &mut [RawNetEvent]) {
    let backend = crate::wfp_live::LiveWfpBackend::open().ok();
    let map = drive_map();
    let needs_socket_lookup = events
        .iter()
        .any(|e| e.app.as_deref().is_none_or(str::is_empty) && e.local_port != 0);
    let sockets = if needs_socket_lookup {
        crate::tcp::snapshot(true).ok()
    } else {
        None
    };
    if let Some(conns) = sockets.as_deref() {
        resolve_from_sockets(events, conns);
    }
    resolve(events, &map, |id| backend.as_ref()?.filter_label(id));
}

fn resolve_from_sockets(events: &mut [RawNetEvent], conns: &[crate::tcp::Connection]) {
    for ev in events {
        if ev.app.as_deref().is_some_and(|s| !s.is_empty()) || ev.local_port == 0 {
            continue;
        }
        let is_udp = ev.protocol == 17;
        let is_tcp = ev.protocol == 6;
        if !is_udp && !is_tcp {
            continue;
        }
        let matched = conns
            .iter()
            .find(|c| {
                c.local.port() == ev.local_port
                    && ((is_udp && c.remote.is_none()) || (is_tcp && c.remote == Some(ev.remote)))
            })
            .or_else(|| {
                conns.iter().find(|c| {
                    c.local.port() == ev.local_port
                        && ((is_udp && c.remote.is_none()) || (is_tcp && c.remote.is_some()))
                })
            });
        if let Some(conn) = matched {
            if let Some(path) = &conn.path {
                ev.app = Some(path.clone());
            } else if conn.pid == 0 || conn.pid == 4 {
                ev.app = Some("System".into());
            } else {
                ev.app = Some(format!("PID {}", conn.pid));
            }
        }
    }
}

fn resolve(
    events: &mut [RawNetEvent],
    map: &[(String, String)],
    mut lookup: impl FnMut(u64) -> Option<String>,
) {
    let mut labels = std::collections::HashMap::new();
    for ev in events {
        if let Some(path) = ev.app.as_deref().and_then(|s| dos_path(s, map)) {
            ev.app = Some(path);
        }
        if ev.filter_id != 0 {
            ev.source_label = labels
                .entry(ev.filter_id)
                .or_insert_with(|| lookup(ev.filter_id))
                .clone();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn both_direction_encodings() {
        assert_eq!(decode_direction(0x3900), Some(Direction::In));
        assert_eq!(decode_direction(0x3901), Some(Direction::Out));
        assert_eq!(decode_direction(1), Some(Direction::In));
        assert_eq!(decode_direction(0), Some(Direction::Out));
        assert_eq!(decode_direction(42), None);
    }

    #[test]
    fn device_mapping_requires_volume_boundary() {
        let map = vec![(r"\Device\HarddiskVolume1".into(), "C:".into())];
        assert_eq!(
            dos_path(r"\device\harddiskvolume1\a.exe", &map).as_deref(),
            Some(r"C:\a.exe")
        );
        assert_eq!(dos_path(r"\Device\HarddiskVolume10\a.exe", &map), None);
    }

    #[test]
    fn lookup_caches_misses_only_in_current_batch() {
        let mut batch = vec![
            RawNetEvent {
                timestamp_ms: 1,
                app: None,
                direction: Direction::In,
                protocol: 17,
                local_port: 0,
                local_addr: None,
                remote: "[::1]:53".parse().unwrap(),
                action: Action::Block,
                filter_id: 44,
                layer_id: 0,
                source_label: None
            };
            3
        ];
        let mut calls = 0;
        resolve(&mut batch, &[], |_| {
            calls += 1;
            None
        });
        assert_eq!(calls, 1);
        assert!(batch.iter().all(|e| e.source_label.is_none()));
        resolve(&mut batch, &[], |_| Some("DNS".into()));
        assert!(
            batch
                .iter()
                .all(|e| e.source_label.as_deref() == Some("DNS"))
        );
    }

    #[test]
    fn resolves_missing_app_from_local_udp_socket() {
        let mut batch = vec![RawNetEvent {
            timestamp_ms: 1,
            app: None,
            direction: Direction::Out,
            protocol: 17,
            local_port: 55821,
            local_addr: None,
            remote: "85.172.186.94:55821".parse().unwrap(),
            action: Action::Block,
            filter_id: 1,
            layer_id: 0,
            source_label: None,
        }];
        let conns = vec![crate::tcp::Connection {
            pid: 4242,
            path: Some(r"C:\Program Files\ChatGPT\chatgpt.exe".into()),
            local: "0.0.0.0:55821".parse().unwrap(),
            remote: None,
            state: crate::tcp::TcpState::Udp,
            bytes_in: 0,
            bytes_out: 0,
        }];
        resolve_from_sockets(&mut batch, &conns);
        assert_eq!(
            batch[0].app.as_deref(),
            Some(r"C:\Program Files\ChatGPT\chatgpt.exe")
        );
    }
}
